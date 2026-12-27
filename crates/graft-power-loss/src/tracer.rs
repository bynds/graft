//! Records what a process does to the files under a directory.
//!
//! The process runs under `ptrace` and stops at every system call. That sees
//! what an `LD_PRELOAD` library would miss: `lsm-tree` replaces its `current`
//! file through `tempfile` and `rustix`, which makes its system calls without
//! libc. It needs no privileges, as the process is a child of this one.
//!
//! A way to change or sync a file that is not recorded here is an error
//! ([`Recorder::violations`]), not a gap: shared mappings, `io_uring`, direct
//! I/O, `sync_file_range` and so on. As a second check, whoever records a
//! workload compares the files it left with what the trace says they contain.

use std::{
    collections::{BTreeMap, HashMap},
    fs::File,
    io,
    os::unix::{fs::FileExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Command, ExitStatus},
};

use libc::{c_int, c_long, c_void, pid_t};

use crate::trace::{Blob, Event, FileId, Target};

/// Writes to this file under the root are the marks of the workload.
pub const MARKS: &str = "marks";

/// What a file descriptor of the process refers to. Others are not kept.
#[derive(Debug, Clone, PartialEq)]
enum Fd {
    File(FileId),
    Dir(String),
    Marks,
}

/// A system call that has begun.
#[derive(Debug, Clone, Default)]
struct Call {
    number: i64,
    args: [u64; 6],
    /// The sync that it began, if it is one.
    sync: Option<u32>,
}

#[derive(Debug, Default)]
pub struct Recorder {
    root: PathBuf,
    pub events: Vec<Event>,
    pub data: Vec<u8>,
    /// Every file and directory that is there now.
    names: BTreeMap<String, Fd>,
    fds: HashMap<i32, Fd>,
    next_file: FileId,
    next_sync: u32,
    calls: HashMap<pid_t, Call>,
    mark_buffer: Vec<u8>,
    /// How many calls may still change something before the disk is full.
    space: Option<u64>,
    /// How many calls would have changed something.
    changes: u64,
    /// Threads whose call was refused as the disk is full.
    refused: std::collections::HashSet<pid_t>,
    /// Calls that the recorder cannot represent.
    pub violations: Vec<String>,
}

impl Recorder {
    /// `names` are the files and directories that exist under `root`, which
    /// must be canonical. A file has an id, a directory has none.
    pub fn new(root: &Path, names: &[(String, Option<FileId>)]) -> Self {
        let next_file = names.iter().filter_map(|(_, id)| *id).max();
        let mut all = BTreeMap::from([(String::new(), Fd::Dir(String::new()))]);
        for (path, id) in names {
            let fd = id.map_or_else(|| Fd::Dir(path.clone()), Fd::File);
            all.insert(path.clone(), fd);
        }
        Self {
            root: root.to_path_buf(),
            names: all,
            next_file: next_file.map_or(0, |id| id + 1),
            ..Self::default()
        }
    }

    /// Makes all calls fail that change something, after so many of them.
    pub fn fill_disk_after(&mut self, space: Option<u64>) {
        self.space = space;
    }

    /// How many calls there were that change something, or would.
    pub fn changes(&self) -> u64 {
        self.changes
    }

    /// Whether a call that begins changes something below the root.
    fn is_change(&self, call: &Call, process: &Process) -> io::Result<bool> {
        let args = call.args;
        let is_file = |arg: u64| match self.fd(arg) {
            Some(Fd::Dir(path)) => is_on_disk(path),
            Some(file @ Fd::File(_)) => {
                let mut names = self.names.iter();
                // One that was deleted is on the disk still.
                names
                    .find(|(_, other)| *other == file)
                    .is_none_or(|(path, _)| is_on_disk(path))
            }
            _ => false,
        };
        let is_below = |dir: u64, path: u64| -> io::Result<bool> {
            let path = self.path_arg(process, dir, path)?;
            Ok(path.is_some_and(|path| is_on_disk(&path)))
        };
        let cwd = libc::AT_FDCWD as u64;
        Ok(match call.number {
            libc::SYS_write
            | libc::SYS_writev
            | libc::SYS_pwrite64
            | libc::SYS_pwritev
            | libc::SYS_ftruncate
            | libc::SYS_fsync
            | libc::SYS_fdatasync => is_file(args[0]),
            libc::SYS_openat if args[2] as c_int & (libc::O_CREAT | libc::O_TRUNC) != 0 => {
                let path = self.path_arg(process, args[0], args[1])?;
                let is_truncated = args[2] as c_int & libc::O_TRUNC != 0;
                path.is_some_and(|path| {
                    is_on_disk(&path) && (is_truncated || !self.names.contains_key(&path))
                })
            }
            libc::SYS_mkdirat | libc::SYS_unlinkat | libc::SYS_renameat | libc::SYS_renameat2 => {
                is_below(args[0], args[1])?
            }
            #[cfg(target_arch = "x86_64")]
            libc::SYS_mkdir | libc::SYS_unlink | libc::SYS_rmdir | libc::SYS_rename => {
                is_below(cwd, args[0])?
            }
            _ => {
                let _ = cwd;
                false
            }
        })
    }

    /// Gives new files this id or a higher one.
    pub fn reserve_files(&mut self, next: FileId) {
        self.next_file = self.next_file.max(next);
    }

    /// Runs `command` to its end.
    pub fn run(&mut self, command: &mut Command) -> io::Result<ExitStatus> {
        // SAFETY: the hook makes one system call and allocates nothing.
        unsafe {
            command.pre_exec(|| ptrace(libc::PTRACE_TRACEME, 0, 0, 0).map(|_| ()));
        }
        let child = command.spawn()?;
        let leader = pid_t::try_from(child.id()).expect("a pid");
        // The process stops once it runs the new program.
        let (_, status) = wait()?;
        assert!(libc::WIFSTOPPED(status), "the process did not start");
        let options = libc::PTRACE_O_TRACESYSGOOD
            | libc::PTRACE_O_TRACECLONE
            | libc::PTRACE_O_TRACEFORK
            | libc::PTRACE_O_TRACEVFORK
            | libc::PTRACE_O_EXITKILL;
        ptrace(libc::PTRACE_SETOPTIONS, leader, 0, options as usize)?;
        resume(leader, 0)?;
        let mut known = std::collections::HashSet::from([leader]);
        loop {
            let (tid, status) = wait()?;
            if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                self.calls.remove(&tid);
                if tid == leader {
                    return Ok(std::os::unix::process::ExitStatusExt::from_raw(status));
                }
                continue;
            }
            let signal = libc::WSTOPSIG(status);
            let event = status >> 16;
            let mut deliver = 0;
            if signal == libc::SIGTRAP | 0x80 {
                self.syscall_stop(tid, leader)?;
            } else if event == libc::PTRACE_EVENT_FORK || event == libc::PTRACE_EVENT_VFORK {
                self.violation("the workload started a process, whose calls are not followed");
            } else if known.insert(tid) && signal == libc::SIGSTOP {
                // A new thread begins with this stop.
            } else if event == 0 {
                deliver = signal;
            }
            resume(tid, deliver)?;
        }
    }

    fn violation(&mut self, what: impl Into<String>) {
        let what = what.into();
        if !self.violations.contains(&what) {
            self.violations.push(what);
        }
    }

    fn syscall_stop(&mut self, tid: pid_t, pid: pid_t) -> io::Result<()> {
        // SAFETY: the kernel fills in as much of the struct as it knows, and
        // all zeros are valid for it.
        let mut info: libc::ptrace_syscall_info = unsafe { std::mem::zeroed() };
        let size = size_of_val(&info);
        let address = &raw mut info as usize;
        ptrace(libc::PTRACE_GET_SYSCALL_INFO, tid, size, address)?;
        match info.op {
            libc::PTRACE_SYSCALL_INFO_ENTRY => {
                // SAFETY: this member is the valid one for this `op`.
                let entry = unsafe { info.u.entry };
                let mut call = Call {
                    number: entry.nr.cast_signed(),
                    args: entry.args,
                    sync: None,
                };
                if self.is_change(&call, &Process { pid })? {
                    self.changes += 1;
                    if self.space.is_some_and(|space| self.changes > space) {
                        // No call has this number, so nothing is done.
                        set_register(tid, Register::Call, -1)?;
                        self.refused.insert(tid);
                        return Ok(());
                    }
                }
                self.enter(&mut call);
                self.calls.insert(tid, call);
            }
            libc::PTRACE_SYSCALL_INFO_EXIT => {
                // SAFETY: as above.
                let exit = unsafe { info.u.exit };
                if self.refused.remove(&tid) {
                    return set_register(tid, Register::Result, -i64::from(libc::ENOSPC));
                }
                if let Some(call) = self.calls.remove(&tid)
                    && exit.is_error == 0
                {
                    self.leave(&call, exit.sval, &Process { pid })?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn fd(&self, arg: u64) -> Option<&Fd> {
        // An int, in the lower half of the register.
        self.fds.get(&(arg as i32))
    }

    /// What has to be noted before the kernel acts.
    fn enter(&mut self, call: &mut Call) {
        match call.number {
            // Another thread may get the number before this call is seen to
            // have ended.
            libc::SYS_close => {
                self.fds.remove(&(call.args[0] as i32));
            }
            libc::SYS_fsync | libc::SYS_fdatasync => {
                let target = match self.fd(call.args[0]) {
                    Some(Fd::File(file)) => Target::File(*file),
                    Some(Fd::Dir(path)) => Target::Dir(path.clone()),
                    _ => return,
                };
                let sync = self.next_sync;
                self.next_sync += 1;
                call.sync = Some(sync);
                self.events.push(Event::SyncBegin { sync, target });
            }
            _ => {}
        }
    }

    /// Records a call that succeeded.
    fn leave(&mut self, call: &Call, result: i64, process: &Process) -> io::Result<()> {
        let args = call.args;
        let cwd = libc::AT_FDCWD as u64;
        match call.number {
            libc::SYS_openat => {
                let path = self.path_arg(process, args[0], args[1])?;
                self.opened(path, args[2] as c_int, result as i32);
            }
            libc::SYS_write | libc::SYS_writev => {
                if let Some(target) = self.fd(args[0]).cloned() {
                    let vector = call.number == libc::SYS_writev;
                    let bytes = process.buffers(args[1], args[2], result as usize, vector)?;
                    let end = process.position(args[0] as i32)?;
                    self.wrote(&target, end.saturating_sub(result as u64), &bytes)?;
                }
            }
            libc::SYS_pwrite64 | libc::SYS_pwritev => {
                if let Some(target) = self.fd(args[0]).cloned() {
                    let vector = call.number == libc::SYS_pwritev;
                    let bytes = process.buffers(args[1], args[2], result as usize, vector)?;
                    self.wrote(&target, args[3], &bytes)?;
                }
            }
            libc::SYS_ftruncate => {
                if let Some(Fd::File(file)) = self.fd(args[0]) {
                    let file = *file;
                    self.events.push(Event::SetLen { file, len: args[1] });
                }
            }
            libc::SYS_fsync | libc::SYS_fdatasync => {
                if let Some(sync) = call.sync {
                    self.events.push(Event::SyncEnd { sync });
                }
            }
            libc::SYS_mkdirat => self.mkdir(process, args[0], args[1])?,
            libc::SYS_unlinkat => {
                let is_dir = args[2] as c_int & libc::AT_REMOVEDIR != 0;
                self.removed(process, args[0], args[1], is_dir)?;
            }
            libc::SYS_renameat | libc::SYS_renameat2 => {
                let flags = if call.number == libc::SYS_renameat2 {
                    args[4]
                } else {
                    0
                };
                self.renamed(process, [args[0], args[1], args[2], args[3]], flags)?;
            }
            libc::SYS_linkat => {
                self.linked(process, [args[0], args[1], args[2], args[3]])?;
            }
            libc::SYS_dup | libc::SYS_dup3 => self.duplicated(args[0], result),
            libc::SYS_fcntl => match args[1] as c_int {
                libc::F_DUPFD | libc::F_DUPFD_CLOEXEC => self.duplicated(args[0], result),
                libc::F_SETFL if self.fd(args[0]).is_some() => self.check_flags(args[2] as c_int),
                _ => {}
            },
            _ => self.leave_other(call, result, process, cwd)?,
        }
        Ok(())
    }

    /// The calls that only some architectures have.
    #[cfg(target_arch = "x86_64")]
    fn leave_other(
        &mut self,
        call: &Call,
        result: i64,
        process: &Process,
        cwd: u64,
    ) -> io::Result<()> {
        let args = call.args;
        match call.number {
            libc::SYS_open => {
                let path = self.path_arg(process, cwd, args[0])?;
                self.opened(path, args[1] as c_int, result as i32);
            }
            libc::SYS_mkdir => self.mkdir(process, cwd, args[0])?,
            libc::SYS_unlink => self.removed(process, cwd, args[0], false)?,
            libc::SYS_rmdir => self.removed(process, cwd, args[0], true)?,
            libc::SYS_rename => self.renamed(process, [cwd, args[0], cwd, args[1]], 0)?,
            libc::SYS_link => self.linked(process, [cwd, args[0], cwd, args[1]])?,
            libc::SYS_dup2 => self.duplicated(args[0], result),
            libc::SYS_creat => {
                let path = self.path_arg(process, cwd, args[0])?;
                let flags = libc::O_CREAT | libc::O_TRUNC;
                self.opened(path, flags, result as i32);
            }
            _ => self.refuse(call, process, cwd)?,
        }
        Ok(())
    }

    #[cfg(not(target_arch = "x86_64"))]
    fn leave_other(&mut self, call: &Call, _: i64, process: &Process, cwd: u64) -> io::Result<()> {
        self.refuse(call, process, cwd)
    }

    /// Reports a call that changes or syncs a file in a way that is not
    /// recorded.
    fn refuse(&mut self, call: &Call, process: &Process, cwd: u64) -> io::Result<()> {
        let args = call.args;
        let of_fd = |fds: &[u64]| fds.iter().any(|&fd| self.fd(fd).is_some());
        let (name, refused) = match call.number {
            // Its requests do not show as calls.
            libc::SYS_io_uring_setup => ("io_uring_setup", true),
            libc::SYS_io_submit => ("io_submit", true),
            // Their effect on the store would have to be modelled.
            libc::SYS_sync => ("sync", true),
            libc::SYS_syncfs => ("syncfs", true),
            libc::SYS_sync_file_range => ("sync_file_range", of_fd(&args[..1])),
            libc::SYS_fallocate => ("fallocate", of_fd(&args[..1])),
            libc::SYS_pwritev2 => ("pwritev2", of_fd(&args[..1])),
            libc::SYS_ioctl => ("ioctl", of_fd(&args[..1])),
            libc::SYS_sendfile => ("sendfile", of_fd(&args[..1])),
            libc::SYS_copy_file_range | libc::SYS_splice => ("copy_file_range", of_fd(&args[2..3])),
            libc::SYS_close_range => ("close_range", !self.fds.is_empty()),
            libc::SYS_mmap => {
                let shared = args[3] as c_int & libc::MAP_SHARED != 0;
                let anonymous = args[3] as c_int & libc::MAP_ANONYMOUS != 0;
                // One that is only read cannot be told from one that becomes
                // writable later.
                let refused = shared && !anonymous && of_fd(&args[4..5]);
                ("mmap(MAP_SHARED)", refused)
            }
            libc::SYS_openat2 => (
                "openat2",
                self.path_arg(process, args[0], args[1])?.is_some(),
            ),
            libc::SYS_symlinkat => (
                "symlinkat",
                self.path_arg(process, args[1], args[2])?.is_some(),
            ),
            libc::SYS_truncate => ("truncate", self.path_arg(process, cwd, args[0])?.is_some()),
            _ => return Ok(()),
        };
        if refused {
            self.violation(format!("{name} was used, which is not modelled"));
        }
        Ok(())
    }

    /// The path under the root that an argument names, if it does.
    fn path_arg(&self, process: &Process, dir: u64, address: u64) -> io::Result<Option<String>> {
        let name = PathBuf::from(process.string(address)?);
        let path = if name.is_absolute() {
            name
        } else if dir as i32 == libc::AT_FDCWD {
            process.cwd()?.join(name)
        } else {
            match self.fd(dir) {
                Some(Fd::Dir(dir)) => self.root.join(dir).join(name),
                _ => return Ok(None),
            }
        };
        let Ok(path) = path.strip_prefix(&self.root) else {
            return Ok(None);
        };
        let parts = path.components().map(|part| part.as_os_str().to_str());
        let parts: Option<Vec<_>> = parts.collect();
        Ok(Some(parts.expect("a UTF-8 path").join("/")))
    }

    fn check_flags(&mut self, flags: c_int) {
        if flags & libc::O_DIRECT != 0 {
            self.violation("O_DIRECT was used, which is not modelled");
        }
        if flags & libc::O_DSYNC != 0 {
            self.violation("O_SYNC or O_DSYNC was used, which is not modelled");
        }
    }

    fn opened(&mut self, path: Option<String>, flags: c_int, fd: i32) {
        let Some(path) = path else {
            self.fds.remove(&fd);
            return;
        };
        self.check_flags(flags);
        if flags & libc::O_TMPFILE == libc::O_TMPFILE {
            self.violation("O_TMPFILE was used, which is not modelled");
        }
        if path == MARKS {
            self.fds.insert(fd, Fd::Marks);
            return;
        }
        let target = match self.names.get(&path) {
            Some(target) => {
                if let Fd::File(file) = target
                    && flags & libc::O_TRUNC != 0
                {
                    self.events.push(Event::SetLen { file: *file, len: 0 });
                }
                target.clone()
            }
            None => {
                if flags & libc::O_CREAT == 0 {
                    self.violation(format!("{path} exists, but was not seen to be created"));
                }
                let file = self.next_file;
                self.next_file += 1;
                self.events.push(Event::Create { path: path.clone(), file });
                self.names.insert(path, Fd::File(file));
                Fd::File(file)
            }
        };
        self.fds.insert(fd, target);
    }

    fn wrote(&mut self, target: &Fd, offset: u64, bytes: &[u8]) -> io::Result<()> {
        match target {
            Fd::File(file) => {
                let data = Blob { start: self.data.len(), len: bytes.len() };
                self.data.extend_from_slice(bytes);
                self.events.push(Event::Write { file: *file, offset, data });
            }
            Fd::Marks => {
                self.mark_buffer.extend_from_slice(bytes);
                while let Some(end) = self.mark_buffer.iter().position(|&byte| byte == b'\n') {
                    let line: Vec<u8> = self.mark_buffer.drain(..=end).collect();
                    self.events
                        .push(Event::Mark(serde_json::from_slice(&line)?));
                }
            }
            Fd::Dir(path) => self.violation(format!("the directory {path} was written to")),
        }
        Ok(())
    }

    fn mkdir(&mut self, process: &Process, dir: u64, address: u64) -> io::Result<()> {
        if let Some(path) = self.path_arg(process, dir, address)? {
            self.names.insert(path.clone(), Fd::Dir(path.clone()));
            self.events.push(Event::Mkdir { path });
        }
        Ok(())
    }

    fn removed(
        &mut self,
        process: &Process,
        dir: u64,
        address: u64,
        rmdir: bool,
    ) -> io::Result<()> {
        if let Some(path) = self.path_arg(process, dir, address)? {
            self.names.remove(&path);
            self.events.push(if rmdir {
                Event::Rmdir { path }
            } else {
                Event::Unlink { path }
            });
        }
        Ok(())
    }

    fn renamed(&mut self, process: &Process, args: [u64; 4], flags: u64) -> io::Result<()> {
        let from = self.path_arg(process, args[0], args[1])?;
        let to = self.path_arg(process, args[2], args[3])?;
        let (from, to) = match (from, to) {
            (Some(from), Some(to)) => (from, to),
            (None, None) => return Ok(()),
            _ => {
                self.violation("a file was moved into or out of the traced directory");
                return Ok(());
            }
        };
        if flags as u32 & !libc::RENAME_NOREPLACE != 0 {
            self.violation("renameat2 was used with flags that are not modelled");
        }
        match self.names.remove(&from) {
            Some(file @ Fd::File(_)) => {
                self.names.insert(to.clone(), file);
                self.events.push(Event::Rename { from, to });
            }
            _ => self.violation(format!("{from} was renamed, which is not a known file")),
        }
        Ok(())
    }

    fn linked(&mut self, process: &Process, args: [u64; 4]) -> io::Result<()> {
        let from = self.path_arg(process, args[0], args[1])?;
        let to = self.path_arg(process, args[2], args[3])?;
        if let (Some(from), Some(to)) = (from, to) {
            let file = self.names.get(&from).cloned().expect("a known file");
            self.names.insert(to.clone(), file);
            self.events.push(Event::Link { from, to });
        }
        Ok(())
    }

    fn duplicated(&mut self, from: u64, to: i64) {
        match self.fd(from).cloned() {
            Some(target) => self.fds.insert(to as i32, target),
            None => self.fds.remove(&(to as i32)),
        };
    }
}

/// The traced process, while one of its threads is stopped.
struct Process {
    pid: pid_t,
}

impl Process {
    fn read(&self, address: u64, buffer: &mut [u8]) -> io::Result<()> {
        File::open(format!("/proc/{}/mem", self.pid))?.read_exact_at(buffer, address)
    }

    fn string(&self, address: u64) -> io::Result<String> {
        let memory = File::open(format!("/proc/{}/mem", self.pid))?;
        let mut bytes = Vec::new();
        let mut chunk = [0; 256];
        loop {
            // Short if the next page is not mapped.
            let read = memory.read_at(&mut chunk, address + bytes.len() as u64)?;
            if let Some(end) = chunk[..read].iter().position(|&byte| byte == 0) {
                bytes.extend_from_slice(&chunk[..end]);
                return String::from_utf8(bytes).map_err(io::Error::other);
            }
            if read == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            bytes.extend_from_slice(&chunk[..read]);
        }
    }

    /// The first `len` bytes of a buffer, or of an array of `count` buffers.
    fn buffers(&self, address: u64, count: u64, len: usize, vector: bool) -> io::Result<Vec<u8>> {
        let mut bytes = vec![0; len];
        if !vector {
            self.read(address, &mut bytes)?;
            return Ok(bytes);
        }
        let mut done = 0;
        for index in 0..count {
            let mut entry = [0; 16];
            self.read(address + index * 16, &mut entry)?;
            let word = |at: usize| u64::from_ne_bytes(entry[at..at + 8].try_into().expect("8"));
            let take = usize::try_from(word(8)).expect("a length").min(len - done);
            self.read(word(0), &mut bytes[done..done + take])?;
            done += take;
        }
        Ok(bytes)
    }

    /// The position of a descriptor, after the call that moved it.
    fn position(&self, fd: i32) -> io::Result<u64> {
        let info = std::fs::read_to_string(format!("/proc/{}/fdinfo/{fd}", self.pid))?;
        info.lines()
            .find_map(|line| line.strip_prefix("pos:")?.trim().parse().ok())
            .ok_or_else(|| io::Error::other("no position"))
    }

    fn cwd(&self) -> io::Result<PathBuf> {
        std::fs::read_link(format!("/proc/{}/cwd", self.pid))
    }
}

fn ptrace(request: libc::c_uint, pid: pid_t, address: usize, data: usize) -> io::Result<c_long> {
    // SAFETY: the callers pass what the request takes.
    let result = unsafe { libc::ptrace(request, pid, address as *mut c_void, data as *mut c_void) };
    if result == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

/// Whether a path below the root is on the disk that can be full. The bucket is not.
fn is_on_disk(path: &str) -> bool {
    path != MARKS && path.split('/').next() != Some("bucket")
}

enum Register {
    /// The number of the call that begins
    Call,
    /// The result of the call that ends
    Result,
}

#[cfg(target_arch = "x86_64")]
fn set_register(tid: pid_t, register: Register, value: i64) -> io::Result<()> {
    // SAFETY: all zeros are valid, and the kernel fills in the struct.
    let mut registers: libc::user_regs_struct = unsafe { std::mem::zeroed() };
    let address = &raw mut registers as usize;
    ptrace(libc::PTRACE_GETREGS, tid, 0, address)?;
    match register {
        Register::Call => registers.orig_rax = value.cast_unsigned(),
        Register::Result => registers.rax = value.cast_unsigned(),
    }
    ptrace(libc::PTRACE_SETREGS, tid, 0, &raw const registers as usize)?;
    Ok(())
}

#[cfg(not(target_arch = "x86_64"))]
fn set_register(_: pid_t, _: Register, _: i64) -> io::Result<()> {
    Err(io::Error::other("a full disk is only simulated on x86-64"))
}

fn resume(tid: pid_t, signal: c_int) -> io::Result<()> {
    match ptrace(libc::PTRACE_SYSCALL, tid, 0, signal as usize) {
        // It was killed while it was stopped, by the exit of its process.
        Err(err) if err.raw_os_error() == Some(libc::ESRCH) => Ok(()),
        result => result.map(|_| ()),
    }
}

/// Waits for a process that this thread started, not for those of others.
fn wait() -> io::Result<(pid_t, c_int)> {
    loop {
        let mut status = 0;
        // SAFETY: `status` is valid for the call.
        let tid = unsafe { libc::waitpid(-1, &raw mut status, libc::__WALL | libc::__WNOTHREAD) };
        if tid != -1 {
            return Ok((tid, status));
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{ffi::CString, io::Write, os::fd::AsRawFd};

    /// Set for the process that is traced: this test program again.
    const DIR: &str = "POWER_LOSS_CHILD_DIR";
    const HOW: &str = "POWER_LOSS_CHILD_HOW";

    fn record(how: &str) -> (Recorder, String) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let mut recorder = Recorder::new(&root, &[]);
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", "tracer::tests::child"])
            .env(DIR, &root)
            .env(HOW, how)
            .stdout(std::process::Stdio::null());
        assert!(recorder.run(&mut command).unwrap().success());
        let content = std::fs::read_to_string(root.join("b")).unwrap_or_default();
        (recorder, content)
    }

    /// Not a test by itself: what the traced process does.
    #[test]
    fn child() {
        let Ok(dir) = std::env::var(DIR) else { return };
        let path = |name: &str| CString::new(format!("{dir}/{name}")).unwrap();
        let mut options = std::fs::OpenOptions::new();
        // A mapping needs a file that can be read.
        options.read(true).write(true).create_new(true);
        let mut file = options.open(format!("{dir}/a")).unwrap();
        file.write_all(b"one").unwrap();
        let fd = file.as_raw_fd();
        let how = std::env::var(HOW).unwrap();
        // SAFETY: the arguments are valid for each call, and the mapping is
        // within the file.
        let result = unsafe {
            match how.as_str() {
                "raw" => {
                    std::thread::spawn(move || {
                        libc::syscall(libc::SYS_write, fd, c"two".as_ptr(), 3);
                        libc::syscall(libc::SYS_fsync, fd);
                    })
                    .join()
                    .unwrap();
                    let (from, to) = (path("a"), path("b"));
                    let cwd = libc::AT_FDCWD;
                    libc::syscall(libc::SYS_renameat2, cwd, from.as_ptr(), cwd, to.as_ptr(), 0)
                }
                "mmap" => {
                    let access = libc::PROT_READ;
                    libc::mmap(std::ptr::null_mut(), 3, access, libc::MAP_SHARED, fd, 0) as i64
                }
                "dsync" => {
                    let flags = libc::O_CREAT | libc::O_WRONLY | libc::O_DSYNC;
                    libc::open(path("c").as_ptr(), flags, 0o600).into()
                }
                "range" => libc::sync_file_range(fd, 0, 3, libc::SYNC_FILE_RANGE_WRITE).into(),
                "fork" => std::process::Command::new("true")
                    .status()
                    .unwrap()
                    .into_raw(),
                _ => panic!("unknown"),
            }
        };
        assert!(result >= 0, "{}", io::Error::last_os_error());
    }

    trait IntoRaw {
        fn into_raw(self) -> c_long;
    }

    impl IntoRaw for ExitStatus {
        fn into_raw(self) -> c_long {
            std::os::unix::process::ExitStatusExt::into_raw(self).into()
        }
    }

    #[test]
    fn calls_that_do_not_go_through_libc_are_seen() {
        let (recorder, content) = record("raw");
        assert_eq!(recorder.violations, [""; 0]);
        assert_eq!(content, "onetwo");
        assert_eq!(recorder.data, b"onetwo");
        let write = |offset| Event::Write {
            file: 0,
            offset,
            data: Blob { start: offset as usize, len: 3 },
        };
        assert_eq!(
            recorder.events,
            [
                Event::Create { path: "a".into(), file: 0 },
                write(0),
                write(3),
                Event::SyncBegin { sync: 0, target: Target::File(0) },
                Event::SyncEnd { sync: 0 },
                Event::Rename { from: "a".into(), to: "b".into() },
            ]
        );
    }

    #[test]
    fn calls_that_are_not_modelled_are_reported() {
        for (how, what) in [
            ("mmap", "mmap(MAP_SHARED)"),
            ("dsync", "O_DSYNC"),
            ("range", "sync_file_range"),
            ("fork", "started a process"),
        ] {
            let (recorder, _) = record(how);
            let violations = recorder.violations.join("; ");
            assert!(violations.contains(what), "{how}: {violations}");
        }
    }
}
