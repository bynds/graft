//! Power cuts for the native build of Graft's local store. See the README.

#[cfg(target_os = "linux")]
mod check;
#[cfg(target_os = "linux")]
mod disk;
#[cfg(target_os = "linux")]
mod engine;
#[cfg(target_os = "linux")]
mod explore;
#[cfg(target_os = "linux")]
mod full;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod record;
#[cfg(target_os = "linux")]
mod script;
#[cfg(target_os = "linux")]
mod sql;
#[cfg(target_os = "linux")]
mod trace;
#[cfg(target_os = "linux")]
mod tracer;
#[cfg(target_os = "linux")]
mod workload;

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    linux::main()
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("this program records system calls with ptrace, and runs on Linux only");
    std::process::exit(2);
}
