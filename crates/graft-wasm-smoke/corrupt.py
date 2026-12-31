#!/usr/bin/env python3
"""Corruption harness for the wasm32-wasip1 reader.

usage: corrupt.py <writer-bin> <reader.wasm> <workdir> [<commit-dir>...]

Builds two volumes natively (A: salt 0, B: salt 7, identical structure,
different page contents), then runs the wasm reader under node:wasi against
A and against many corrupted copies of A, and tabulates the outcomes.

Every file in each <commit-dir> is then served to the reader as a commit
object of volume A. run-smoke.sh passes the inputs that once made decoding
panic and the fuzz seed commits. The wasm reader is built with panic=abort, so
a panic there traps the module and takes the client down: every trap is a
failure, whatever the input.

reader exit codes: 0 accepted and correct, 2 rejected, 1 accepted but WRONG
data, 3 verified but an older head than written (log truncation). run-wasi.mjs
exits with 134 when the wasm module trapped.

Exits 1 if the pristine volume is not read correctly, if any input traps the
module, if a single-bit flip makes the reader return wrong data, or if a
served commit object is anything but rejected, or if a case of sections 2 and
3 ends in another way than the one given for it there. All of those must be
rejected but two: without its newest commit, or without one in the middle, a
log verifies as an older state of the volume, which a fresh client cannot tell
from the truth (see "TOFU Gap for Fresh Clients" in
docs/design-merkle-verification.md). The reader reports that as exit 3 when
the older state has fewer pages, and as exit 1 when it has as many, because
it then finds the first difference in a page.
"""
import concurrent.futures as cf, os, shutil, subprocess, sys, collections, re

writer, wasm, work = sys.argv[1:4]
commit_dirs = sys.argv[4:]
TRAP = 134  # run-wasi.mjs: the wasm module trapped
failures = []
here = os.path.dirname(os.path.abspath(__file__))
runner = os.path.join(here, "run-wasi.mjs")
shutil.rmtree(work, ignore_errors=True)
os.makedirs(work)

def make_volume(name, salt):
    d = os.path.join(work, name)
    os.makedirs(d)
    out = subprocess.run([writer, d, str(salt)], capture_output=True, text=True, check=True)
    return d, out.stdout.strip()

def run(d, log, mode="hydrate"):
    p = subprocess.run(["node", "--no-warnings", runner, wasm, d, log, mode],
                       capture_output=True, text=True)
    last = (p.stdout.strip().splitlines() or [""])[-1]
    err = p.stderr.strip().splitlines()
    if p.returncode == TRAP:
        failures.append(f"the module trapped on {d} ({mode}): {err[-1] if err else ''}")
    return p.returncode, last, (err[0] if err else "")

A, logA = make_volume("A", 0)
B, logB = make_volume("B", 7)

def files(d):
    ldir = os.path.join(d, "logs", os.listdir(os.path.join(d, "logs"))[0])
    sdir = os.path.join(ldir, "segments")
    segs = sorted((os.path.join(root, f) for root, _, files in os.walk(sdir) for f in files), reverse=True)
    cdir = os.path.join(ldir, "commits")
    # commit files are named by complemented LSN: fffffffffffffffe = LSN 1
    commits = sorted((os.path.join(cdir, f) for f in os.listdir(cdir)), reverse=True)
    return segs, commits

segsA, commitsA = files(A)
print("segments:", [os.path.basename(s) + f" ({os.path.getsize(s)}B)" for s in segsA])
print("commits (LSN1..4):", [f"{os.path.basename(c)} ({os.path.getsize(c)}B)" for c in commitsA])

def clone(tag):
    d = os.path.join(work, tag)
    shutil.copytree(A, d)
    return d

def show(title, res):
    print(f"{title}: exit={res[0]}  {res[1] or res[2]}")

REJECTED = (2,)
OLDER = (1, 3)  # an older state of the volume; see above

def expect(title, res, allowed=REJECTED):
    show(title, res)
    if res[0] not in allowed:
        failures.append(f"{title}: exit {res[0]}, not one of {allowed}: {res[1] or res[2]}")

print("\n== 1. pristine volume")
for mode in ("hydrate", "lazy"):
    res = run(A, logA, mode)
    show(f"A / {mode}", res)
    if res[0] != 0:
        failures.append(f"pristine volume not read correctly in {mode} mode: exit {res[0]}")

print("\n== 2. forged but structurally valid segment (segment from volume B swapped in)")
segsB, _ = files(B)
for i in range(3):
    for mode in ("hydrate", "lazy"):
        d = clone(f"forge{i}{mode}")
        s, _ = files(d)
        shutil.copyfile(segsB[i], s[i])
        expect(f"commit {i+1}'s segment replaced / {mode}", run(d, logA, mode))

print("\n== 3. truncated segment / missing segment / missing commit")
d = clone("trunc"); s, c = files(d)
open(s[0], "r+b").truncate(os.path.getsize(s[0]) // 2)
expect("segment 1 truncated to half", run(d, logA))
d = clone("noseg"); s, c = files(d); os.remove(s[1])
expect("segment 2 deleted", run(d, logA))
d = clone("nocommit3"); s, c = files(d); os.remove(c[3])
expect("latest commit (LSN 4) deleted (log tail truncation)", run(d, logA), OLDER)
d = clone("nocommit2"); s, c = files(d); os.remove(c[1])
expect("middle commit (LSN 2) deleted (gap)", run(d, logA), OLDER)
d = clone("swapcommit"); s, c = files(d)
shutil.copyfile(c[0], c[1])
expect("commit LSN 2 replaced by a copy of LSN 1", run(d, logA))
d = clone("swapcommitB"); s, cB = files(d)[0], files(B)[1]
shutil.copyfile(cB[1], files(d)[1][1])
expect("commit LSN 2 replaced by volume B's (other log) LSN 2", run(d, logA))

def flip_case(args):
    kind, idx, off, mode = args
    d = os.path.join(work, f"flip-{kind}{idx}-{off}-{mode}")
    shutil.copytree(A, d)
    s, c = files(d)
    path = (s if kind == "seg" else c)[idx]
    with open(path, "r+b") as f:
        f.seek(off); b = f.read(1)[0]; f.seek(off); f.write(bytes([b ^ 0x01]))
    r = run(d, logA, mode)
    shutil.rmtree(d)
    return f"{kind}/{mode}", idx, off, r

cases = []
for i, c in enumerate(commitsA):
    cases += [("commit", i, o, "hydrate") for o in range(os.path.getsize(c))]
for i, s in enumerate(segsA):
    n = os.path.getsize(s)
    step = max(1, n // 120)
    cases += [("seg", i, o, m) for o in sorted(set(list(range(0, n, step)) + [n - 1])) for m in ("hydrate", "lazy")]
print(f"\n== 4. single-bit flips: {len(cases)} cases (every byte of every commit; ~120 evenly spaced bytes of every segment, in both hydrate and lazy mode)")
tally = collections.Counter(); bad = []
by_kind = collections.defaultdict(collections.Counter)
reasons = collections.Counter()
with cf.ThreadPoolExecutor(max_workers=8) as ex:
    for kind, idx, off, (rc, last, err) in ex.map(flip_case, cases):
        if rc not in (0, 2, 3, TRAP):
            failures.append(f"bit flip in {kind} {idx} at byte {off}: exit {rc}: {last or err}")
        cls = {0: "accepted, data correct", 1: "ACCEPTED WRONG DATA", 2: "rejected", 3: "accepted older (truncated) log"}.get(rc, "trapped" if rc == TRAP else f"other({rc})")
        by_kind[kind][cls] += 1
        if rc == 2:
            reasons[re.sub(r"[0-9A-Za-z]{10,}-[0-9A-Za-z]{10,}", "<gid>", re.sub(r"\d+", "N", last))[:150]] += 1
        else:
            bad.append((kind, idx, off, rc, last or err))
for k, v in by_kind.items():
    print(f"{k}: {dict(v)}")
print("rejection reasons:")
for r, n in reasons.most_common():
    print(f"  {n:5d}  {r}")
print("non-rejected cases (first 40):")
for b in bad[:40]:
    print("  ", b)
print("TOTAL non-rejected:", len(bad))

def serve_commit(args):
    src, lsn_index, mode = args
    d = os.path.join(work, f"serve-{os.path.basename(os.path.dirname(src))}-{os.path.basename(src)}-{lsn_index}-{mode}")
    shutil.copytree(A, d)
    shutil.copyfile(src, files(d)[1][lsn_index])
    r = run(d, logA, mode)
    shutil.rmtree(d)
    return src, lsn_index, mode, r

served = [(os.path.join(cdir, f), i, m)
          for cdir in commit_dirs for f in sorted(os.listdir(cdir))
          for i in (0, 2) for m in ("hydrate", "lazy")]
if served:
    print(f"\n== 5. commit objects served in place of LSN 1 and of LSN 3: {len(served)} cases")
    outcome = collections.defaultdict(collections.Counter)
    with cf.ThreadPoolExecutor(max_workers=8) as ex:
        for src, lsn_index, mode, (rc, last, err) in ex.map(serve_commit, served):
            group = os.path.basename(os.path.dirname(src))
            if rc == 2:
                cls = "rejected"
            elif rc == TRAP:
                cls = "trapped"
            else:
                cls = "ACCEPTED" if rc in (0, 1, 3) else f"other({rc})"
                failures.append(f"served commit {src} as LSN {lsn_index + 1} ({mode}): exit {rc}: {last or err}")
            outcome[group][cls] += 1
    for group, counts in outcome.items():
        print(f"{group}: {dict(counts)}")

if failures:
    print(f"\nFAILED: {len(failures)}")
    for f in failures[:40]:
        print("  ", f)
    sys.exit(1)
print("\ncorruption harness: ok")
