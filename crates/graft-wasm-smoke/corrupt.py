#!/usr/bin/env python3
"""Corruption harness: the wasm reader must reject every damaged remote.

usage: corrupt.py <reader.wasm> <good-remote> <good-expected> <other-remote> <report.json>

For a copy of the good remote with exactly one mutation applied, run the
reader under node:wasi and classify the outcome by exit code:
  rejected   (10)   Graft returned an error
  accepted   (0)    reader returned the CORRECT pages (damage had no effect
                    on anything the reader looked at, or was undetected but
                    harmless); each one is listed in the report
  WRONG DATA (11)   reader returned pages that differ  <- must never happen
  rollback   (12)   valid but shorter log (a tail commit was deleted)
  crash      (other) panic / trap / signal; not silent acceptance, but reported
Mutations: every bit of every commit object; every byte (one bit, rotating)
of segments in the first/last 256 bytes and every 7th byte between; the same
set in lazy mode at stride 31; truncation, extension and deletion of every
object; and forged objects taken from a second volume (other-remote).
"""
import concurrent.futures as cf
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
RUN = os.path.join(HERE, "js", "run-wasi.mjs")
wasm, good, expected, other, report = sys.argv[1:6]
QUICK = os.environ.get("CORRUPT_QUICK") == "1"  # sample instead of exhaustive


def objects(root):
    out = []
    for d, _, files in os.walk(root):
        for f in files:
            p = os.path.join(d, f)
            rel = os.path.relpath(p, root)
            if rel.startswith(".tmp"):
                continue
            out.append(rel)
    return sorted(out)


GOOD = objects(good)
OTHER = objects(other)
commits = [o for o in GOOD if "/commits/" in o]
segments = [o for o in GOOD if o.startswith("segments/")]


def run_case(case):
    kind, mode, edits = case
    tmp = tempfile.mkdtemp(prefix="corrupt-")
    try:
        root = os.path.join(tmp, "remote")
        shutil.copytree(good, root)
        for e in edits:
            p = os.path.join(root, e["path"])
            if e["op"] == "flip":
                with open(p, "r+b") as f:
                    f.seek(e["off"])
                    b = f.read(1)[0]
                    f.seek(e["off"])
                    f.write(bytes([b ^ (1 << e["bit"])]))
            elif e["op"] == "truncate":
                os.truncate(p, e["len"])
            elif e["op"] == "append":
                with open(p, "ab") as f:
                    f.write(b"\0")
            elif e["op"] == "delete":
                os.remove(p)
            elif e["op"] == "replace":
                os.makedirs(os.path.dirname(p), exist_ok=True)
                shutil.copyfile(e["src"], p)
        r = subprocess.run(
            ["node", RUN, wasm, "--dir", f"/remote={root}", "--dir", f"/expected={expected}",
             "--", mode, "/remote", "/expected"],
            capture_output=True, text=True, timeout=120)
        code = r.returncode
        # A signal (negative code) under N parallel node processes is node
        # running out of address space, not the reader's verdict: retry alone.
        retries = 0
        while code < 0 and retries < 2:
            retries += 1
            r = subprocess.run(
                ["node", RUN, wasm, "--dir", f"/remote={root}", "--dir", f"/expected={expected}",
                 "--", mode, "/remote", "/expected"],
                capture_output=True, text=True, timeout=120)
            code = r.returncode
        msg = ""
        for line in r.stderr.splitlines():
            if line.startswith(("REJECTED", "WRONG", "FAIL", "ROLLBACK", "thread")):
                msg = line[:160]
                break
        return kind, mode, edits, code, msg
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


cases = []
size = lambda rel: os.path.getsize(os.path.join(good, rel))
for rel in commits:
    for off in range(size(rel)):
        for bit in range(8):
            if QUICK and (off * 8 + bit) % 11:
                continue
            cases.append(("commit-bitflip", "full", [dict(op="flip", path=rel, off=off, bit=bit)]))
for rel in segments:
    n = size(rel)
    offs = sorted(set(list(range(min(256, n))) + list(range(max(0, n - 256), n)) + list(range(0, n, 7))))
    for i, off in enumerate(offs):
        if QUICK and off % 53 and off > 16:
            continue
        cases.append(("segment-bitflip", "full", [dict(op="flip", path=rel, off=off, bit=i % 8)]))
        if off % 31 == 0:
            cases.append(("segment-bitflip", "lazy", [dict(op="flip", path=rel, off=off, bit=(i + 3) % 8)]))
for rel in GOOD:
    n = size(rel)
    for mode in ("full", "lazy"):
        for ln in sorted({0, 1, n // 2, n - 1}):
            cases.append(("truncate", mode, [dict(op="truncate", path=rel, len=ln)]))
        cases.append(("extend", mode, [dict(op="append", path=rel)]))
        cases.append(("delete", mode, [dict(op="delete", path=rel)]))
# forged objects from another volume
oc = [o for o in OTHER if "/commits/" in o]
os_ = [o for o in OTHER if o.startswith("segments/")]
for i, rel in enumerate(commits):
    for mode in ("full", "lazy"):
        cases.append(("forged-commit", mode, [dict(op="replace", path=rel, src=os.path.join(other, oc[i]))]))
for i, rel in enumerate(segments):
    for mode in ("full", "lazy"):
        cases.append(("forged-segment", mode, [dict(op="replace", path=rel, src=os.path.join(other, os_[i]))]))
for mode in ("full", "lazy"):
    cases.append(("forged-all-commits", mode, [dict(op="replace", path=r, src=os.path.join(other, oc[i])) for i, r in enumerate(commits)]))
    cases.append(("swap-segments", mode, [dict(op="replace", path=segments[0], src=os.path.join(good, segments[1])),
                                         dict(op="replace", path=segments[1], src=os.path.join(good, segments[0]))]))
    cases.append(("swap-commits", mode, [dict(op="replace", path=commits[0], src=os.path.join(good, commits[1])),
                                        dict(op="replace", path=commits[1], src=os.path.join(good, commits[0]))]))

print(f"{len(cases)} cases", flush=True)
tally, accepted, wrong, crashed, rollbacks = {}, [], [], [], []
with cf.ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as ex:
    for done, (kind, mode, edits, code, msg) in enumerate(ex.map(run_case, cases, chunksize=8)):
        verdict = {10: "rejected", 0: "accepted", 11: "WRONG DATA", 12: "rollback"}.get(code, "crash")
        tally[(kind, mode, verdict)] = tally.get((kind, mode, verdict), 0) + 1
        rec = dict(kind=kind, mode=mode, edits=[{k: v for k, v in e.items() if k != "src"} for e in edits], code=code, msg=msg)
        if verdict == "accepted":
            accepted.append(rec)
        elif verdict == "rollback":
            rollbacks.append(rec)
        elif verdict == "WRONG DATA":
            wrong.append(rec)
        elif verdict == "crash":
            crashed.append(rec)
        if done % 2000 == 0:
            print(f"  {done}/{len(cases)}", flush=True)

print()
for (kind, mode, verdict), n in sorted(tally.items()):
    print(f"{kind:20s} {mode:5s} {verdict:10s} {n}")
print(f"\naccepted-with-correct-data: {len(accepted)}   rollbacks: {len(rollbacks)}   WRONG DATA: {len(wrong)}   crashes: {len(crashed)}")
json.dump(dict(total=len(cases), accepted=accepted, rollbacks=rollbacks, wrong=wrong, crashed=crashed,
               tally={f"{k[0]}|{k[1]}|{k[2]}": v for k, v in tally.items()}), open(report, "w"), indent=1)
sys.exit(1 if wrong or crashed else 0)
