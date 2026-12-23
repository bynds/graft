#!/usr/bin/env python3
"""Rebuilds, checks and updates the vendored crates.

Each crate in vendor/ is the upstream sources named in vendor/sources.toml
with the patches in vendor/patches/<crate>/ applied in order.

    vendor/vendor.py check [crate...]
        Rebuild each crate in a temporary directory and compare it with
        vendor/<crate>. Fails if they differ. CI runs this.

    vendor/vendor.py rebuild [crate...]
        Replace vendor/<crate> with the rebuilt crate.

    vendor/vendor.py record <crate> -m <message>
        After editing vendor/<crate> by hand: add the changes as a new patch
        at the end of the crate's series.

    vendor/vendor.py update <crate> <version> [--commit <sha>]
        Move a crate to a new upstream version: fetch it, apply the series
        to it by rebasing, and on success write vendor/<crate>,
        the refreshed patches and sources.toml. If a patch conflicts, the
        work directory is kept; resolve it there with `git rebase` and run
        `vendor/vendor.py update <crate> --resume <dir>`.
        If the new version has another layout, change `keep`, `from_git` or
        `git_subdir` in sources.toml first: the current version is still
        built from the committed entry.

    vendor/vendor.py outdated
        List crates for which crates.io has a newer release.

This tool only reads from upstream (crates.io downloads and git fetches).
Needs Python 3.11 or later, git, and network access.
"""

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import urllib.request
from pathlib import Path

VENDOR = Path(__file__).resolve().parent
REPO = VENDOR.parent
SOURCES = VENDOR / "sources.toml"
PATCHES = VENDOR / "patches"
USER_AGENT = "graft-vendor-tool"
# Left behind by the crates' test suites; ignored by git and by `check`.
IGNORED = {".test", ".hegel"}
GIT_IDENTITY = [
    "-c", "user.name=vendor",
    "-c", "user.email=vendor@localhost",
    "-c", "commit.gpgsign=false",
    "-c", "core.autocrlf=false",
    "-c", "core.fileMode=true",
    "-c", "init.defaultBranch=main",
    "-c", "advice.detachedHead=false",
]


class Failure(Exception):
    pass


def git(cwd, *args, check=True, capture=False):
    result = subprocess.run(
        ["git", *GIT_IDENTITY, *args],
        cwd=cwd,
        # Never fall through to a repository above the directory worked in.
        env={**os.environ, "GIT_CEILING_DIRECTORIES": str(Path(cwd).resolve().parent)},
        check=False,
        text=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
    )
    if check and result.returncode != 0:
        detail = (result.stderr or "").strip()
        raise Failure(f"git {' '.join(args)} failed in {cwd}" + (f": {detail}" if detail else ""))
    return result


def load_sources():
    with open(SOURCES, "rb") as file:
        return tomllib.load(file)


def committed_source(crate, source):
    """The entry of a crate as committed. `update` rebuilds the current version
    from it, so that a changed layout (`keep`, `from_git`, `git_subdir`) can be
    written into sources.toml for the new version before the update."""
    shown = git(REPO, "show", f"HEAD:{SOURCES.relative_to(REPO).as_posix()}", check=False, capture=True)
    if shown.returncode != 0:
        return source
    committed = tomllib.loads(shown.stdout).get(crate, source)
    # An update that is not committed yet: its entry is the current one.
    return committed if committed["version"] == source["version"] else source


def source_of(sources, crate):
    if crate not in sources:
        raise Failure(f"{crate} is not in {SOURCES.name} (known: {', '.join(sources)})")
    return sources[crate]


def http_get(url):
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=120) as response:
        return response.read()


def fetch_crate(crate, version, sha256, dest):
    """Unpacks the crates.io release into dest. Returns its sha256 and the
    upstream commit the release records, if any."""
    data = http_get(f"https://static.crates.io/crates/{crate}/{crate}-{version}.crate")
    digest = hashlib.sha256(data).hexdigest()
    if sha256 is not None and digest != sha256:
        raise Failure(f"{crate} {version}: sha256 is {digest}, {SOURCES.name} says {sha256}")
    prefix = f"{crate}-{version}/"
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for member in archive.getmembers():
            if not member.name.startswith(prefix):
                raise Failure(f"{crate} {version}: unexpected path {member.name} in the release")
        archive.extractall(dest, filter="data")
    unpacked = dest / f"{crate}-{version}"
    commit = None
    info = unpacked / ".cargo_vcs_info.json"
    if info.exists():
        commit = json.loads(info.read_text()).get("git", {}).get("sha1")
    return unpacked, digest, commit


def fetch_git(url, commit, dest):
    """Checks out one commit of an upstream repository into dest."""
    dest.mkdir(parents=True)
    git(dest, "init", "-q")
    git(dest, "fetch", "-q", "--depth", "1", url, commit, capture=True)
    git(dest, "checkout", "-q", "FETCH_HEAD")
    head = git(dest, "rev-parse", "HEAD", capture=True).stdout.strip()
    if head != commit:
        raise Failure(f"{url}: fetched {head}, wanted {commit}")
    return dest


def commit_of_tag(url, version):
    """The commit of the release tag `v<version>` in an upstream repository."""
    listing = git(REPO, "ls-remote", "--tags", url, f"refs/tags/v{version}*", capture=True).stdout
    found = dict(reversed(line.split("\t")) for line in listing.splitlines())
    # An annotated tag lists the commit it points to as `<tag>^{}`.
    for name in (f"refs/tags/v{version}^{{}}", f"refs/tags/v{version}"):
        if name in found:
            return found[name]
    raise Failure(f"{url} has no tag v{version}; pass --commit")


def copy_path(source, destination):
    if not source.exists():
        raise Failure(f"upstream has no {source.name} (looked for {source})")
    if source.is_dir():
        shutil.copytree(source, destination, symlinks=True)
    else:
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, destination)


def pristine(crate, source, work, version=None, sha256="from-sources", commit=None):
    """Builds the unmodified upstream tree of a crate in work/pristine.
    Returns (tree, sha256, commit)."""
    version = version or source["version"]
    if sha256 == "from-sources":
        sha256 = source.get("sha256")
    commit = commit or (source.get("commit") if version == source["version"] else None)
    tree = work / "pristine"
    tree.mkdir()
    digest = None
    if source.get("crates_io", False):
        unpacked, digest, recorded = fetch_crate(crate, version, sha256, work / "crate")
        commit = commit or recorded
        root = unpacked
    else:
        root = None
    checkout = None
    if root is None or source.get("from_git"):
        if not commit:
            raise Failure(f"{crate} {version}: the upstream commit is not known; pass --commit")
        checkout = fetch_git(source["git"], commit, work / "git")
        if root is None:
            root = checkout / source.get("git_subdir", "")
    for name in source["keep"]:
        copy_path(root / name, tree / name)
    for entry in source.get("from_git", []):
        origin, _, destination = (part.strip() for part in entry.partition("="))
        copy_path(checkout / origin, tree / (destination or origin))
    return tree, digest, commit


def series_of(crate):
    directory = PATCHES / crate
    return sorted(directory.glob("*.patch")) if directory.is_dir() else []


def start_repo(tree, message):
    git(tree, "init", "-q")
    # Also for the `git rebase --continue` that is run by hand after a conflict:
    # git refuses to commit without an identity.
    for key, _, value in (setting.partition("=") for setting in GIT_IDENTITY[1::2]):
        git(tree, "config", key, value)
    git(tree, "add", "-A", "-f")
    git(tree, "commit", "-q", "--allow-empty", "-m", message)


def apply_series(tree, patches):
    """Applies the patches as commits. Returns False if one conflicts."""
    if not patches:
        return True
    flags = ["--committer-date-is-author-date", "--keep-cr", "--whitespace=nowarn", "-q"]
    result = git(tree, "am", *flags, *[str(patch) for patch in patches], check=False, capture=True)
    if result.returncode != 0:
        sys.stderr.write(result.stdout or "")
        sys.stderr.write(result.stderr or "")
        return False
    return True


def build(crate, source, work):
    """pristine + series, as a git repository in work/pristine."""
    tree, _, _ = pristine(crate, source, work)
    start_repo(tree, f"{crate} {source['version']} (upstream)")
    if not apply_series(tree, series_of(crate)):
        raise Failure(f"{crate}: the patches do not apply to {source['version']}")
    return tree


def files_of(root):
    found = {}
    for directory, names, files in os.walk(root):
        names[:] = [name for name in names if name != ".git" and name not in IGNORED]
        for name in files:
            path = Path(directory) / name
            found[path.relative_to(root).as_posix()] = path
    return found


def differences(expected, actual):
    left, right = files_of(expected), files_of(actual)
    report = []
    for name in sorted(set(left) | set(right)):
        if name not in right:
            report.append(f"missing: {name}")
        elif name not in left:
            report.append(f"not from upstream or a patch: {name}")
        elif left[name].read_bytes() != right[name].read_bytes():
            report.append(f"differs: {name}")
        elif os.access(left[name], os.X_OK) != os.access(right[name], os.X_OK):
            report.append(f"executable bit differs: {name}")
    return report


def export(tree, destination):
    """Replaces destination with the files of tree (without .git)."""
    if destination.exists():
        for child in destination.iterdir():
            if child.name in IGNORED or child.name == ".git":
                continue
            shutil.rmtree(child) if child.is_dir() and not child.is_symlink() else child.unlink()
    destination.mkdir(parents=True, exist_ok=True)
    for child in tree.iterdir():
        # `record` exports from vendor/<crate>, where test suites leave files.
        if child.name in IGNORED or child.name == ".git":
            continue
        target = destination / child.name
        shutil.copytree(child, target, symlinks=True) if child.is_dir() else shutil.copy2(child, target)


def write_series(tree, crate):
    """Writes the commits after the first one as vendor/patches/<crate>/."""
    directory = PATCHES / crate
    if directory.exists():
        shutil.rmtree(directory)
    directory.mkdir(parents=True)
    root = git(tree, "rev-list", "--max-parents=0", "HEAD", capture=True).stdout.strip()
    git(
        tree, "format-patch", "-q", "--zero-commit", "--no-signature", "--no-numbered",
        "--full-index", "--binary", "--no-stat", "-o", str(directory), f"{root}..HEAD",
    )


def plural(count, one, many):
    return f"{count} {one if count == 1 else many}"


def chosen(sources, names):
    for name in names:
        source_of(sources, name)
    return names or list(sources)


def command_check(arguments):
    sources = load_sources()
    failed = False
    for crate in chosen(sources, arguments.crates):
        with tempfile.TemporaryDirectory(prefix="vendor-") as work:
            tree = build(crate, sources[crate], Path(work))
            report = differences(tree, VENDOR / crate)
        if report:
            failed = True
            print(f"{crate}: vendor/{crate} is not upstream {sources[crate]['version']} plus its patches:")
            for line in report[:50]:
                print(f"  {line}")
            if len(report) > 50:
                print(f"  ... and {len(report) - 50} more")
        else:
            count = plural(len(series_of(crate)), "patch", "patches")
            print(f"{crate}: ok ({sources[crate]['version']} plus {count})")
    if failed:
        print(
            "\nTo keep a change made in vendor/: vendor/vendor.py record <crate> -m <message>\n"
            "To discard it: vendor/vendor.py rebuild <crate>"
        )
        return 1
    return 0


def command_rebuild(arguments):
    sources = load_sources()
    for crate in chosen(sources, arguments.crates):
        with tempfile.TemporaryDirectory(prefix="vendor-") as work:
            export(build(crate, sources[crate], Path(work)), VENDOR / crate)
        print(f"{crate}: rebuilt")
    return 0


def command_record(arguments):
    sources = load_sources()
    crate = arguments.crate
    source = source_of(sources, crate)
    with tempfile.TemporaryDirectory(prefix="vendor-") as work:
        tree = build(crate, source, Path(work))
        export(VENDOR / crate, tree)
        git(tree, "add", "-A", "-f")
        if git(tree, "diff", "--cached", "--quiet", check=False).returncode == 0:
            print(f"{crate}: nothing to record")
            return 0
        git(tree, "commit", "-q", "-m", arguments.message)
        write_series(tree, crate)
    print(f"{crate}: recorded as {series_of(crate)[-1].relative_to(REPO)}")
    return 0


def replace_in_sources(crate, changes):
    """Rewrites `key = "value"` lines in one crate's table of sources.toml."""
    lines = SOURCES.read_text().splitlines(keepends=True)
    inside = False
    done = set()
    for index, line in enumerate(lines):
        header = re.match(r"\[(.+)\]\s*$", line)
        if header:
            inside = header.group(1) == crate
            continue
        if not inside:
            continue
        match = re.match(r"(\w+)\s*=", line)
        if match and match.group(1) in changes:
            key = match.group(1)
            lines[index] = f'{key} = "{changes[key]}"\n'
            done.add(key)
    missing = set(changes) - done
    if missing:
        raise Failure(f"{SOURCES.name}: [{crate}] has no {', '.join(sorted(missing))}")
    SOURCES.write_text("".join(lines))


def command_update(arguments):
    sources = load_sources()
    crate = arguments.crate
    source = source_of(sources, crate)
    state_name = ".vendor-update.json"

    if arguments.resume:
        work = Path(arguments.resume).resolve()
        tree = work / "pristine"
        state = json.loads((work / state_name).read_text())
        if state["crate"] != crate:
            raise Failure(f"{work} holds an update of {state['crate']}, not {crate}")
        if any((tree / ".git" / name).exists() for name in ("rebase-merge", "rebase-apply")):
            raise Failure(f"a patch is still being applied in {tree}: finish with `git rebase --continue`")
        # After `git rebase --abort` the series is on the old release again.
        if git(tree, "merge-base", "--is-ancestor", "new-upstream", "HEAD", check=False).returncode != 0:
            raise Failure(f"the series in {tree} is not on {state['version']}: "
                          "run `git rebase --onto new-upstream old-upstream series` there")
        if git(tree, "status", "--porcelain", capture=True).stdout.strip():
            raise Failure(f"{tree} has changes that are not committed, so no patch would contain them")
    else:
        if not arguments.version:
            raise Failure("update needs a version (or --resume <dir>)")
        if not arguments.commit and not source.get("crates_io", False):
            arguments.commit = commit_of_tag(source["git"], arguments.version)
        if arguments.version == source["version"] and not arguments.commit:
            raise Failure(f"{crate} is already at {arguments.version}")
        work = Path(tempfile.mkdtemp(prefix=f"vendor-update-{crate}-"))
        # The current upstream tree goes into the repository first, so that
        # git has the blobs a three-way merge of the patches starts from.
        old_work = work / "old"
        old_work.mkdir()
        old_tree, _, _ = pristine(crate, committed_source(crate, source), old_work)
        new_work = work / "new"
        new_work.mkdir()
        new_tree, digest, commit = pristine(
            crate, source, new_work, version=arguments.version, sha256=None, commit=arguments.commit
        )
        tree = work / "pristine"
        shutil.move(old_tree, tree)
        # The current upstream with the current series, then the new upstream
        # as a separate root, and the series rebased from one onto the other.
        start_repo(tree, f"{crate} {source['version']} (upstream)")
        git(tree, "tag", "old-upstream")
        if not apply_series(tree, series_of(crate)):
            raise Failure(f"{crate}: the patches do not apply to {source['version']}")
        git(tree, "branch", "-q", "series")
        git(tree, "checkout", "-q", "--orphan", "new-upstream")
        export(new_tree, tree)
        git(tree, "add", "-A", "-f")
        git(tree, "commit", "-q", "--allow-empty", "-m", f"{crate} {arguments.version} (upstream)")
        state = {"crate": crate, "version": arguments.version, "sha256": digest, "commit": commit,
                 "old_commit": source.get("commit")}
        (work / state_name).write_text(json.dumps(state))
        result = git(tree, "rebase", "--onto", "new-upstream", "old-upstream", "series",
                     check=False, capture=True)
        if result.returncode != 0:
            sys.stderr.write(result.stdout or "")
            sys.stderr.write(result.stderr or "")
            print(
                f"\n{crate}: a patch does not apply to {arguments.version}.\n"
                f"Resolve it in {tree} (edit, `git add`, `git rebase --continue`;\n"
                f"`git rebase --skip` drops a patch that upstream made unnecessary), then run:\n"
                f"  vendor/vendor.py update {crate} --resume {work}",
                file=sys.stderr,
            )
            return 2

    write_series(tree, crate)
    export(tree, VENDOR / crate)
    changes = {"version": state["version"]}
    if state.get("sha256"):
        changes["sha256"] = state["sha256"]
    if state.get("commit"):
        changes["commit"] = state["commit"]
    replace_in_sources(crate, changes)
    old_commit, new_commit = state.get("old_commit"), state.get("commit")
    for pin in source.get("pins", []):
        path = REPO / pin
        text = path.read_text()
        if old_commit and new_commit and old_commit in text:
            path.write_text(text.replace(old_commit, new_commit))
            print(f"{crate}: updated the pinned revision in {pin}")
        else:
            print(f"{crate}: {pin} does not name {old_commit}; update its pin by hand")
    shutil.rmtree(work, ignore_errors=True)
    print(
        f"{crate}: now {state['version']} plus {plural(len(series_of(crate)), 'patch', 'patches')}.\n"
        f"Next: update Cargo.lock (`cargo update -p {crate}` or a build), run the checks that\n"
        f"vendor/README.md lists for {crate}, and review `git diff`."
    )
    return 0


def command_outdated(arguments):
    sources = load_sources()
    found = False
    for crate, source in sources.items():
        data = json.loads(http_get(f"https://crates.io/api/v1/crates/{crate}"))
        latest = data["crate"]["max_stable_version"]
        if latest != source["version"]:
            found = True
            print(f"{crate} {source['version']} -> {latest}")
    if not found:
        print("all vendored crates are at the latest release")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check")
    check.add_argument("crates", nargs="*")
    check.set_defaults(run=command_check)
    rebuild = commands.add_parser("rebuild")
    rebuild.add_argument("crates", nargs="*")
    rebuild.set_defaults(run=command_rebuild)
    record = commands.add_parser("record")
    record.add_argument("crate")
    record.add_argument("-m", "--message", required=True)
    record.set_defaults(run=command_record)
    update = commands.add_parser("update")
    update.add_argument("crate")
    update.add_argument("version", nargs="?")
    update.add_argument("--commit")
    update.add_argument("--resume", metavar="DIR")
    update.set_defaults(run=command_update)
    outdated = commands.add_parser("outdated")
    outdated.set_defaults(run=command_outdated)
    arguments = parser.parse_args()
    try:
        return arguments.run(arguments)
    except Failure as failure:
        print(f"error: {failure}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
