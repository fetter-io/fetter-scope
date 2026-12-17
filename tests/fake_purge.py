"""A stand-in for fetter 5.5.0's `unpack-files ... write` and `purge-pattern`, for tests.

Two layouts, chosen by `-E`:
- python: `--origin <venv>`; the artifacts of `N-V` are `N-V.dist-info` (its files, then the
  directory) in the venv's site-packages.
- npm: `--origin <project>`; the artifact of `N-V` is `node_modules/N` when its `package.json`
  has version V (a directory, as fetter lists npm packages).
- go: `--origin <module>`; the site is `<module>/go.mod` and the artifact of `N-V` is
  `<module>/modcache/N-V` (standing in for the shared module cache).

`... unpack-files --pattern N-V write --delimiter D -o F` lists them; `... --log purge-pattern
--pattern N-V` deletes them, logging to stderr as fetter 5.5.0 does (`Removed "…"`, `Failed to
remove "…": …`, a note for the ecosystem, then the summary), and exits 1 when anything failed.
`FAKE_PURGE_EXTRA_SITE=<dir>` also reports that site (a venv that sees system packages);
`FAKE_PURGE_FAIL=1` makes every removal fail; `FAKE_PURGE_SKIP=1` keeps every package (as fetter
keeps an unpacked extension). Every invocation is appended to `$FAKE_PURGE_CALLS` when set.
"""
import json
import os
import shutil
import sys
from pathlib import Path

LOG = "fetter: [1765900000.0s         ] [fetter::unpack_report] [ThreadId(2)] "
NOTES = {"npm": "package-lock.json and node_modules/.package-lock.json still list them; "
                "`npm install` restores them, `npm uninstall <name>` updates the records"}


def arg(argv: list[str], name: str) -> str:
    return argv[argv.index(name) + 1]


def python_found(origin: Path, pattern: str) -> list[tuple[Path, list[Path]]]:
    sites = sorted(origin.glob("lib/python*/site-packages"))
    if extra := os.environ.get("FAKE_PURGE_EXTRA_SITE"):
        sites.append(Path(extra))
    out = []
    for s in sites:
        d = s / f"{pattern}.dist-info"
        if d.is_dir():
            out.append((s, sorted(d.iterdir()) + [d]))
    return out


def npm_found(origin: Path, pattern: str) -> list[tuple[Path, list[Path]]]:
    site = origin / "node_modules"
    name, _, version = pattern.rpartition("-")
    pj = site / name / "package.json"
    if pj.is_file() and json.loads(pj.read_text()).get("version") == version:
        return [(site, [site / name])]
    return []


def go_found(origin: Path, pattern: str) -> list[tuple[Path, list[Path]]]:
    d = origin / "modcache" / pattern
    return [(origin / "go.mod", [d])] if d.is_dir() else []


FOUND = {"npm": npm_found, "go": go_found}


def main(argv: list[str]) -> int:
    if calls := os.environ.get("FAKE_PURGE_CALLS"):
        with open(calls, "a") as f:
            f.write(" ".join(argv) + "\n")
    if "--version" in argv:
        print("fetter 5.5.0")
        return 0
    eco = arg(argv, "-E")
    origin = Path(arg(argv, "--origin"))
    pattern = arg(argv, "--pattern")
    found = FOUND.get(eco, python_found)(origin, pattern)
    if "unpack-files" in argv:
        delim = arg(argv, "--delimiter")
        lines = [delim.join(["Ecosystem", "Package", "Site", "Exists", "Artifacts"])]
        lines += [delim.join([eco, pattern, str(s), "true", str(a)])
                  for s, arts in found for a in arts]
        Path(arg(argv, "-o")).write_text("\n".join(lines) + "\n" if found else "")
        return 0
    if "purge-pattern" in argv:
        fail = os.environ.get("FAKE_PURGE_FAIL") == "1"
        skip = os.environ.get("FAKE_PURGE_SKIP") == "1"
        removed = failed = 0
        for _, arts in found:
            if skip:
                continue
            bad = False
            for a in arts:
                if fail:
                    print(f'{LOG}Failed to remove "{a}": Permission denied (os error 13)',
                          file=sys.stderr)
                    bad = True
                    continue
                shutil.rmtree(a) if a.is_dir() else a.unlink()
                print(f'{LOG}Removed "{a}"', file=sys.stderr)
            failed += bad
            removed += not bad
        if removed and eco in NOTES:
            print(f"fetter: {eco}: {NOTES[eco]}", file=sys.stderr)
        print(f"fetter: purge: {removed} removed, {len(found) if skip else 0} skipped, "
              f"{failed} failed", file=sys.stderr)
        if failed:
            print(f"fetter: {failed} package(s) could not be fully removed", file=sys.stderr)
            return 1
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
