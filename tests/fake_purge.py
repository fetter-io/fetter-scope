"""A stand-in for fetter's `unpack-files ... write` and `purge-pattern` on a Python venv, for tests.

`fetter -E python --origin <venv> --cache-duration 0 unpack-files --pattern N-V write --delimiter D -o F`
writes the artifacts of `N-V.dist-info` (its files, then the directory) in the venv's
site-packages; `... --log purge-pattern --pattern N-V` deletes them, logging to stderr as fetter
does. `FAKE_PURGE_EXTRA_SITE=<dir>` also reports that site (a venv that sees system packages);
`FAKE_PURGE_FAIL=1` makes every removal fail. Every invocation is appended to
`$FAKE_PURGE_CALLS` when set.
"""
import os
import shutil
import sys
from pathlib import Path


def arg(argv: list[str], name: str) -> str:
    return argv[argv.index(name) + 1]


def artifacts(site: Path, pattern: str) -> list[Path]:
    d = site / f"{pattern}.dist-info"
    return sorted(p for p in d.iterdir()) + [d] if d.is_dir() else []


def main(argv: list[str]) -> int:
    if calls := os.environ.get("FAKE_PURGE_CALLS"):
        with open(calls, "a") as f:
            f.write(" ".join(argv) + "\n")
    if "--version" in argv:
        print("fetter 5.1.0")
        return 0
    origin = Path(arg(argv, "--origin"))
    pattern = arg(argv, "--pattern")
    sites = sorted(origin.glob("lib/python*/site-packages"))
    if extra := os.environ.get("FAKE_PURGE_EXTRA_SITE"):
        sites.append(Path(extra))
    found = [(s, a) for s in sites for a in artifacts(s, pattern)]
    if "unpack-files" in argv:
        delim = arg(argv, "--delimiter")
        lines = [delim.join(["Ecosystem", "Package", "Site", "Exists", "Artifacts"])]
        lines += [delim.join(["python", pattern, str(s), "true", str(a)]) for s, a in found]
        Path(arg(argv, "-o")).write_text("\n".join(lines) + "\n" if found else "")
        return 0
    if "purge-pattern" in argv:
        fail = os.environ.get("FAKE_PURGE_FAIL") == "1"
        for _, a in found:
            kind = "directory" if a.is_dir() else "file"
            if fail:
                print(f'fetter: [0s] [fetter::unpack_report] Failed to remove {kind} "{a}": '
                      "Permission denied (os error 13)", file=sys.stderr)
                continue
            shutil.rmtree(a) if a.is_dir() else a.unlink()
            print(f'fetter: [0s] [fetter::unpack_report] Removing {kind}: "{a}"', file=sys.stderr)
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
