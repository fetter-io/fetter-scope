"""Purging an installed package from one site with fetter's `purge-pattern`.

fetter's `purge-pattern --pattern P` removes every package matching P (`name-version`, glob) from
every installed site its scan finds, without asking and without a dry run. fetter-scope therefore
narrows the scan to one origin and one ecosystem (`-E <eco> --origin <origin>`), previews exactly
what would be removed with `unpack-files` under the same scope, and purges only when the preview
names the chosen site and nothing else.

The only ecosystem-specific step is mapping a site to the origin that scopes fetter to it, so
ecosystems are added in one place, `PURGEABLE`: the first fetter version whose `purge-pattern`
removes that ecosystem's packages, and its scoper (site → `Scope`). Everything else here and in
the TUI is ecosystem-agnostic. fetter 5.1.0 through 5.4.1 purge Python packages only.
"""
import asyncio
import os
import re
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

PREVIEW_DELIMITER = "\t"
# fetter displays paths under the home of the user running it as `~/…` (`PathShared` Display),
# in its event stream and in `unpack-files` output alike; events name that user (`system.username`)
TIMEOUT = 120.0                     # seconds for a preview or a purge


@dataclass(frozen=True)
class Scope:
    """How fetter is made to touch one site only."""
    origin: Path                    # passed as `-E <ecosystem> --origin <origin>`
    owned: tuple[Path, ...]         # paths that must be the user's own (fetter reads or runs them)


Scoper = Callable[[Path], "Scope | str"]    # a site → its Scope, or why it cannot be scoped


@dataclass(frozen=True)
class Support:
    since: tuple[int, int, int]     # the first fetter version whose purge-pattern removes it
    scope: Scoper


def python_scope(site: Path) -> Scope | str:
    """A site inside a virtual environment is scoped by the venv (the nearest ancestor holding
    `pyvenv.cfg`). fetter runs the venv's interpreter, so it must be the user's own. A site
    outside a venv cannot be scoped: an interpreter's origin spans several sites."""
    for d in (site, *site.parents):
        if (d / "pyvenv.cfg").is_file():
            exe = d / "bin" / "python3"
            if not exe.exists() and not exe.is_symlink():
                return f"no interpreter in the virtual environment {d}"
            return Scope(d, (d, exe))
    return "not in a virtual environment (fetter can scope a purge to a venv only)"


# Add an ecosystem when fetter's purge-pattern supports it: its first fetter version, and a
# scoper mapping one of its sites to the origin that limits fetter to that site.
PURGEABLE: dict[str, Support] = {
    "python": Support((5, 0, 0), python_scope),
}


def current_user() -> str:
    try:
        import pwd
        return pwd.getpwuid(os.geteuid()).pw_name
    except (ImportError, KeyError):
        return os.environ.get("USER") or os.environ.get("USERNAME") or ""


def local(path: str) -> str:
    """A path as fetter displays it (`~/…` under its user's home), made absolute for this user."""
    return os.path.realpath(os.path.expanduser(path)) if path else path


def version_tuple(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3]) or (0,)


def supported(fetter_version: str) -> list[str]:
    """The ecosystems the running fetter can purge."""
    have = version_tuple(fetter_version)
    return sorted(eco for eco, s in PURGEABLE.items() if have >= s.since)


@dataclass(frozen=True)
class Target:
    ecosystem: str
    name: str
    version: str
    site: str

    @property
    def pattern(self) -> str:
        return f"{self.name}-{self.version}"      # how fetter names a package (`Package` Display)


@dataclass(frozen=True)
class Plan:
    target: Target
    scope: Scope
    preview_cmd: list[str]          # ends with `-o`; the output file is appended
    purge_cmd: list[str]


def scoped_args(binary: Path | str, args: list[str] | tuple[str, ...], ecosystem: str,
                origin: Path) -> list[str]:
    """fetter's command line narrowed to one ecosystem and origin, without caches. Of the
    configured global args only `--user-site` is kept, since it decides which sites an origin
    has (an allow list: discovery flags such as `--root` take several values, so removing them
    by name is not reliable; a cache directory is not needed with caching off)."""
    keep = [a for a in args if a == "--user-site"]
    return [str(binary), *keep, "-E", ecosystem, "--origin", str(origin), "--cache-duration", "0"]


def check(target: Target, fetter_version: str, binary: Path | str | None,
          args: list[str] | tuple[str, ...] = (), uid: int | None = None,
          stream_user: str | None = None) -> Plan | str:
    """A Plan to purge `target`, or the reason it cannot be purged. `stream_user` is the user
    whose fetter reported the site: a `~/…` site is under that user's home, so it is only
    resolved when that is the user running fetter-scope."""
    support = PURGEABLE.get(target.ecosystem)
    can = supported(fetter_version)
    if support is None or target.ecosystem not in can:
        if support is not None:
            need = ".".join(map(str, support.since))
            return f"{target.ecosystem} needs fetter {need} or later (this is {fetter_version or '?'})"
        if not can:
            return f"fetter {fetter_version or '(version unknown)'} cannot purge packages"
        return (f"fetter {fetter_version} purges {', '.join(can)} only, "
                f"not {target.ecosystem or 'this'}")
    if binary is None:
        return "no fetter binary (see `fetter-scope check`)"
    if not target.version:
        return "no installed version (the package was removed)"
    if not target.site:
        return "the site is not known (recorded by a fetter before 5.1.0)"
    if target.site.startswith("~") and stream_user and stream_user != current_user():
        return (f"{target.site} is under {stream_user}'s home (reported by their fetter), "
                f"not {current_user()}'s")
    scope = support.scope(Path(local(target.site)))
    if isinstance(scope, str):
        return scope
    uid = os.geteuid() if uid is None else uid
    for p in scope.owned:
        try:
            owner = p.lstat().st_uid
        except OSError as e:
            return f"cannot check {p}: {e.strerror or e}"
        if owner != uid:
            return f"{p} belongs to another user"
    base = scoped_args(binary, args, target.ecosystem, scope.origin)
    return Plan(target, scope,
                base + ["unpack-files", "--pattern", target.pattern, "write",
                        "--delimiter", PREVIEW_DELIMITER, "-o"],
                base + ["--log", "purge-pattern", "--pattern", target.pattern])


# preview and result ----------------------------------------------------------------------

@dataclass
class Preview:
    sites: set[str] = field(default_factory=set)
    packages: set[str] = field(default_factory=set)
    artifacts: list[str] = field(default_factory=list)
    error: str = ""

    def refusal(self, target: Target) -> str | None:
        """Why this preview must not be purged, or None when it names the target's site only."""
        if self.error:
            return self.error
        if not self.artifacts:
            return f"nothing to remove: {target.pattern} has no installed files there"
        want = local(target.site)
        other = sorted(s for s in self.sites if local(s) != want)
        if other:
            return f"would also remove from {', '.join(other)}; not purged"
        if self.packages - {target.pattern}:
            return f"would also remove {', '.join(sorted(self.packages - {target.pattern}))}"
        return None


def parse_preview(text: str) -> Preview:
    """`unpack-files write --delimiter TAB`: a header, then Ecosystem, Package, Site, Exists,
    Artifact per line."""
    pv = Preview()
    for i, line in enumerate(text.splitlines()):
        parts = line.split(PREVIEW_DELIMITER)
        if i == 0 and parts[:2] == ["Ecosystem", "Package"]:
            continue
        if len(parts) < 5:
            if line.strip():
                pv.error = f"unexpected preview line: {line[:80]!r}"
            continue
        pv.packages.add(parts[1])
        pv.sites.add(parts[2])
        pv.artifacts.append(PREVIEW_DELIMITER.join(parts[4:]))
    return pv


_LOG = re.compile(r'(Removing (?:file|directory): "(?P<ok>[^"]*)")'
                  r'|(Failed to remove (?:file|directory) "(?P<bad>[^"]*)": (?P<err>.*))')


@dataclass
class Result:
    removed: int = 0
    failed: int = 0
    errors: list[str] = field(default_factory=list)
    error: str = ""                 # the purge could not run

    @property
    def ok(self) -> bool:
        return not self.error and not self.failed and self.removed > 0


def parse_purge_log(stderr: str) -> Result:
    """fetter's `--log` lines from a purge: `Removing file: "…"` after each removal, `Failed to
    remove file "…": error` for each failure (fetter's exit code does not report failures)."""
    r = Result()
    for line in stderr.splitlines():
        m = _LOG.search(line)
        if m is None:
            continue
        if m.group("ok") is not None:
            r.removed += 1
        else:
            r.failed += 1
            r.errors.append(f"{m.group('bad')}: {m.group('err').strip()}")
    return r


async def run(cmd: list[str], timeout: float = TIMEOUT) -> tuple[int | None, str, str]:
    """Run `cmd`; (exit code, stdout, stderr). The code is None if it could not run or timed out."""
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE)
    except OSError as e:
        return None, "", f"cannot run {cmd[0]}: {e.strerror or e}"
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout)
    except TimeoutError:
        proc.kill()
        await proc.wait()
        return None, "", f"{Path(cmd[0]).name} took longer than {timeout:g}s"
    return proc.returncode, out.decode(errors="replace"), err.decode(errors="replace")


async def preview(plan: Plan, timeout: float = TIMEOUT) -> Preview:
    with tempfile.TemporaryDirectory(prefix="fetter-scope-purge-") as d:
        out = Path(d) / "preview.tsv"
        code, _, err = await run([*plan.preview_cmd, str(out)], timeout)
        if code is None:
            return Preview(error=err)
        if code != 0:
            return Preview(error=f"preview failed ({code}): {err.strip()[:200]}")
        return parse_preview(out.read_text(errors="replace") if out.exists() else "")


async def purge(plan: Plan, timeout: float = TIMEOUT) -> Result:
    code, _, err = await run(plan.purge_cmd, timeout)
    if code is None:
        return Result(error=err)
    return parse_purge_log(err)
