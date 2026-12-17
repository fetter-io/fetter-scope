"""Purging an installed package from one site with fetter's `purge-pattern`.

fetter's `purge-pattern --pattern P` removes every package matching P (`name-version`, glob) from
every installed site its scan finds, without asking. fetter-scope therefore narrows the scan to one
origin and one ecosystem (`-E <eco> --origin <origin>`), previews exactly what would be removed
with `unpack-files` under the same scope, and purges only when the preview names the chosen site
and nothing else.

The only ecosystem-specific step is mapping a site to the origin that scopes fetter to it, so
ecosystems are added in one place, `PURGEABLE`: the first fetter version whose `purge-pattern`
removes that ecosystem's packages, its scoper (site → `Scope`), and a warning when its files live
in a cache shared by every project. Everything else here and in the TUI is ecosystem-agnostic.
fetter 5.5.0 purges every ecosystem that installs files (all but GitHub Actions and pre-commit).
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
    shared: str = ""                # set when its files are in a cache shared by every project


NOT_INSTALLED = "a lockfile or manifest names packages; nothing is installed there to purge"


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


def _at(origin: Path, site: Path) -> Scope:
    """fetter runs nothing outside Python: the origin and the site must be the user's own."""
    return Scope(origin, (origin, site))


def npm_scope(site: Path) -> Scope | str:
    """`<project>/node_modules` → the project; a `node_modules` without a `package.json` beside
    it (a global install directory) is its own origin."""
    if site.name != "node_modules":
        return NOT_INSTALLED
    return _at(site.parent if (site.parent / "package.json").is_file() else site, site)


def vscode_scope(site: Path) -> Scope | str:
    """`<editor data dir>/extensions` → the editor data dir (`~/.vscode`, `~/.cursor`, …)."""
    return _at(site.parent, site) if site.name == "extensions" else NOT_INSTALLED


def cargo_scope(site: Path) -> Scope | str:
    """`$CARGO_HOME/.crates2.json` (or `.crates.toml`) → `$CARGO_HOME`; `<workspace>/target` →
    the workspace, whose `Cargo.lock` the build output is matched against."""
    if site.name in (".crates2.json", ".crates.toml"):
        return _at(site.parent, site)
    if site.name == "target" and (site.parent / "Cargo.lock").is_file():
        return _at(site.parent, site)
    return NOT_INSTALLED


def ruby_scope(site: Path) -> Scope | str:
    """A gem directory (with `specifications/`) is its own origin."""
    return _at(site, site) if (site / "specifications").is_dir() else NOT_INSTALLED


def php_scope(site: Path) -> Scope | str:
    """`<project>/vendor` → the project; an installed vendor directory without a project above it
    is its own origin."""
    if not site.is_dir():
        return NOT_INSTALLED
    if site.name == "vendor" and (site.parent / "composer.json").is_file():
        return _at(site.parent, site)
    return _at(site, site)


def nuget_scope(site: Path) -> Scope | str:
    """`<project>/obj/project.assets.json` → the project; `<app>/*.deps.json` → the installed
    application. A solution's legacy `packages` folder cannot be traced back to its project."""
    if site.name == "project.assets.json" and site.parent.name == "obj":
        return _at(site.parent.parent, site)
    if site.name.endswith(".deps.json"):
        return _at(site.parent, site)
    if site.is_dir():
        return "a legacy packages folder (purge it from its project with fetter)"
    return NOT_INSTALLED


def pub_scope(site: Path) -> Scope | str:
    """`<package>/.dart_tool/package_config.json` → the package."""
    if site.name == "package_config.json" and site.parent.name == ".dart_tool":
        return _at(site.parent.parent, site)
    return NOT_INSTALLED


def hex_scope(site: Path) -> Scope | str:
    """`<project>/deps` (Mix) → the project; `<project>/_build/default/lib` (rebar3) → the project."""
    if site.name == "deps" and (site.parent / "mix.exs").is_file():
        return _at(site.parent, site)
    if site.parts[-3:] == ("_build", "default", "lib"):
        return _at(site.parents[2], site)
    return NOT_INSTALLED


def swift_scope(site: Path) -> Scope | str:
    """`<package>/.build/workspace-state.json` → the package. An Xcode project's state is under
    DerivedData, which does not name the project, so it cannot be scoped."""
    if site.name == "workspace-state.json" and site.parent.name == ".build":
        return _at(site.parent.parent, site)
    if site.name == "workspace-state.json":
        return "an Xcode project's packages (in DerivedData, which does not name the project)"
    return NOT_INSTALLED


def go_scope(site: Path) -> Scope | str:
    """`<module>/go.mod` → the module: Go's packages are found through the go.mod requiring them."""
    return _at(site.parent, site) if site.name == "go.mod" else NOT_INSTALLED


def profile_scope(site: Path) -> Scope | str:
    """A browser profile (Firefox, Chromium) is its own origin."""
    return _at(site, site) if site.is_dir() else NOT_INSTALLED


V5_5 = (5, 5, 0)

# Add an ecosystem when fetter's purge-pattern supports it: its first fetter version, a scoper
# mapping one of its sites to the origin that limits fetter to that site, and a warning when its
# files are shared by every project (after fetter's own notes, `purge_note` in its cli.rs).
PURGEABLE: dict[str, Support] = {
    "python": Support(V5_5, python_scope),
    "npm": Support(V5_5, npm_scope),
    "vscode": Support(V5_5, vscode_scope),
    "cargo": Support(V5_5, cargo_scope),
    "ruby": Support(V5_5, ruby_scope),
    "php": Support(V5_5, php_scope),
    "nuget": Support(V5_5, nuget_scope, shared=(
        "Removed from NuGet's global packages folder, shared by every project; "
        "`dotnet restore` downloads it again.")),
    "pub": Support(V5_5, pub_scope, shared=(
        "Removed from the pub cache, shared by every project; `dart pub get` downloads it again.")),
    "hex": Support(V5_5, hex_scope),
    "swift": Support(V5_5, swift_scope),
    "go": Support(V5_5, go_scope, shared=(
        "Removed from the Go module cache, shared by every module; `go mod download` downloads "
        "it again (binaries built with it are unchanged).")),
    "firefox": Support(V5_5, profile_scope),
    "chromium": Support(V5_5, profile_scope),
}


def shared_warning(ecosystem: str) -> str:
    """The warning for an ecosystem whose files are shared by every project, or ""."""
    s = PURGEABLE.get(ecosystem)
    return s.shared if s is not None else ""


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
        return (f"{target.ecosystem or 'this ecosystem'} installs no files to purge "
                "(fetter purges installed packages only)")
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


_LOG = re.compile(r'(Removed "(?P<ok>(?:[^"\\]|\\.)*)")'
                  r'|(Failed to remove "(?P<bad>(?:[^"\\]|\\.)*)": (?P<err>.*))')
_SUMMARY = re.compile(r"fetter: purge: (\d+) removed, (\d+) skipped, (\d+) failed")
_NOTE = re.compile(r"^fetter: (?P<eco>[a-z]+): (?P<note>.+)$")


@dataclass
class Result:
    removed: int = 0                # paths removed (a directory counts once)
    failed: int = 0                 # paths that could not be removed
    skipped: int = 0                # package × site records fetter kept (e.g. an unpacked extension)
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)   # fetter's note on the package manager's records
    error: str = ""                 # the purge could not run, or failed without saying why
    records: tuple[int, int, int] | None = None      # fetter's summary: removed, skipped, failed

    @property
    def ok(self) -> bool:
        if self.error or self.failed:
            return False
        if self.records is not None:
            return self.records[2] == 0 and self.records[0] > 0
        return self.removed > 0


def parse_purge_log(stderr: str, code: int | None = 0) -> Result:
    """fetter's stderr from `--log purge-pattern` (5.5.0): `Removed "…"` after each removal,
    `Failed to remove "…": error` for each failure, notes per ecosystem (`fetter: npm: …`), and a
    summary, `fetter: purge: N removed, N skipped, N failed`. fetter exits non-zero on a failure."""
    r = Result()
    for line in stderr.splitlines():
        if m := _SUMMARY.search(line):
            r.records = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
            r.skipped = r.records[1]
            continue
        if (m := _NOTE.match(line.strip())) and m.group("eco") in PURGEABLE:
            r.notes.append(m.group("note"))
            continue
        m = _LOG.search(line)
        if m is None:
            continue
        if m.group("ok") is not None:
            r.removed += 1
        else:
            r.failed += 1
            r.errors.append(f"{m.group('bad')}: {m.group('err').strip()}")
    if code not in (0, None) and not r.failed and not (r.records and r.records[2]):
        tail = [ln for ln in stderr.strip().splitlines() if ln.strip()][-2:]
        r.error = f"purge failed ({code}): {' '.join(tail)[:200]}" if tail else f"purge failed ({code})"
    if not r.error and not r.removed and r.skipped and not r.failed:
        r.error = "kept by fetter: an unpacked extension or development add-on is never purged"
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
    return parse_purge_log(err, code)
