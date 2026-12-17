import os
import stat
import sys
from pathlib import Path

import pytest

from fetter_scope import purge
from fetter_scope.purge import (
    PURGEABLE,
    Plan,
    Scope,
    Support,
    Target,
    check,
    parse_preview,
    parse_purge_log,
    python_scope,
    supported,
)

FAKE = Path(__file__).parent / "fake_purge.py"


def make_venv(root: Path, name="v1", packages=(("six", "1.16.0"),)) -> Path:
    """A virtual environment on disk: pyvenv.cfg, bin/python3, and dist-info directories."""
    venv = root / name
    site = venv / "lib" / "python3.12" / "site-packages"
    site.mkdir(parents=True)
    (venv / "pyvenv.cfg").write_text("home = /usr/bin\n")
    (venv / "bin").mkdir()
    (venv / "bin" / "python3").write_text("")
    for n, v in packages:
        d = site / f"{n}-{v}.dist-info"
        d.mkdir()
        for f in ("METADATA", "RECORD", "WHEEL"):
            (d / f).write_text(f"Name: {n}\nVersion: {v}\n")
    return site


def fake_fetter(root: Path) -> Path:
    """An executable `fetter` running tests/fake_purge.py."""
    exe = root / "fetter"
    exe.write_text(f"#!{sys.executable}\nimport runpy, sys\nsys.argv[0] = {str(FAKE)!r}\n"
                   f"runpy.run_path({str(FAKE)!r}, run_name='__main__')\n")
    exe.chmod(exe.stat().st_mode | stat.S_IXUSR)
    return exe


# scoping and eligibility ----------------------------------------------------------------

def test_python_scope(tmp_path):
    site = make_venv(tmp_path)
    scope = python_scope(site)
    assert scope == Scope(tmp_path / "v1", (tmp_path / "v1", tmp_path / "v1" / "bin" / "python3"))
    assert "not in a virtual environment" in python_scope(tmp_path / "usr" / "lib")
    (tmp_path / "v1" / "bin" / "python3").unlink()
    assert "no interpreter" in python_scope(site)


def test_check_plans_a_scoped_purge(tmp_path):
    site = make_venv(tmp_path)
    plan = check(Target("python", "six", "1.16.0", str(site)), "5.5.0", "/bin/fetter",
                 ["--all-users", "--root", "/a", "/b", "--user-site", "-E", "python,npm"])
    assert isinstance(plan, Plan)
    scoped = ["/bin/fetter", "--user-site", "-E", "python", "--origin", str(tmp_path / "v1"),
              "--cache-duration", "0"]
    assert plan.purge_cmd == scoped + ["--log", "purge-pattern", "--pattern", "six-1.16.0"]
    assert plan.preview_cmd[:len(scoped)] == scoped and plan.preview_cmd[-1] == "-o"


@pytest.mark.parametrize("target,version,reason", [
    (Target("gha", "actions/checkout", "v4", "/r/.github/workflows/ci.yml"), "5.5.0",
     "gha installs no files to purge"),
    (Target("precommit", "psf/black", "24.1.0", "/r/.pre-commit-config.yaml"), "5.5.0",
     "precommit installs no files to purge"),
    (Target("cargo", "serde", "1.0.0", "/p/Cargo.lock"), "5.5.0", "nothing is installed there"),
    (Target("python", "six", "", "/v/lib"), "5.5.0", "no installed version"),
    (Target("python", "six", "1.0", ""), "5.5.0", "site is not known"),
    (Target("python", "six", "1.0", "/usr/lib/python3/dist-packages"), "5.5.0",
     "not in a virtual environment"),
    (Target("python", "six", "1.0", "/v"), "5.4.1", "python needs fetter 5.5.0 or later"),
    (Target("npm", "lodash", "4.17.15", "/p/node_modules"), "5.4.1",
     "npm needs fetter 5.5.0 or later"),
])
def test_check_refuses(target, version, reason):
    assert reason in check(target, version, "/bin/fetter")


def test_check_refuses_another_users_venv(tmp_path):
    site = make_venv(tmp_path)
    reason = check(Target("python", "six", "1.16.0", str(site)), "5.5.0", "/bin/fetter",
                   uid=os.geteuid() + 1)
    assert reason == f"{tmp_path / 'v1'} belongs to another user"


def test_check_without_binary(tmp_path):
    site = make_venv(tmp_path)
    assert "no fetter binary" in check(Target("python", "six", "1.16.0", str(site)), "5.5.0", None)


def test_registry_is_the_only_ecosystem_switch(tmp_path, monkeypatch):
    """Adding an ecosystem is one PURGEABLE entry: version-gated, with its own scoper."""
    proj = tmp_path / "proj"
    (proj / "lib").mkdir(parents=True)
    monkeypatch.setitem(PURGEABLE, "maven", Support((5, 6, 0), lambda s: Scope(s.parent, (s.parent,))))
    t = Target("maven", "guava", "33.0.0", str(proj / "lib"))
    assert check(t, "5.5.0", "/bin/fetter") == "maven needs fetter 5.6.0 or later (this is 5.5.0)"
    assert "maven" not in supported("5.5.0") and "maven" in supported("5.6.0")
    plan = check(t, "5.6.0", "/bin/fetter")
    assert isinstance(plan, Plan)
    assert plan.purge_cmd[1:5] == ["-E", "maven", "--origin", str(proj)]


def test_every_ecosystem_that_installs_files_is_purgeable_on_5_5():
    assert supported("5.4.1") == []
    assert supported("5.5.0") == sorted([
        "python", "npm", "vscode", "cargo", "ruby", "php", "nuget", "pub", "hex", "swift", "go",
        "firefox", "chromium"])
    assert {e for e, s in PURGEABLE.items() if s.shared} == {"go", "nuget", "pub"}


def test_registry_entries_are_complete():
    for eco, s in PURGEABLE.items():
        assert callable(s.scope) and len(s.since) == 3, eco


def touch(p: Path, text: str = "") -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


def origin_of(eco: str, site: Path) -> Path | str:
    scope = PURGEABLE[eco].scope(site)
    if isinstance(scope, str):
        return scope
    assert site in scope.owned and scope.origin in scope.owned
    return scope.origin


def test_scopers_map_installed_sites_to_their_origins(tmp_path):
    t = tmp_path
    touch(t / "app" / "package.json")
    (t / "app" / "node_modules").mkdir()
    (t / "global" / "lib" / "node_modules").mkdir(parents=True)
    (t / ".vscode" / "extensions").mkdir(parents=True)
    touch(t / ".cargo" / ".crates2.json")
    touch(t / "crate" / "Cargo.lock")
    (t / "crate" / "target").mkdir()
    (t / "gems" / "3.3.0" / "specifications").mkdir(parents=True)
    touch(t / "web" / "composer.json")
    (t / "web" / "vendor").mkdir()
    (t / "shipped-vendor").mkdir()
    touch(t / "net" / "obj" / "project.assets.json")
    touch(t / "tool" / "tool.deps.json")
    touch(t / "dart" / ".dart_tool" / "package_config.json")
    touch(t / "mix" / "mix.exs")
    (t / "mix" / "deps").mkdir()
    (t / "erl" / "_build" / "default" / "lib").mkdir(parents=True)
    touch(t / "swiftpkg" / ".build" / "workspace-state.json")
    touch(t / "gomod" / "go.mod")
    (t / "ff" / "abc.default").mkdir(parents=True)
    expected = {
        ("npm", t / "app" / "node_modules"): t / "app",
        ("npm", t / "global" / "lib" / "node_modules"): t / "global" / "lib" / "node_modules",
        ("vscode", t / ".vscode" / "extensions"): t / ".vscode",
        ("cargo", t / ".cargo" / ".crates2.json"): t / ".cargo",
        ("cargo", t / "crate" / "target"): t / "crate",
        ("ruby", t / "gems" / "3.3.0"): t / "gems" / "3.3.0",
        ("php", t / "web" / "vendor"): t / "web",
        ("php", t / "shipped-vendor"): t / "shipped-vendor",
        ("nuget", t / "net" / "obj" / "project.assets.json"): t / "net",
        ("nuget", t / "tool" / "tool.deps.json"): t / "tool",
        ("pub", t / "dart" / ".dart_tool" / "package_config.json"): t / "dart",
        ("hex", t / "mix" / "deps"): t / "mix",
        ("hex", t / "erl" / "_build" / "default" / "lib"): t / "erl",
        ("swift", t / "swiftpkg" / ".build" / "workspace-state.json"): t / "swiftpkg",
        ("go", t / "gomod" / "go.mod"): t / "gomod",
        ("firefox", t / "ff" / "abc.default"): t / "ff" / "abc.default",
        ("chromium", t / "ff" / "abc.default"): t / "ff" / "abc.default",
    }
    for (eco, site), origin in expected.items():
        assert origin_of(eco, site) == origin, (eco, site)


def test_scopers_refuse_sites_that_hold_no_installed_files(tmp_path):
    t = tmp_path
    (t / "net" / "packages").mkdir(parents=True)
    dd = touch(t / "DerivedData" / "App-abc" / "SourcePackages" / "workspace-state.json")
    for eco, site, reason in [
        ("npm", touch(t / "a" / "package-lock.json"), "nothing is installed there"),
        ("cargo", touch(t / "c" / "Cargo.lock"), "nothing is installed there"),
        ("cargo", t / "no-lock" / "target", "nothing is installed there"),
        ("ruby", touch(t / "r" / "Gemfile.lock"), "nothing is installed there"),
        ("php", touch(t / "p" / "composer.lock"), "nothing is installed there"),
        ("nuget", t / "net" / "packages", "legacy packages folder"),
        ("nuget", touch(t / "n" / "packages.lock.json"), "nothing is installed there"),
        ("pub", touch(t / "d" / "pubspec.lock"), "nothing is installed there"),
        ("hex", touch(t / "h" / "mix.lock"), "nothing is installed there"),
        ("swift", dd, "Xcode project"),
        ("swift", touch(t / "s" / "Package.resolved"), "nothing is installed there"),
        ("go", touch(t / "g" / "go.sum"), "nothing is installed there"),
        ("firefox", t / "missing-profile", "nothing is installed there"),
    ]:
        assert reason in origin_of(eco, site), (eco, site)


def test_check_plans_an_npm_purge_scoped_to_its_project(tmp_path):
    touch(tmp_path / "app" / "package.json")
    (tmp_path / "app" / "node_modules").mkdir()
    plan = check(Target("npm", "left-pad", "1.3.0", str(tmp_path / "app" / "node_modules")),
                 "5.5.0", "/bin/fetter")
    assert isinstance(plan, Plan)
    assert plan.purge_cmd == ["/bin/fetter", "-E", "npm", "--origin", str(tmp_path / "app"),
                              "--cache-duration", "0", "--log", "purge-pattern", "--pattern",
                              "left-pad-1.3.0"]


# preview and log parsing ---------------------------------------------------------------

def test_parse_preview_and_refusal():
    t = Target("python", "six", "1.16.0", "/v/site")
    one = parse_preview("Ecosystem\tPackage\tSite\tExists\tArtifacts\n"
                        "python\tsix-1.16.0\t/v/site\ttrue\t/v/site/six.py\n"
                        "python\tsix-1.16.0\t/v/site\ttrue\t/v/site/six-1.16.0.dist-info\n")
    assert len(one.artifacts) == 2 and one.refusal(t) is None
    two = parse_preview("python\tsix-1.16.0\t/v/site\ttrue\t/v/site/six.py\n"
                        "python\tsix-1.16.0\t/usr/lib/site\ttrue\t/usr/lib/site/six.py\n")
    assert two.refusal(t) == "would also remove from /usr/lib/site; not purged"
    assert "nothing to remove" in parse_preview("").refusal(t)
    assert "unexpected" in parse_preview("garbage line\n").refusal(t)


LOG = "fetter: [1765900000.1s        ] [fetter::unpack_report] [ThreadId(3)] "


def test_parse_purge_log():
    r = parse_purge_log(
        f'{LOG}Removed "/v/a"\n'
        f'{LOG}Removed "/v/d"\n'
        f'{LOG}Failed to remove "/v/b": Permission denied (os error 13)\n'
        "fetter: [1.3s] [fetter::scan_fs] something else\n"
        "fetter: purge: 1 removed, 0 skipped, 1 failed\n"
        "fetter: 1 package(s) could not be fully removed\n", code=1)
    assert (r.removed, r.failed, r.errors) == (2, 1, ["/v/b: Permission denied (os error 13)"])
    assert r.records == (1, 0, 1) and not r.ok and not r.error
    assert not parse_purge_log("").ok                     # nothing removed is not a success


def test_parse_purge_log_success_with_notes():
    r = parse_purge_log(
        f'{LOG}Removed "/p/node_modules/left-pad"\n'
        "fetter: npm: package-lock.json still lists them; `npm install` restores them\n"
        "fetter: purge: 1 removed, 0 skipped, 0 failed\n")
    assert r.ok and r.removed == 1 and r.records == (1, 0, 0)
    assert r.notes == ["package-lock.json still lists them; `npm install` restores them"]


def test_parse_purge_log_escaped_quotes_in_paths():
    r = parse_purge_log(f'{LOG}Removed "/p/odd \\"name\\""\nfetter: purge: 1 removed, 0 skipped, 0 failed\n')
    assert r.ok and r.removed == 1


def test_parse_purge_log_skipped_only_is_not_ok():
    r = parse_purge_log("fetter: purge: 0 removed, 1 skipped, 0 failed\n")
    assert not r.ok and r.skipped == 1 and "kept by fetter" in r.error


def test_parse_purge_log_nonzero_exit_without_detail():
    r = parse_purge_log("fetter: something went wrong\n", code=2)
    assert not r.ok and r.error == "purge failed (2): fetter: something went wrong"


def test_parse_purge_log_a_record_that_failed_is_not_ok():
    """A path removed but its package × site record failed (a shared path failed elsewhere)."""
    r = parse_purge_log(f'{LOG}Removed "/v/a"\nfetter: purge: 0 removed, 0 skipped, 1 failed\n', 1)
    assert not r.ok


# against the fake fetter ---------------------------------------------------------------

async def test_preview_then_purge_removes_only_that_site(tmp_path):
    site1 = make_venv(tmp_path, "v1")
    site2 = make_venv(tmp_path, "v2")
    fetter = fake_fetter(tmp_path)
    t = Target("python", "six", "1.16.0", str(site1))
    plan = check(t, "5.5.0", fetter)
    pv = await purge.preview(plan)
    assert pv.refusal(t) is None and len(pv.artifacts) == 4
    r = await purge.purge(plan)
    assert r.ok and r.removed == 4
    assert not (site1 / "six-1.16.0.dist-info").exists()
    assert (site2 / "six-1.16.0.dist-info").exists()
    assert "nothing to remove" in (await purge.preview(plan)).refusal(t)


async def test_preview_naming_another_site_is_refused(tmp_path, monkeypatch):
    site1 = make_venv(tmp_path, "v1")
    other = make_venv(tmp_path, "system")
    monkeypatch.setenv("FAKE_PURGE_EXTRA_SITE", str(other))
    t = Target("python", "six", "1.16.0", str(site1))
    pv = await purge.preview(check(t, "5.5.0", fake_fetter(tmp_path)))
    assert pv.refusal(t) == f"would also remove from {other}; not purged"


async def test_failed_removals_are_reported(tmp_path, monkeypatch):
    site = make_venv(tmp_path)
    monkeypatch.setenv("FAKE_PURGE_FAIL", "1")
    r = await purge.purge(check(Target("python", "six", "1.16.0", str(site)), "5.5.0",
                                fake_fetter(tmp_path)))
    assert (r.removed, r.failed, r.ok) == (0, 4, False)
    assert r.records == (0, 0, 1) and not r.error


async def test_skipped_package_is_reported(tmp_path, monkeypatch):
    site = make_venv(tmp_path)
    monkeypatch.setenv("FAKE_PURGE_SKIP", "1")
    r = await purge.purge(check(Target("python", "six", "1.16.0", str(site)), "5.5.0",
                                fake_fetter(tmp_path)))
    assert not r.ok and r.skipped == 1 and "kept by fetter" in r.error
    assert (site / "six-1.16.0.dist-info").exists()


def make_npm(root: Path, name="app", packages=(("left-pad", "1.3.0"),)) -> Path:
    """An npm project on disk: package.json and node_modules/<name>/package.json."""
    proj = root / name
    touch(proj / "package.json", "{}")
    for n, v in packages:
        touch(proj / "node_modules" / n / "package.json", f'{{"name": "{n}", "version": "{v}"}}')
        touch(proj / "node_modules" / n / "index.js")
    return proj / "node_modules"


async def test_npm_preview_then_purge(tmp_path):
    site = make_npm(tmp_path, "app")
    other = make_npm(tmp_path, "other")
    t = Target("npm", "left-pad", "1.3.0", str(site))
    plan = check(t, "5.5.0", fake_fetter(tmp_path))
    pv = await purge.preview(plan)
    assert pv.refusal(t) is None and pv.artifacts == [str(site / "left-pad")]
    r = await purge.purge(plan)
    assert r.ok and r.removed == 1 and r.notes and "npm install" in r.notes[0]
    assert not (site / "left-pad").exists() and (other / "left-pad").exists()


async def test_run_reports_a_missing_binary(tmp_path):
    code, _, err = await purge.run([str(tmp_path / "nope")])
    assert code is None and "cannot run" in err


# fetter displays sites under its user's home as ~/… --------------------------------------

def test_tilde_sites_resolve_for_the_stream_user(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    make_venv(tmp_path, ".env311")
    t = Target("python", "six", "1.16.0", "~/.env311/lib/python3.12/site-packages")
    me = purge.current_user()
    plan = check(t, "5.5.0", "/bin/fetter", stream_user=me)
    assert isinstance(plan, Plan) and plan.scope.origin == tmp_path / ".env311"
    assert "--origin" in plan.purge_cmd and str(tmp_path / ".env311") in plan.purge_cmd
    assert isinstance(check(t, "5.5.0", "/bin/fetter"), Plan)            # user not known
    assert check(t, "5.5.0", "/bin/fetter", stream_user=me + "-other") == (
        f"~/.env311/lib/python3.12/site-packages is under {me}-other's home (reported by "
        f"their fetter), not {me}'s")


def test_preview_matches_tilde_and_absolute_forms(tmp_path, monkeypatch):
    """fetter prints the site as ~/… but artifacts as absolute paths."""
    monkeypatch.setenv("HOME", str(tmp_path))
    site = make_venv(tmp_path, ".env311")
    pv = parse_preview(f"python\tsix-1.16.0\t~/.env311/lib/python3.12/site-packages\ttrue\t{site}/six.py\n")
    assert pv.refusal(Target("python", "six", "1.16.0", str(site))) is None
    assert pv.refusal(Target("python", "six", "1.16.0", "~/.env311/lib/python3.12/site-packages")) is None
