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
    plan = check(Target("python", "six", "1.16.0", str(site)), "5.1.0", "/bin/fetter",
                 ["--all-users", "--root", "/a", "/b", "--user-site", "-E", "python,npm"])
    assert isinstance(plan, Plan)
    scoped = ["/bin/fetter", "--user-site", "-E", "python", "--origin", str(tmp_path / "v1"),
              "--cache-duration", "0"]
    assert plan.purge_cmd == scoped + ["--log", "purge-pattern", "--pattern", "six-1.16.0"]
    assert plan.preview_cmd[:len(scoped)] == scoped and plan.preview_cmd[-1] == "-o"


@pytest.mark.parametrize("target,version,reason", [
    (Target("npm", "lodash", "4.17.15", "/p/node_modules"), "5.1.0", "purges python only, not npm"),
    (Target("python", "six", "", "/v/lib"), "5.1.0", "no installed version"),
    (Target("python", "six", "1.0", ""), "5.1.0", "site is not known"),
    (Target("python", "six", "1.0", "/usr/lib/python3/dist-packages"), "5.1.0",
     "not in a virtual environment"),
    (Target("python", "six", "1.0", "/v"), "4.1.0", "python needs fetter 5.0.0 or later"),
])
def test_check_refuses(target, version, reason):
    assert reason in check(target, version, "/bin/fetter")


def test_check_refuses_another_users_venv(tmp_path):
    site = make_venv(tmp_path)
    reason = check(Target("python", "six", "1.16.0", str(site)), "5.1.0", "/bin/fetter",
                   uid=os.geteuid() + 1)
    assert reason == f"{tmp_path / 'v1'} belongs to another user"


def test_check_without_binary(tmp_path):
    site = make_venv(tmp_path)
    assert "no fetter binary" in check(Target("python", "six", "1.16.0", str(site)), "5.1.0", None)


def test_registry_is_the_only_ecosystem_switch(tmp_path, monkeypatch):
    """Adding an ecosystem is one PURGEABLE entry: version-gated, with its own scoper."""
    proj = tmp_path / "proj"
    (proj / "node_modules").mkdir(parents=True)
    npm = Support((5, 5, 0), lambda site: Scope(site.parent, (site.parent,)))
    monkeypatch.setitem(PURGEABLE, "npm", npm)
    t = Target("npm", "lodash", "4.17.15", str(proj / "node_modules"))
    assert check(t, "5.4.1", "/bin/fetter") == "npm needs fetter 5.5.0 or later (this is 5.4.1)"
    assert supported("5.4.1") == ["python"] and supported("5.5.0") == ["npm", "python"]
    plan = check(t, "5.5.0", "/bin/fetter")
    assert isinstance(plan, Plan)
    assert plan.purge_cmd[1:5] == ["-E", "npm", "--origin", str(proj)]


def test_registry_entries_are_complete():
    for eco, s in PURGEABLE.items():
        assert callable(s.scope) and len(s.since) == 3, eco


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


def test_parse_purge_log():
    r = parse_purge_log(
        'fetter: [1.2s   ] [fetter::unpack_report] [ThreadId(1)] Removing file: "/v/a"\n'
        'fetter: [1.2s   ] [fetter::unpack_report] [ThreadId(1)] Removing directory: "/v/d"\n'
        'fetter: [1.3s   ] [fetter::unpack_report] [ThreadId(1)] Failed to remove file "/v/b": '
        'Permission denied (os error 13)\n'
        "fetter: [1.3s] [fetter::scan_fs] something else\n")
    assert (r.removed, r.failed, r.errors) == (2, 1, ["/v/b: Permission denied (os error 13)"])
    assert not r.ok and parse_purge_log('Removing file: "/x"').ok
    assert not parse_purge_log("").ok                     # nothing removed is not a success


# against the fake fetter ---------------------------------------------------------------

async def test_preview_then_purge_removes_only_that_site(tmp_path):
    site1 = make_venv(tmp_path, "v1")
    site2 = make_venv(tmp_path, "v2")
    fetter = fake_fetter(tmp_path)
    t = Target("python", "six", "1.16.0", str(site1))
    plan = check(t, "5.1.0", fetter)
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
    pv = await purge.preview(check(t, "5.1.0", fake_fetter(tmp_path)))
    assert pv.refusal(t) == f"would also remove from {other}; not purged"


async def test_failed_removals_are_reported(tmp_path, monkeypatch):
    site = make_venv(tmp_path)
    monkeypatch.setenv("FAKE_PURGE_FAIL", "1")
    r = await purge.purge(check(Target("python", "six", "1.16.0", str(site)), "5.1.0",
                                fake_fetter(tmp_path)))
    assert (r.removed, r.failed, r.ok) == (0, 4, False)


async def test_run_reports_a_missing_binary(tmp_path):
    code, _, err = await purge.run([str(tmp_path / "nope")])
    assert code is None and "cannot run" in err


# fetter displays sites under its user's home as ~/… --------------------------------------

def test_tilde_sites_resolve_for_the_stream_user(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    make_venv(tmp_path, ".env311")
    t = Target("python", "six", "1.16.0", "~/.env311/lib/python3.12/site-packages")
    me = purge.current_user()
    plan = check(t, "5.1.0", "/bin/fetter", stream_user=me)
    assert isinstance(plan, Plan) and plan.scope.origin == tmp_path / ".env311"
    assert "--origin" in plan.purge_cmd and str(tmp_path / ".env311") in plan.purge_cmd
    assert isinstance(check(t, "5.1.0", "/bin/fetter"), Plan)            # user not known
    assert check(t, "5.1.0", "/bin/fetter", stream_user=me + "-other") == (
        f"~/.env311/lib/python3.12/site-packages is under {me}-other's home (reported by "
        f"their fetter), not {me}'s")


def test_preview_matches_tilde_and_absolute_forms(tmp_path, monkeypatch):
    """fetter prints the site as ~/… but artifacts as absolute paths."""
    monkeypatch.setenv("HOME", str(tmp_path))
    site = make_venv(tmp_path, ".env311")
    pv = parse_preview(f"python\tsix-1.16.0\t~/.env311/lib/python3.12/site-packages\ttrue\t{site}/six.py\n")
    assert pv.refusal(Target("python", "six", "1.16.0", str(site))) is None
    assert pv.refusal(Target("python", "six", "1.16.0", "~/.env311/lib/python3.12/site-packages")) is None
