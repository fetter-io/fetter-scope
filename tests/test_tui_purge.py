import asyncio
import json

from textual.widgets import Button, Static

from fetter_scope.events import parse_line
from fetter_scope.model import Model
from fetter_scope.tui import Detail, PurgeScreen, ScopeApp, SiteDetail
from tests.test_digest import T0, report, vuln
from tests.test_purge import fake_fetter, make_npm, make_venv, touch
from tests.test_tui import SIZE, rows, show, until


def finding(id_: str, eco: str, name: str, version: str, site: str, score: float) -> dict:
    v = vuln(id_, key=name, version=version, score=score)
    v["package"]["ecosystem"] = eco
    v["sites"] = [site]
    return v


def model(site: str, npm_site: str = "/nowhere/node_modules", more=()) -> Model:
    """One report: a python finding at `site` (six 1.16.0), an npm finding at `npm_site`
    (left-pad 1.3.0), and a GitHub Actions finding (nothing installed to purge)."""
    vulns = [finding("PYSEC-six", "python", "six", "1.16.0", site, 9.8),
             finding("GHSA-npm", "npm", "left-pad", "1.3.0", npm_site, 7.5),
             finding("GHSA-gha", "gha", "actions/checkout", "v1", "/r/.github/workflows/ci.yml", 5.0),
             *more]
    m = Model(attached=True)
    m.add(parse_line(json.dumps(report(10, status="alert", new_vulns=vulns))))
    return m


class Runtime:
    """Enough of a Runtime for purge: a sink, and a supervisor that accepts a report request."""

    class Supervisor:
        pending = None

        def __init__(self):
            self.requests = []

        async def request(self, command):
            self.requests.append(command)
            f = asyncio.get_running_loop().create_future()
            f.set_result({"event": "scan"})
            return f

    def __init__(self, app_model):
        self.supervisor = self.Supervisor()
        self.entries = []
        self.model = app_model

    def sink(self, p):
        self.entries.append(p)
        self.model.add(p)

    async def run(self):                  # the app runs it as a worker; idle until the app exits
        await asyncio.Event().wait()


def app_for(tmp_path, more=(), **kw):
    site = make_venv(tmp_path)
    m = model(str(site), str(make_npm(tmp_path)), more)
    app = ScopeApp(m, fetter_version="5.5.0", fetter_binary=fake_fetter(tmp_path),
                   now=lambda: T0 + 100, **kw)
    notes = []
    app.notify = lambda message, **k: notes.append(message)
    return app, site, notes


def row_index(app, tab, eco):
    return next(i for i, r in enumerate(rows(app, tab)) if r[2] == eco)


async def test_purge_mark_and_ineligible_row(tmp_path):
    app, _, notes = app_for(tmp_path)
    async with app.run_test(size=SIZE) as pilot:
        await show(pilot, "2")
        marks = {r[2]: r[0] for r in rows(app, "alerts")}
        assert marks == {"python": "⌫", "npm": "⌫", "gha": ""}
        app.query_one("#alerts-table").move_cursor(row=row_index(app, "alerts", "gha"))
        await show(pilot, "x")
        assert not isinstance(app.screen, PurgeScreen)
        assert notes[-1] == ("cannot purge: gha installs no files to purge "
                             "(fetter purges installed packages only)")


async def test_preview_purge_logs_and_requests_a_report(tmp_path):
    app, site, notes = app_for(tmp_path)
    app.runtime = runtime = Runtime(app.model)
    async with app.run_test(size=SIZE) as pilot:
        await show(pilot, "2")
        app.query_one("#alerts-table").move_cursor(row=row_index(app, "alerts", "python"))
        await show(pilot, "x")
        assert isinstance(app.screen, PurgeScreen)
        go = app.screen.query_one("#purge-go", Button)
        await until(pilot, lambda: not go.disabled)
        assert "six-1.16.0 at " in str(app.screen.query_one("#purge-preview", Static).render())
        assert "4 files" in str(app.screen.query_one("#purge-preview", Static).render())
        await pilot.click("#purge-go")
        await until(pilot, lambda: not isinstance(app.screen, PurgeScreen))
        assert not (site / "six-1.16.0.dist-info").exists()
        entry = runtime.entries[-1].event
        assert (entry["event"], entry["package"], entry["site"], entry["removed"], entry["failed"]) \
            == ("purge", "six-1.16.0", str(site), 4, 0)
        assert any(m.startswith("purged six-1.16.0") for m in notes)
        await until(pilot, lambda: runtime.supervisor.requests == ["report"])
        await show(pilot, "9")
        assert any("purged six-1.16.0 (python)" in r[2] for r in rows(app, "log"))


async def test_preview_naming_another_site_keeps_purge_disabled(tmp_path, monkeypatch):
    app, site, _ = app_for(tmp_path)
    other = make_venv(tmp_path, "system")
    monkeypatch.setenv("FAKE_PURGE_EXTRA_SITE", str(other))
    async with app.run_test(size=SIZE) as pilot:
        await show(pilot, "2")
        app.query_one("#alerts-table").move_cursor(row=row_index(app, "alerts", "python"))
        await show(pilot, "x")
        status = app.screen.query_one("#purge-preview", Static)
        await until(pilot, lambda: "would also remove" in str(status.render()))
        assert app.screen.query_one("#purge-go", Button).disabled
        await show(pilot, "escape")
        assert not isinstance(app.screen, PurgeScreen)
        assert (site / "six-1.16.0.dist-info").exists()


async def test_escape_cancels_without_purging(tmp_path, monkeypatch):
    calls = tmp_path / "calls.txt"
    monkeypatch.setenv("FAKE_PURGE_CALLS", str(calls))
    app, site, _ = app_for(tmp_path)
    async with app.run_test(size=SIZE) as pilot:
        await show(pilot, "5")                        # Vulnerabilities: the python one is first (CVSS)
        await show(pilot, "x")
        go = app.screen.query_one("#purge-go", Button)
        await until(pilot, lambda: not go.disabled)
        await show(pilot, "escape")
        assert not isinstance(app.screen, PurgeScreen)
    assert (site / "six-1.16.0.dist-info").exists()
    assert "purge-pattern" not in calls.read_text() and "unpack-files" in calls.read_text()


async def test_detail_and_site_detail_offer_purge(tmp_path):
    app, _, _ = app_for(tmp_path)
    async with app.run_test(size=SIZE) as pilot:
        await show(pilot, "2")
        app.query_one("#alerts-table").move_cursor(row=row_index(app, "alerts", "gha"))
        await show(pilot, "enter")
        assert isinstance(app.screen, Detail) and not app.screen.query("#detail-purge")
        assert "Cannot purge: gha installs no files to purge" in str(
            app.screen.query_one("#detail", Static).render())
        await show(pilot, "escape")
        await show(pilot, "6")                        # Sites: the venv site has the finding
        table = app.query_one("#sites-table")
        idx = next(i for i, r in enumerate(rows(app, "sites")) if "site-packages" in r[8])
        table.move_cursor(row=idx)
        await show(pilot, "enter")
        assert isinstance(app.screen, Detail) and app.screen.query("#detail-purge")
        await pilot.click("#detail-purge")
        await until(pilot, lambda: isinstance(app.screen, PurgeScreen))
        assert len(app.screen.plans) == 1


async def test_site_detail_has_a_purge_button_per_package(tmp_path):
    site = make_venv(tmp_path, packages=(("six", "1.16.0"), ("attrs", "21.0")))
    vulns = []
    for name, version, score in (("six", "1.16.0", 9.8), ("attrs", "21.0", 5.0)):
        v = vuln(f"PYSEC-{name}", key=name, version=version, score=score)
        v["package"]["ecosystem"] = "python"
        v["sites"] = [str(site)]
        v["url"] = f"https://osv.dev/PYSEC-{name}"
        vulns.append(v)
    m = Model(attached=True)
    m.add(parse_line(json.dumps(report(10, status="alert", new_vulns=vulns))))
    app = ScopeApp(m, fetter_version="5.5.0", fetter_binary=fake_fetter(tmp_path),
                   now=lambda: T0 + 100)
    app.notify = lambda message, **k: None
    async with app.run_test(size=SIZE) as pilot:
        await show(pilot, "6")
        idx = next(i for i, r in enumerate(rows(app, "sites")) if "site-packages" in r[8])
        assert rows(app, "sites")[idx][2] == "2"
        app.query_one("#sites-table").move_cursor(row=idx)
        await show(pilot, "enter")
        detail = app.screen
        assert isinstance(detail, SiteDetail)
        assert str(detail.query_one("#detail-purge", Button).label) == "Purge many…"
        assert [t.name for t in detail.buttons.values()] == ["six", "attrs"]   # highest CVSS first
        # the URL is underlined under its text only, not its indent
        texts = [w.render() for w in detail.query(".pkg-vulns")]
        url = next(t for t in texts if "PYSEC-six" in str(t))
        start = str(url).index("https://")
        assert all(s.start >= start for s in url.spans if "underline" in str(s.style))
        # purge many lists every package, none chosen yet
        await pilot.click("#detail-purge")
        await until(pilot, lambda: isinstance(app.screen, PurgeScreen))
        assert len(app.screen.plans) == 2 and app.screen.selected() == []
        await show(pilot, "escape")
        await until(pilot, lambda: app.screen is detail)
        # one package's button: only it, preselected; the detail stays open and marks it
        bid = next(b for b, t in detail.buttons.items() if t.name == "attrs")
        await pilot.click(f"#{bid}")
        await until(pilot, lambda: isinstance(app.screen, PurgeScreen))
        assert [t.name for t, _ in app.screen.plans] == ["attrs"]
        go = app.screen.query_one("#purge-go", Button)
        await until(pilot, lambda: not go.disabled)
        await pilot.click("#purge-go")
        await until(pilot, lambda: app.screen is detail)
        b = detail.query_one(f"#{bid}", Button)
        assert b.disabled and str(b.label) == "Purged"
        assert str(detail.query_one("#detail-purge", Button).label) == "Purge many…"
        assert not (site / "attrs-21.0.dist-info").exists() and (site / "six-1.16.0.dist-info").exists()
        # the Sites tab drops it at once, without waiting for fetter's next report
        await show(pilot, "escape")
        await until(pilot, lambda: [r[2] for r in rows(app, "sites") if "site-packages" in r[8]] == ["1"])
        await show(pilot, "enter")
        assert [t.name for t in app.screen.buttons.values()] == ["six"]


async def test_npm_purge_from_the_tui_notes_the_package_managers_records(tmp_path):
    app, _, notes = app_for(tmp_path)
    app.runtime = runtime = Runtime(app.model)
    npm_site = tmp_path / "app" / "node_modules"
    async with app.run_test(size=SIZE) as pilot:
        await show(pilot, "2")
        app.query_one("#alerts-table").move_cursor(row=row_index(app, "alerts", "npm"))
        await show(pilot, "x")
        assert isinstance(app.screen, PurgeScreen)
        go = app.screen.query_one("#purge-go", Button)
        await until(pilot, lambda: not go.disabled)
        preview = str(app.screen.query_one("#purge-preview", Static).render())
        assert "left-pad-1.3.0 at " in preview and "left-pad" in preview
        assert "package manager's records still list it" in preview
        assert "shared by every" not in preview
        await pilot.click("#purge-go")
        await until(pilot, lambda: not isinstance(app.screen, PurgeScreen))
        assert not (npm_site / "left-pad").exists()
        entry = runtime.entries[-1].event
        assert (entry["ecosystem"], entry["package"], entry["removed"], entry["skipped"]) == (
            "npm", "left-pad-1.3.0", 1, 0)
        assert "npm install" in entry["notes"][0]
        assert any(m.startswith("purged left-pad-1.3.0") and "npm install" in m for m in notes)


async def test_go_purge_warns_that_the_module_cache_is_shared(tmp_path):
    mod = tmp_path / "mod"
    touch(mod / "go.mod", "module example.com/mod\n")
    (mod / "modcache" / "golang.org/x/net-v0.1.0").mkdir(parents=True)
    go_vuln = finding("GO-net", "go", "golang.org/x/net", "v0.1.0", str(mod / "go.mod"), 8.0)
    app, _, _ = app_for(tmp_path, more=[go_vuln])
    async with app.run_test(size=SIZE) as pilot:
        await show(pilot, "2")
        app.query_one("#alerts-table").move_cursor(row=row_index(app, "alerts", "go"))
        await show(pilot, "x")
        assert isinstance(app.screen, PurgeScreen)
        go = app.screen.query_one("#purge-go", Button)
        await until(pilot, lambda: not go.disabled)
        preview = str(app.screen.query_one("#purge-preview", Static).render())
        assert "Go module cache, shared by every module" in preview
