"""Phase 5: headless-browser DOM XSS probe (fake drivers, no browser)."""
import json, os, subprocess, sys
from urllib.parse import unquote

from scanners.dom_xss_scanner import (
    build_probe_url, detect_browser, payload_classes, run_dom_xss_probe)
from core.combined_report import build_combined

TARGET = "http://127.0.0.1:3000"
MARKER = "spyderxsstestmarker"


class FakeDriver:
    """Simulates a browser: executes payloads whose class is in
    `executes`, reflects the marker in the DOM if `reflects`."""

    def __init__(self, executes=(), reflects=False, timeout_get=False):
        self.executes = executes
        self.reflects = reflects
        self.timeout_get = timeout_get
        self.visited = []
        self.flag = None
        self.capabilities = {"browserName": "chrome",
                             "browserVersion": "999.0.0.0"}
        self.quit_called = False

    def get(self, url):
        self.visited.append(url)
        payload = unquote(url)
        for name, template in payload_classes(MARKER):
            if template in payload and name in self.executes:
                self.flag = MARKER
        if self.timeout_get:
            raise TimeoutError("page load timed out")

    def execute_script(self, script, *args):
        if "__spyder_xss" in script and "return window" in script:
            return self.flag
        if "clone" in script:  # reflection check
            return self.reflects
        return None

    def quit(self):
        self.quit_called = True


def run(driver, **kw):
    return run_dom_xss_probe(
        TARGET, driver_factory=lambda: driver, marker=MARKER,
        wait_seconds=0, sleep=lambda s: None, **kw)


def test_execution_confirmed_high():
    driver = FakeDriver(executes={"img-onerror"})
    result = run(driver)
    assert result["coverage"]["browser_probe"] == "ran"
    assert len(result["findings"]) == 1
    f = result["findings"][0]
    assert (f["severity"], f["confidence"]) == ("high", "confirmed")
    assert f["type"] == "DOM Cross-Site Scripting"
    assert "img-onerror" in f["evidence"] and "chrome 999" in f["evidence"]
    assert MARKER not in f["evidence"]  # marker value never recorded
    assert driver.quit_called
    assert len(driver.visited) == 1  # stops at first proof


def test_iframe_javascript_class_also_confirms():
    driver = FakeDriver(executes={"iframe-javascript"})
    result = run(driver)
    assert result["findings"][0]["confidence"] == "confirmed"
    assert "iframe-javascript" in result["findings"][0]["evidence"]
    assert len(driver.visited) == 3  # img, svg tried first on primary route


def test_reflection_only_is_low_potential():
    driver = FakeDriver(reflects=True)
    result = run(driver)
    assert result["findings"]
    assert all(f["severity"] == "low" and f["confidence"] == "potential"
               for f in result["findings"])
    assert "does not prove DOM XSS" in result["findings"][0]["evidence"]
    assert len(result["findings"]) <= 3


def test_no_reflection_no_execution_silent():
    result = run(FakeDriver())
    assert result["findings"] == []
    assert result["coverage"]["routes_tested"] == 7  # 3 + 4 secondary
    assert "no execution observed" in result["notes"][0]


def test_page_load_timeout_tolerated_and_flag_still_checked():
    driver = FakeDriver(executes={"img-onerror"}, timeout_get=True)
    result = run(driver)
    assert result["findings"][0]["confidence"] == "confirmed"


def test_browser_missing_skips_cleanly():
    result = run_dom_xss_probe(TARGET, env={}, which=lambda name: None)
    assert result["findings"] == []
    assert result["coverage"]["browser_probe"] == "skipped"
    assert "no Chrome/Chromium" in result["coverage"]["reason"]


def test_driver_missing_refuses_silent_download():
    browser, driver, skip = detect_browser(
        env={}, which=lambda n: "/usr/bin/google-chrome"
        if n == "google-chrome" else None)
    assert browser and driver is None
    assert "refusing to download" in skip
    # Explicit opt-in allows Selenium Manager.
    browser, driver, skip = detect_browser(
        env={"SPYDER_ALLOW_DRIVER_DOWNLOAD": "1"},
        which=lambda n: "/usr/bin/google-chrome" if n == "google-chrome" else None)
    assert skip is None and driver is None


def test_scope_guard_blocks_external_routes():
    assert build_probe_url(TARGET, "https://evil.example/search", "q", "x") is None
    assert build_probe_url(TARGET, "//evil.example/search", "q", "x") is None
    url = build_probe_url(TARGET, "/#/search", "q", "<img>")
    assert url.startswith("http://127.0.0.1:3000/#/search?q=%3Cimg%3E")
    # External route in the route list is never navigated.
    driver = FakeDriver()
    run(driver, routes=[("https://evil.example/", "q")])
    assert driver.visited == []


def test_driver_start_failure_skips_not_raises():
    def boom():
        raise RuntimeError("no display")
    result = run_dom_xss_probe(TARGET, driver_factory=boom, marker=MARKER)
    assert result["coverage"]["browser_probe"] == "skipped"
    assert "failed to start" in result["coverage"]["reason"]


def test_combined_report_includes_dom_probe_source_and_coverage():
    dom = run(FakeDriver(executes={"svg-onload"}))
    data = build_combined(
        [("unauthenticated", []), ("dom-xss-probe", dom["findings"])],
        target=TARGET,
        coverage={"dom-xss-probe": dom["coverage"]},
        probe_notes=dom["notes"])
    assert data["total_findings"] == 1
    f = data["findings"][0]
    assert f["type"] == "Cross-Site Scripting"  # canonicalised
    assert f["sources"] == ["dom-xss-probe"]
    assert data["coverage"]["dom-xss-probe"]["browser_probe"] == "ran"
    assert any("headless-browser probe" in x for x in data["limitations"])


def test_benchmark_and_combined_scripts_wire_dom_probe():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    bench = open(os.path.join(root, "scripts/juice-shop-benchmark.sh")).read()
    assert "dom_xss_probe.py" in bench and "dom-xss-probe.json" in bench
    combined = open(os.path.join(root, "scripts/combined_report.py")).read()
    assert "dom-xss-probe.json" in combined
    out = subprocess.run(["bash", "-n", "scripts/juice-shop-benchmark.sh"],
                         cwd=root, capture_output=True, text=True)
    assert out.returncode == 0


def test_standalone_cli_skips_cleanly_without_browser(tmp_path):
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    out_json = tmp_path / "dom-xss-probe.json"
    env = {**os.environ, "SPYDER_SKIP_DOM_XSS": "1"}
    proc = subprocess.run(
        [sys.executable, "scripts/dom_xss_probe.py", TARGET, str(out_json)],
        cwd=root, capture_output=True, text=True, env=env)
    assert proc.returncode == 0
    data = json.loads(out_json.read_text())
    assert data["coverage"]["browser_probe"] == "skipped"
    assert "SPYDER_SKIP_DOM_XSS" in data["coverage"]["reason"]
