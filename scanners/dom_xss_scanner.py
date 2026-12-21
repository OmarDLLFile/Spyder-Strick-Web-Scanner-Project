"""Headless-browser DOM XSS probe (phase 5).

Static reflection checks cannot prove DOM XSS: only a real browser
executing the payload can. This probe drives headless Chrome/Chromium
via selenium (already a declared dependency) to SPA hash/query routes
carrying a unique, harmless marker payload. The payload's only effect
is setting ``window.__spyder_xss`` to the marker — no alert(), no
exfiltration, no cookies/tokens are read or recorded.

Proof standard:
  * execution flag observed in the browser  -> high / confirmed
  * marker reflected in the DOM, no execution -> low / potential
  * neither                                   -> silent

If selenium, a Chrome/Chromium binary, or a local chromedriver is
missing, the probe skips cleanly with a recorded reason and never
fails the benchmark. Drivers are never downloaded silently: a local
chromedriver (PATH or SPYDER_CHROMEDRIVER) is required unless the
operator explicitly sets SPYDER_ALLOW_DRIVER_DOWNLOAD=1, which lets
Selenium Manager fetch a matching driver.

Scope: only URLs on the target origin are ever navigated to.
"""
from __future__ import annotations
import os, secrets, shutil, time
from urllib.parse import quote, urlparse

BROWSER_CANDIDATES = ("google-chrome", "google-chrome-stable", "chromium",
                      "chromium-browser", "chrome")
DRIVER_CANDIDATES = ("chromedriver",)

# (route template, param) — SPA hash search first (Juice Shop shape),
# then generic query-param routes. Payload goes in the param value.
DEFAULT_ROUTES = [
    ("/#/search", "q"),
    ("/#/search", "query"),
    ("/search", "q"),
    ("/", "q"),
    ("/", "search"),
]

FLAG = "__spyder_xss"


def payload_classes(marker: str):
    """(name, payload) pairs; each sets the DOM flag iff it executes."""
    return [
        ("img-onerror",
         f"<img src=x onerror=\"window.{FLAG}='{marker}'\">"),
        ("svg-onload",
         f"<svg onload=\"window.{FLAG}='{marker}'\">"),
        ("iframe-javascript",
         f"<iframe src=\"javascript:parent.{FLAG}='{marker}'\"></iframe>"),
    ]


def detect_browser(env=None, which=shutil.which):
    """Return (browser_path, driver_path, skip_reason).

    skip_reason is None only when a probe can actually run.
    """
    env = os.environ if env is None else env
    if env.get("SPYDER_SKIP_DOM_XSS") == "1":
        return None, None, "disabled by SPYDER_SKIP_DOM_XSS=1"
    try:
        import selenium  # noqa: F401
    except Exception:
        return None, None, ("selenium is not installed "
                            "(pip install -r requirements.txt)")
    browser = env.get("SPYDER_CHROME_BINARY") or next(
        (which(name) for name in BROWSER_CANDIDATES if which(name)), None)
    if not browser:
        return None, None, ("no Chrome/Chromium binary found on PATH "
                            "(install google-chrome or chromium, or set "
                            "SPYDER_CHROME_BINARY)")
    driver = env.get("SPYDER_CHROMEDRIVER") or next(
        (which(name) for name in DRIVER_CANDIDATES if which(name)), None)
    if not driver and env.get("SPYDER_ALLOW_DRIVER_DOWNLOAD") != "1":
        return browser, None, (
            "chromedriver not found on PATH; refusing to download a driver "
            "silently (install chromedriver matching your Chrome, set "
            "SPYDER_CHROMEDRIVER, or set SPYDER_ALLOW_DRIVER_DOWNLOAD=1 to "
            "let Selenium Manager fetch one)")
    return browser, driver, None


def create_driver(browser=None, driver_path=None):
    """Headless Chrome via selenium. Raises on failure; caller skips."""
    from selenium import webdriver
    from selenium.webdriver.chrome.options import Options
    from selenium.webdriver.chrome.service import Service

    options = Options()
    options.add_argument("--headless=new")
    options.add_argument("--disable-gpu")
    options.add_argument("--disable-dev-shm-usage")
    options.add_argument("--no-sandbox")
    options.add_argument("--window-size=1280,900")
    if browser:
        options.binary_location = browser
    service = Service(executable_path=driver_path) if driver_path else Service()
    driver = webdriver.Chrome(service=service, options=options)
    try:
        driver.set_page_load_timeout(20)
    except Exception:
        pass
    return driver


def build_probe_url(target: str, route: str, param: str, payload: str):
    """Absolute probe URL, or None if it would leave the target origin."""
    base = urlparse(target)
    if not base.scheme or not base.netloc:
        return None
    if route.startswith(("http://", "https://", "//")):
        parsed = urlparse(route if not route.startswith("//")
                          else f"{base.scheme}:{route}")
        if (parsed.scheme, parsed.netloc) != (base.scheme, base.netloc):
            return None  # scope guard: target origin only
        route = parsed.path or "/"
        if parsed.fragment:
            route += "#" + parsed.fragment
    if not route.startswith("/"):
        route = "/" + route
    sep = "&" if "?" in route else "?"
    url = f"{base.scheme}://{base.netloc}{route}{sep}{param}={quote(payload, safe='')}"
    check = urlparse(url)
    if (check.scheme, check.netloc) != (base.scheme, base.netloc):
        return None
    return url


def _finding(severity, confidence, title, url, param, evidence):
    return {"type": "DOM Cross-Site Scripting", "title": title,
            "severity": severity, "confidence": confidence,
            "url": url, "method": "GET", "param": param,
            "evidence": evidence, "auth_state": "anonymous",
            "scanner": "dom-xss-probe"}


def _browser_version(driver):
    caps = getattr(driver, "capabilities", None) or {}
    version = caps.get("browserVersion") or caps.get("version")
    name = caps.get("browserName") or "chrome"
    return f"{name} {version}" if version else None


def _check_page(driver, marker, wait_seconds, sleep=time.sleep, clock=time.monotonic):
    """Poll for the execution flag; then test DOM reflection.

    Returns (executed, reflected). Reflection excludes input/textarea
    values so a search box merely holding the typed payload is not
    counted as DOM reflection.
    """
    deadline = clock() + max(0.0, wait_seconds)
    while True:
        try:
            flag = driver.execute_script(f"return window.{FLAG} || null;")
        except Exception:
            flag = None
        if flag == marker:
            return True, True
        if clock() >= deadline:
            break
        sleep(0.5)
    reflected = False
    try:
        reflected = bool(driver.execute_script(
            "var m = arguments[0];"
            "var clone = document.body ? document.body.cloneNode(true) : null;"
            "if (!clone) return false;"
            "clone.querySelectorAll('input,textarea,script,style')"
            ".forEach(function(e){e.remove();});"
            "return clone.innerHTML.indexOf(m) !== -1;",
            marker))
    except Exception:
        reflected = False
    return False, reflected


def run_dom_xss_probe(target, routes=None, driver_factory=None,
                      wait_seconds=6.0, env=None, which=shutil.which,
                      marker=None, sleep=time.sleep, clock=time.monotonic):
    """Run the probe. Always returns a result dict; never raises for
    missing browser/driver — that is a recorded skip."""
    marker = marker or ("spyderxss" + secrets.token_hex(6))
    result = {"target": target, "findings": [], "notes": [],
              "coverage": {"browser_probe": "skipped", "reason": "",
                           "browser": None, "routes_tested": 0,
                           "payload_classes": [n for n, _ in payload_classes(marker)]}}
    browser, driver_path, skip = detect_browser(env=env, which=which)
    if skip and driver_factory is None:
        result["coverage"]["reason"] = skip
        result["notes"].append(f"DOM XSS probe skipped: {skip}")
        return result
    try:
        driver = driver_factory() if driver_factory else create_driver(browser, driver_path)
    except Exception as exc:
        reason = f"headless browser failed to start ({type(exc).__name__})"
        result["coverage"]["reason"] = reason
        result["notes"].append(f"DOM XSS probe skipped: {reason}")
        return result

    result["coverage"]["browser_probe"] = "ran"
    result["coverage"]["browser"] = _browser_version(driver) or browser
    potentials, timeouts = [], 0
    try:
        for index, (route, param) in enumerate(routes or DEFAULT_ROUTES):
            # Full payload set on the primary SPA search route; the
            # img-onerror class alone on secondary routes (bounded time).
            classes = payload_classes(marker) if index == 0 else payload_classes(marker)[:1]
            for class_name, payload in classes:
                url = build_probe_url(target, route, param, payload)
                if url is None:
                    continue  # out of scope: never navigated
                result["coverage"]["routes_tested"] += 1
                try:
                    driver.get(url)
                except Exception:
                    timeouts += 1  # page-load timeout: still check the flag
                executed, reflected = _check_page(
                    driver, marker, wait_seconds, sleep=sleep, clock=clock)
                display_url = build_probe_url(target, route, param, "") or target
                if executed:
                    version = result["coverage"]["browser"]
                    result["findings"] = [_finding(
                        "high", "confirmed",
                        "DOM Cross-Site Scripting (browser-confirmed)",
                        display_url, param,
                        f"Headless browser executed the {class_name} marker "
                        f"payload via {route}?{param}= and set "
                        f"window.{FLAG} to the unique run marker"
                        + (f" ({version})" if version else "")
                        + "; payload is harmless and sets only that flag.")]
                    result["notes"].append(
                        f"DOM XSS: EXECUTION CONFIRMED via {route}?{param}= "
                        f"({class_name})")
                    return result
                if reflected and len(potentials) < 3:
                    potentials.append(_finding(
                        "low", "potential",
                        "DOM Cross-Site Scripting (reflection only, "
                        "execution not proven)",
                        display_url, param,
                        f"Marker payload ({class_name}) reflected in the DOM "
                        f"via {route}?{param}= but the execution flag was "
                        "never set; this does not prove DOM XSS."))
    finally:
        try:
            driver.quit()
        except Exception:
            pass
    result["findings"] = potentials
    note = (f"DOM XSS: {result['coverage']['routes_tested']} route/payload "
            "probe(s) in headless browser, no execution observed")
    if potentials:
        note += f"; {len(potentials)} reflection-only potential(s)"
    if timeouts:
        note += f"; {timeouts} page-load timeout(s) tolerated"
    result["notes"].append(note)
    return result
