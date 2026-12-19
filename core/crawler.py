"""BFS threaded crawler with structured discovery.

Discovers: links, forms, JS files + JS endpoints, robots/sitemap,
security.txt, OpenAPI specs, GraphQL endpoints, framework markers,
API/WebSocket endpoints. Headless JS rendering / SPA execution is NOT
implemented — JS is analysed statically (see README limitations).
"""
from __future__ import annotations
import json, re, threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse, urldefrag, parse_qs, urlencode, urlunparse

from bs4 import BeautifulSoup
from core.parser import FormParser
from core.utils import Utils

# Quoted / template-literal strings that look like API routes. Covers the
# Angular style (`/rest/...`, `/api/...`, backticks with ${...} placeholders)
# as well as plain /graphql. Method-aware call patterns are handled separately
# in extract_js_endpoint_details().
JS_ENDPOINT_PATTERNS = [
    r"""["'`](/(?:api|rest)/[^"'`\s]*)["'`]""",
    r"""["'`]((?:api|rest)/[^"'`\s]*)["'`]""",
    r"""["'`](/graphql[^"'`\s]*)["'`]""",
    r"""fetch\(\s*["'`]([^"'`]+)["'`]""",
    r"""(?:axios|http|client)\.(?:get|post|put|patch|delete|head|options)\(\s*["'`]([^"'`]+)["'`]""",
    r"""XMLHttpRequest[^;]*open\(\s*["'][A-Z]+["']\s*,\s*["'`]([^"'`]+)["'`]""",
    r"""url\s*:\s*["'`]([^"'`]+/(?:api|rest)/[^"'`]*)["'`]""",
    r"""["'`](https?://[^"'`\s]+/(?:api|rest)/[^"'`\s]*)["'`]""",
]
# Calls that also reveal the HTTP method: http.get(...), this.http.post(...),
# axios.delete(...), client.put(...). fetch() defaults to GET unless a
# method: 'POST' option follows in the same call.
JS_CALL_PATTERN = re.compile(
    r"""(?:\b\w+\.)*(?:http|axios|client)\.(get|post|put|patch|delete|head|options)\s*\(\s*["'`]([^"'`]+)["'`]""",
    re.I)
JS_FETCH_PATTERN = re.compile(
    r"""fetch\(\s*["'`]([^"'`]+)["'`](?:\s*,\s*\{[^}]*?method\s*:\s*["']([A-Za-z]+)["'])?""",
    re.I)
_STATIC_ASSET_RE = re.compile(
    r"\.(?:js|css|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|map|mp4|webp)(?:[?#]|$)", re.I)
_TEMPLATE_EXPR_RE = re.compile(r"\$\{[^}]*\}")
FRAMEWORK_MARKERS = {
    "React": [r"_reactRootContainer", r"react-dom", r"data-reactroot", r"__REACT"],
    "Vue.js": [r"vue(\.min)?\.js", r"data-v-", r"__VUE__"],
    # Modern Angular (2+): root component tag, ng-version attribute, bundle
    # markers. The old angular.js/ng-app markers alone miss every current SPA.
    "Angular": [r"ng-version\s*=", r"<app-root[\s>]", r"@angular/",
                r"platformBrowserDynamic", r"zone\.js", r"ng-app",
                r"angular(\.min)?\.js"],
    "Next.js": [r"__NEXT_DATA__", r"_next/static"],
    "Nuxt": [r"__NUXT__"],
    "Svelte": [r"svelte"],
}
OPENAPI_PATHS = ["/openapi.json", "/swagger.json", "/api-docs", "/v3/api-docs",
                 "/swagger/v1/swagger.json", "/openapi.yaml"]
GRAPHQL_PATHS = ["/graphql", "/api/graphql"]
WELL_KNOWN = ["/.well-known/security.txt", "/.well-known/openid-configuration"]
WS_PATTERN = re.compile(r"""wss?://[^\s"'<>]+|new\s+WebSocket\(\s*["']([^"']+)["']""", re.I)


@dataclass
class CrawlResult:
    urls: list = field(default_factory=list)
    forms: list = field(default_factory=list)          # {"page": url, "form": {...}}
    endpoints: list = field(default_factory=list)      # discovered API/JS endpoints (absolute)
    endpoint_details: list = field(default_factory=list)  # {"url","method","params"} per endpoint
    js_endpoints: list = field(default_factory=list)
    js_files: list = field(default_factory=list)
    api_specs: list = field(default_factory=list)      # {"url":..., "spec": dict}
    technologies: list = field(default_factory=list)
    graphql_endpoints: list = field(default_factory=list)
    websocket_endpoints: list = field(default_factory=list)

    def to_dict(self):
        return {"urls": self.urls, "forms": self.forms, "endpoints": self.endpoints,
                "endpoint_details": self.endpoint_details,
                "js_endpoints": self.js_endpoints, "js_files": self.js_files,
                "api_specs": self.api_specs, "technologies": self.technologies,
                "graphql_endpoints": self.graphql_endpoints,
                "websocket_endpoints": self.websocket_endpoints}


class Crawler:
    def __init__(self, requester, base_url, depth=2):
        self.requester = requester
        self.base_url = urldefrag(base_url).url
        self.depth = depth
        self._lock = threading.Lock()

    # -- helpers ---------------------------------------------------------
    def is_valid(self, url):
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            return False
        if "windows" in url.lower() or url.lower().startswith("c:"):
            return False
        if any(x in url.lower() for x in (".md", ".txt", ".zip", ".git", "composer", "readme")):
            return False
        return parsed.netloc == urlparse(self.base_url).netloc

    @staticmethod
    def _clean_endpoint(raw):
        """Normalise one candidate string from JS, or return None.

        Template expressions become {id} path segments; query values are
        dropped, keeping parameter names (``?q=``) so the endpoint stays
        callable without inventing data. Static assets are not endpoints.
        """
        if not raw:
            return None
        url = raw.strip().strip("\"'`").rstrip("),;")
        if not url or " " in url or url.startswith(("#", "data:", "blob:", "mailto:", "javascript:")):
            return None
        url = _TEMPLATE_EXPR_RE.sub("{id}", url)
        if _STATIC_ASSET_RE.search(url):
            return None
        if url.startswith(("./", "../")):
            url = "/" + url.lstrip("./")
        elif re.match(r"^(?:api|rest)/", url):
            url = "/" + url
        parsed = urlparse(url)
        if parsed.scheme and parsed.scheme not in ("http", "https"):
            return None
        path = parsed.path or ""
        if not re.search(r"/(?:api|rest)/", path) and "graphql" not in path:
            # fetch()/axios() targets outside /api|/rest are still real
            # endpoints, but bare words and page routes are not.
            if not (path.startswith("/") and len(path) > 1 and "." not in path.rsplit("/", 1)[-1]):
                return None
        if parsed.query:
            names = []
            for pair in parsed.query.split("&"):
                name = pair.split("=", 1)[0].strip()
                if name and name not in names:
                    names.append(name)
            query = "&".join(f"{name}=" for name in names)
            url = urlunparse((parsed.scheme, parsed.netloc, path, "", query, ""))
        else:
            url = urlunparse((parsed.scheme, parsed.netloc, path, "", "", ""))
        return url or None

    @classmethod
    def extract_js_endpoint_details(cls, text):
        """[{"url","method","params"}] from JS/HTML text, de-duplicated."""
        details: dict[tuple, dict] = {}

        def add(raw_url, method="GET"):
            url = cls._clean_endpoint(raw_url)
            if not url:
                return
            method = (method or "GET").upper()
            params = sorted({p.split("=", 1)[0]
                             for p in urlparse(url).query.split("&") if p})
            key = (url, method)
            if key not in details:
                details[key] = {"url": url, "method": method, "params": params}

        for method, raw_url in JS_CALL_PATTERN.findall(text or ""):
            add(raw_url, method)
        for raw_url, method in JS_FETCH_PATTERN.findall(text or ""):
            add(raw_url, method or "GET")
        for pattern in JS_ENDPOINT_PATTERNS:
            for match in re.findall(pattern, text or "", re.I):
                if isinstance(match, tuple):
                    match = next((x for x in match if x), "")
                add(match)
        return sorted(details.values(), key=lambda d: (d["url"], d["method"]))

    @classmethod
    def extract_js_endpoints(cls, html):
        return {d["url"] for d in cls.extract_js_endpoint_details(html)}

    @staticmethod
    def detect_frameworks(html, headers_text=""):
        combined = (html or "") + "\n" + (headers_text or "")
        found = []
        for name, pats in FRAMEWORK_MARKERS.items():
            if any(re.search(p, combined, re.I) for p in pats):
                found.append(name)
        # Angular CLI bundles: main + polyfills script pair on an SPA shell.
        if "Angular" not in found and re.search(r"polyfills[^\"']*\.js", combined, re.I) \
                and re.search(r"main[^\"']*\.js", combined, re.I) \
                and re.search(r"<app-[\w-]+[\s>]", combined, re.I):
            found.append("Angular")
        return found

    def parse_robots(self):
        return self._paths_from_text("/robots.txt", r"(?im)^(?:allow|disallow):\s*(\S+)")

    def parse_sitemap(self):
        urls = set()
        try:
            resp = self.requester.get(urljoin(self.base_url, "/sitemap.xml"))
            if resp and resp.status_code == 200:
                for m in re.findall(r"<loc>(.*?)</loc>", resp.text):
                    urls.add(m.strip())
        except Exception:
            pass
        return urls

    def _paths_from_text(self, path, pattern):
        urls = set()
        try:
            resp = self.requester.get(urljoin(self.base_url, path))
            if resp and resp.status_code == 200:
                for m in re.findall(pattern, resp.text):
                    urls.add(urljoin(self.base_url, m.strip()))
        except Exception:
            pass
        return urls

    def _probe_wellknown_and_api(self, result: CrawlResult):
        for path in WELL_KNOWN + OPENAPI_PATHS + GRAPHQL_PATHS:
            url = urljoin(self.base_url, path)
            try:
                resp = self.requester.get(url)
            except Exception:
                continue
            if not resp or resp.status_code != 200:
                continue
            if path in GRAPHQL_PATHS:
                result.graphql_endpoints.append(url)
            if path in OPENAPI_PATHS:
                try:
                    spec = resp.json()
                    if isinstance(spec, dict) and ("openapi" in spec or "swagger" in spec or "paths" in spec):
                        result.api_specs.append({"url": url, "spec": spec})
                        for p in spec.get("paths", {}):
                            result.endpoints.append(urljoin(self.base_url, p))
                except Exception:
                    pass
            if path in WELL_KNOWN:
                result.endpoints.append(url)

    # -- main crawl ------------------------------------------------------
    def crawl(self, start_url=None, depth=None):
        """Returns a CrawlResult. `crawl_urls()` keeps the old list return."""
        depth = self.depth if depth is None else depth
        start_url = urldefrag(start_url or self.base_url).url
        result = CrawlResult()
        visited, discovered, fetched_js = set(), set(), set()
        lock = threading.Lock()

        self._probe_wellknown_and_api(result)

        with ThreadPoolExecutor(max_workers=2) as ex:
            futs = [ex.submit(self.parse_robots), ex.submit(self.parse_sitemap)]
            for f in as_completed(futs):
                try:
                    for u in f.result():
                        if self.is_valid(u) and not Utils.is_static(u):
                            discovered.add(u)
                except Exception:
                    pass

        def fetch(url, d):
            with lock:
                if url in visited or d > depth:
                    return []
                visited.add(url)
            resp = self.requester.get(url)
            if not resp or not resp.text:
                return []
            soup = BeautifulSoup(resp.text, "lxml")
            for tech in self.detect_frameworks(resp.text):
                with lock:
                    if tech not in result.technologies:
                        result.technologies.append(tech)
            for form in FormParser.extract_forms(resp.text, page_url=url):
                with lock:
                    result.forms.append({"page": url, "form": form})
            # Script bundles: classic scripts, ES modules and preloads.
            bundle_urls = [tag["src"] for tag in soup.find_all("script", src=True)]
            for tag in soup.find_all("link", href=True):
                rel = " ".join(tag.get("rel") or []).lower()
                if "modulepreload" in rel or (tag.get("as") or "").lower() == "script":
                    bundle_urls.append(tag["href"])
            for raw_src in bundle_urls:
                src = urljoin(url, raw_src)
                if self.is_valid(src):
                    with lock:
                        if src not in result.js_files:
                            result.js_files.append(src)
            links = []
            for tag in soup.find_all("a", href=True):
                full = urldefrag(urljoin(url, tag["href"])).url
                if self.is_valid(full) and not Utils.is_static(full):
                    links.append((full, d + 1))
            # JS endpoints in page + linked JS bundles (each bundle once).
            details = {(d["url"], d["method"]): d
                       for d in self.extract_js_endpoint_details(resp.text)}
            for m in WS_PATTERN.findall(resp.text):
                ws = m if isinstance(m, str) else (m[0] if m else "")
                if ws:
                    with lock:
                        if ws not in result.websocket_endpoints:
                            result.websocket_endpoints.append(ws)
            with lock:
                pending_js = [s for s in result.js_files if s not in fetched_js]
                fetched_js.update(pending_js)
            for src in pending_js:
                try:
                    js = self.requester.get(src)
                    if js and js.status_code == 200 and js.text:
                        for tech in self.detect_frameworks(js.text):
                            with lock:
                                if tech not in result.technologies:
                                    result.technologies.append(tech)
                        for detail in self.extract_js_endpoint_details(js.text):
                            details.setdefault((detail["url"], detail["method"]), detail)
                except Exception:
                    pass
            for detail in details.values():
                ep = detail["url"]
                abs_ep = urljoin(url, ep)
                # Scope guard: discovered endpoints stay on the target host.
                if not self.is_valid(abs_ep):
                    continue
                with lock:
                    if abs_ep not in result.js_endpoints:
                        result.js_endpoints.append(abs_ep)
                    if re.search(r"/(?:api|rest)/", urlparse(abs_ep).path) \
                            or "graphql" in urlparse(abs_ep).path:
                        if abs_ep not in result.endpoints:
                            result.endpoints.append(abs_ep)
                        entry = {"url": abs_ep, "method": detail["method"],
                                 "params": detail["params"]}
                        if entry not in result.endpoint_details:
                            result.endpoint_details.append(entry)
            return links

        level = [(start_url, 0)] + [(u, 1) for u in discovered]
        while level:
            nxt = []
            with ThreadPoolExecutor(max_workers=10) as ex:
                futs = {ex.submit(fetch, u, d): (u, d) for u, d in level}
                for f in as_completed(futs):
                    try:
                        for link, ld in f.result():
                            with lock:
                                if link not in visited and link not in discovered:
                                    discovered.add(link)
                                    nxt.append((link, ld))
                    except Exception:
                        pass
            level = nxt
        result.urls = sorted(discovered | {start_url})
        return result

    def crawl_urls(self, start_url=None, depth=None):
        """Backwards-compatible: return a plain list of URLs."""
        return self.crawl(start_url, depth).urls

    def discover_parameters(self, url):
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        out = set()
        for param in params:
            qp = params.copy()
            qp[param] = ["FUZZ"]
            out.add(urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params,
                                urlencode(qp, doseq=True), parsed.fragment)))
        return out
