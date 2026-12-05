"""Shared helpers for the wp-security-audit scripts.

Standard library only, so every script runs on a bare Python 3.8+ install
(Windows, macOS, Linux). No third-party packages are required except
`paramiko`, and only for SFTP in ftp_pull.py.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

SEVERITIES = ["critical", "high", "medium", "low", "info", "review"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

USER_AGENT = "wp-security-audit/1.0 (+authorized security audit)"

CACHE_DIR = os.path.join(os.path.expanduser("~"), ".cache", "wp-security-audit")


# --------------------------------------------------------------------------- #
# Findings
# --------------------------------------------------------------------------- #

class Findings:
    """Collects findings in one schema shared by every script.

    Each finding:
      id        stable slug, used to de-duplicate across scripts
      check     checklist section ("1".."15" or "X1".."X20" for extended checks)
      severity  critical | high | medium | low | info | review
      title     one line
      evidence  what was observed (URL + status, file:line, value)
      fix       short remediation
      confidence high | medium | low  (heuristics are medium/low until triaged)
    """

    def __init__(self, tool: str, target: str):
        self.tool = tool
        self.target = target
        self.items: list[dict] = []
        self.inventory: dict = {}
        self.notes: list[str] = []
        self.passed: list[dict] = []

    def add(self, fid, check, severity, title, evidence="", fix="", confidence="high", **extra):
        if severity not in SEV_RANK:
            raise ValueError("bad severity " + severity)
        item = {
            "id": fid,
            "check": str(check),
            "severity": severity,
            "title": title,
            "evidence": _clip(evidence, 1500),
            "fix": fix,
            "confidence": confidence,
            "tool": self.tool,
        }
        item.update(extra)
        self.items.append(item)
        return item

    def ok(self, check, title, evidence=""):
        """Record a check that passed, so the report can show coverage."""
        self.passed.append({"check": str(check), "title": title, "evidence": _clip(evidence, 300)})

    def note(self, text):
        self.notes.append(text)

    def to_dict(self):
        items = sorted(self.items, key=lambda f: (SEV_RANK[f["severity"]], f["check"], f["id"]))
        counts = {s: 0 for s in SEVERITIES}
        for f in items:
            counts[f["severity"]] += 1
        return {
            "tool": self.tool,
            "target": self.target,
            "generated": _dt.datetime.now().isoformat(timespec="seconds"),
            "counts": counts,
            "findings": items,
            "passed": self.passed,
            "inventory": self.inventory,
            "notes": self.notes,
        }

    def write(self, path):
        if path:
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(self.to_dict(), fh, indent=2, ensure_ascii=False)

    def print_summary(self, stream=sys.stdout):
        d = self.to_dict()
        c = d["counts"]
        stream.write(
            "\n[{}] {}\n  critical={critical} high={high} medium={medium} low={low} info={info} review={review}\n".format(
                self.tool, self.target, **c
            )
        )
        for f in d["findings"]:
            if f["severity"] in ("info",):
                continue
            stream.write("  [{:<8}] #{:<4} {}\n".format(f["severity"].upper(), f["check"], f["title"]))
            if f["evidence"]:
                first = f["evidence"].splitlines()[0]
                stream.write("              {}\n".format(_clip(first, 160)))
        if d["notes"]:
            stream.write("  notes:\n")
            for n in d["notes"]:
                stream.write("   - {}\n".format(n))


def _clip(text, n):
    text = "" if text is None else str(text)
    return text if len(text) <= n else text[: n - 3] + "..."


# --------------------------------------------------------------------------- #
# Versions
# --------------------------------------------------------------------------- #

def _vparts(v):
    parts = []
    for p in re.split(r"[.\-+_]", str(v).strip().lstrip("vV")):
        if p.isdigit():
            parts.append((0, int(p)))
        elif p:
            m = re.match(r"(\d+)(.*)", p)
            if m:
                parts.append((0, int(m.group(1))))
                # pre-release tags sort below the release
                parts.append((-1, m.group(2)))
            else:
                parts.append((-1, p))
    while parts and parts[-1] == (0, 0):
        parts.pop()
    return parts


def vcmp(a, b):
    """Compare two version strings. Returns -1, 0 or 1."""
    pa, pb = _vparts(a), _vparts(b)
    for i in range(max(len(pa), len(pb))):
        x = pa[i] if i < len(pa) else (0, 0)
        y = pb[i] if i < len(pb) else (0, 0)
        if x == y:
            continue
        if x[0] != y[0]:
            return -1 if x[0] < y[0] else 1
        return -1 if x[1] < y[1] else 1
    return 0


# --------------------------------------------------------------------------- #
# HTTP
# --------------------------------------------------------------------------- #

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Resp:
    def __init__(self, url, status, headers, body, error=None, elapsed=0.0):
        self.url = url
        self.status = status
        self.headers = headers or {}
        self.body = body or b""
        self.error = error
        self.elapsed = elapsed

    @property
    def text(self):
        return self.body.decode("utf-8", "replace")

    def header(self, name, default=""):
        name = name.lower()
        for k, v in self.headers.items():
            if k.lower() == name:
                return v
        return default

    def header_all(self, name):
        name = name.lower()
        return [v for k, v in self.raw_headers if k.lower() == name] if hasattr(self, "raw_headers") else []


class Http:
    """Small polite HTTP client: fixed delay between requests, no redirects
    unless asked, byte cap on bodies, optional TLS verification bypass for
    local sites with self-signed certificates."""

    def __init__(self, delay=0.4, timeout=20, insecure=False, user_agent=USER_AGENT, max_bytes=400_000):
        self.delay = delay
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.user_agent = user_agent
        self.count = 0
        self._last = 0.0
        ctx = ssl.create_default_context()
        if insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        self.ctx = ctx
        https = urllib.request.HTTPSHandler(context=ctx)
        self.opener_noredir = urllib.request.build_opener(https, _NoRedirect)
        self.opener_redir = urllib.request.build_opener(https)

    def request(self, url, method="GET", data=None, headers=None, follow=False, max_bytes=None, range_bytes=None):
        wait = self.delay - (time.time() - self._last)
        if wait > 0:
            time.sleep(wait)
        h = {"User-Agent": self.user_agent, "Accept": "*/*", "Cache-Control": "no-cache"}
        if range_bytes:
            h["Range"] = "bytes=0-{}".format(range_bytes - 1)
        if headers:
            h.update(headers)
        if isinstance(data, str):
            data = data.encode("utf-8")
        req = urllib.request.Request(url, data=data, headers=h, method=method)
        opener = self.opener_redir if follow else self.opener_noredir
        cap = max_bytes or self.max_bytes
        t0 = time.time()
        self.count += 1
        try:
            r = opener.open(req, timeout=self.timeout)
            body = r.read(cap) if method != "HEAD" else b""
            resp = Resp(r.geturl(), r.status, dict(r.headers.items()), body, elapsed=time.time() - t0)
            resp.raw_headers = list(r.headers.items())
        except urllib.error.HTTPError as e:
            try:
                body = e.read(cap)
            except Exception:
                body = b""
            resp = Resp(url, e.code, dict(e.headers.items()) if e.headers else {}, body, elapsed=time.time() - t0)
            resp.raw_headers = list(e.headers.items()) if e.headers else []
        except Exception as e:  # timeouts, DNS, TLS, connection reset
            resp = Resp(url, 0, {}, b"", error="{}: {}".format(type(e).__name__, e), elapsed=time.time() - t0)
            resp.raw_headers = []
        self._last = time.time()
        return resp


def fetch_json(url, timeout=30, headers=None, cache_name=None, max_age_hours=24, error_json=False):
    """GET JSON with an optional on-disk cache. Returns (data, error).
    error_json=True: when the server answers 4xx with a JSON body (the
    wordpress.org plugin API does this for closed plugins), return that body."""
    if cache_name:
        path = os.path.join(CACHE_DIR, cache_name)
        if os.path.exists(path) and time.time() - os.path.getmtime(path) < max_age_hours * 3600:
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    return json.load(fh), None
            except Exception:
                pass
    h = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if headers:
        h.update(headers)
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=timeout) as r:
            raw = r.read()
    except urllib.error.HTTPError as e:
        if not error_json:
            return None, "HTTP {}".format(e.code)
        try:
            raw = e.read()
            json.loads(raw.decode("utf-8", "replace"))
        except Exception:
            return None, "HTTP {}".format(e.code)
    except Exception as e:
        return None, "{}: {}".format(type(e).__name__, e)
    try:
        data = json.loads(raw.decode("utf-8", "replace"))
    except Exception as e:
        return None, "bad JSON: {}".format(e)
    if cache_name:
        os.makedirs(CACHE_DIR, exist_ok=True)
        with open(os.path.join(CACHE_DIR, cache_name), "w", encoding="utf-8") as fh:
            json.dump(data, fh)
    return data, None


def download(url, dest, timeout=120):
    h = {"User-Agent": USER_AGENT}
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=timeout) as r, open(dest, "wb") as out:
            while True:
                chunk = r.read(65536)
                if not chunk:
                    break
                out.write(chunk)
        return None
    except urllib.error.HTTPError as e:
        return "HTTP {}".format(e.code)
    except Exception as e:
        return "{}: {}".format(type(e).__name__, e)


# --------------------------------------------------------------------------- #
# WordPress.org APIs (keyless)
# --------------------------------------------------------------------------- #

def core_checksums(version, locale="en_US"):
    """Official MD5 for every core file. Returns ({path: md5}, error)."""
    url = "https://api.wordpress.org/core/checksums/1.0/?version={}&locale={}".format(
        urllib.parse.quote(version), urllib.parse.quote(locale or "en_US"))
    data, err = fetch_json(url, cache_name="core-{}-{}.json".format(version, locale or "en_US"), max_age_hours=24 * 30)
    if err:
        return None, err
    sums = (data or {}).get("checksums")
    if isinstance(sums, dict) and version in sums and isinstance(sums[version], dict):
        sums = sums[version]
    if not sums:
        if locale and locale != "en_US":
            return core_checksums(version, "en_US")
        return None, "no checksums published for {} / {}".format(version, locale)
    return sums, None


def plugin_checksums(slug, version):
    """Official checksums for a wordpress.org plugin version.
    Returns ({path: [md5,...]}, error)."""
    url = "https://downloads.wordpress.org/plugin-checksums/{}/{}.json".format(
        urllib.parse.quote(slug), urllib.parse.quote(version))
    data, err = fetch_json(url, cache_name="plugin-{}-{}.json".format(slug, version), max_age_hours=24 * 30)
    if err:
        return None, err
    files = (data or {}).get("files") or {}
    out = {}
    for path, info in files.items():
        md5 = info.get("md5")
        if isinstance(md5, str):
            md5 = [md5]
        out[path] = [m.lower() for m in (md5 or [])]
    return out, None


def md5_file(path):
    h = hashlib.md5()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


# --------------------------------------------------------------------------- #
# WordPress file parsing
# --------------------------------------------------------------------------- #

def read_text(path, limit=None):
    try:
        with open(path, "rb") as fh:
            data = fh.read(limit) if limit else fh.read()
        return data.decode("utf-8", "replace")
    except Exception:
        return ""


def parse_headers(text, keys):
    """Parse WordPress file headers (Plugin Name:, Version:, ...)."""
    out = {}
    for key in keys:
        m = re.search(r"^[ \t/*#@]*" + re.escape(key) + r":(.*)$", text, re.M | re.I)
        if m:
            out[key] = re.sub(r"\s*(?:\*/|\?>).*$", "", m.group(1)).strip()
    return out


PLUGIN_HEADER_KEYS = ["Plugin Name", "Version", "Author", "Plugin URI", "Update URI", "Requires PHP", "Text Domain"]
THEME_HEADER_KEYS = ["Theme Name", "Version", "Author", "Template", "Theme URI", "Text Domain", "Update URI"]


def find_wp_root(path):
    """Return the folder that holds wp-includes/version.php, searching a
    couple of levels down (FTP mirrors often contain public_html/ or www/)."""
    path = os.path.abspath(path)
    if os.path.isfile(os.path.join(path, "wp-includes", "version.php")):
        return path
    for depth1 in sorted(os.listdir(path)) if os.path.isdir(path) else []:
        p1 = os.path.join(path, depth1)
        if os.path.isfile(os.path.join(p1, "wp-includes", "version.php")):
            return p1
        if os.path.isdir(p1):
            try:
                for depth2 in sorted(os.listdir(p1)):
                    p2 = os.path.join(p1, depth2)
                    if os.path.isfile(os.path.join(p2, "wp-includes", "version.php")):
                        return p2
            except OSError:
                pass
    return None


def wp_core_version(root):
    text = read_text(os.path.join(root, "wp-includes", "version.php"))
    v = re.search(r"\$wp_version\s*=\s*'([^']+)'", text)
    loc = re.search(r"\$wp_local_package\s*=\s*'([^']+)'", text)
    php = re.search(r"\$required_php_version\s*=\s*'([^']+)'", text)
    return (v.group(1) if v else None, loc.group(1) if loc else "en_US", php.group(1) if php else None)


def list_plugins(root, content_dir="wp-content"):
    pdir = os.path.join(root, content_dir, "plugins")
    out = []
    if not os.path.isdir(pdir):
        return out
    for name in sorted(os.listdir(pdir)):
        full = os.path.join(pdir, name)
        if os.path.isdir(full):
            main = None
            hdr = {}
            for fn in sorted(os.listdir(full)):
                if fn.lower().endswith(".php"):
                    h = parse_headers(read_text(os.path.join(full, fn), 8192), PLUGIN_HEADER_KEYS)
                    if h.get("Plugin Name"):
                        main, hdr = fn, h
                        if fn[:-4] == name:
                            break
            out.append({
                "slug": name, "type": "plugin", "path": os.path.relpath(full, root).replace("\\", "/"),
                "main_file": main, "name": hdr.get("Plugin Name"), "version": hdr.get("Version"),
                "author": hdr.get("Author"), "plugin_uri": hdr.get("Plugin URI"), "update_uri": hdr.get("Update URI"),
                "is_plugin": bool(main),
            })
        elif name.lower().endswith(".php") and name.lower() != "index.php":
            h = parse_headers(read_text(full, 8192), PLUGIN_HEADER_KEYS)
            out.append({
                "slug": name[:-4], "type": "plugin", "path": os.path.relpath(full, root).replace("\\", "/"),
                "main_file": name, "name": h.get("Plugin Name"), "version": h.get("Version"),
                "author": h.get("Author"), "single_file": True, "is_plugin": bool(h.get("Plugin Name")),
            })
    return out


def list_themes(root, content_dir="wp-content"):
    tdir = os.path.join(root, content_dir, "themes")
    out = []
    if not os.path.isdir(tdir):
        return out
    for name in sorted(os.listdir(tdir)):
        full = os.path.join(tdir, name)
        style = os.path.join(full, "style.css")
        if os.path.isdir(full):
            h = parse_headers(read_text(style, 8192), THEME_HEADER_KEYS) if os.path.isfile(style) else {}
            out.append({
                "slug": name, "type": "theme", "path": os.path.relpath(full, root).replace("\\", "/"),
                "name": h.get("Theme Name"), "version": h.get("Version"), "author": h.get("Author"),
                "parent": h.get("Template"), "is_theme": bool(h.get("Theme Name")),
            })
    return out


def redact(text):
    """Hide secrets before they go into a report."""
    text = re.sub(r"(?P<pre>define\s*\(\s*['\"](?:DB_PASSWORD|DB_USER|[A-Z_]*(?:SECRET|TOKEN|PASS|KEY|SALT)[A-Z_]*)['\"]\s*,\s*)"
                  r"(?P<q>['\"]).*?(?P=q)",
                  lambda m: m.group("pre") + m.group("q") + "***" + m.group("q"), text)
    text = re.sub(r"(?i)(\$?\w*(?:pass|passwd|pwd|secret|api_?key|token)\w*['\"]?\s*(?:=>|[=:])\s*)(['\"]?)[^'\"\s;,]{4,}\2", r"\1\2***\2", text)
    text = re.sub(r"(sk_live_|rk_live_|AKIA|AIza|ghp_|xox[bpas]-)[A-Za-z0-9_\-]{6,}", r"\1***", text)
    return text


def rel(path, root):
    return os.path.relpath(path, root).replace("\\", "/")


def now_stamp():
    return _dt.datetime.now().strftime("%Y%m%d-%H%M%S")
