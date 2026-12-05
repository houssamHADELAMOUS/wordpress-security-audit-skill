#!/usr/bin/env python3
"""Black-box HTTP audit of a WordPress site (no credentials needed).

Non-destructive by design: GET/HEAD requests, one XML-RPC system.listMethods
call, and small Range requests for files that might be large. No login
attempts, no payloads, no brute force. Requests are spaced by --delay.

Usage:
  python remote_scan.py https://example.com --out findings/remote.json
  python remote_scan.py http://mysite.test --insecure --delay 0.1
  python remote_scan.py https://example.com --probe-rest --enumerate-plugins

Run it only against sites you own or are authorized to test. Allowlist your
own IP in the site's security plugin first: enumeration probes can get you
auto-banned (see references/checklist.md "Lessons learned").
"""

from __future__ import annotations

import argparse
import json
import os
import random
import re
import socket
import ssl
import string
import sys
import urllib.parse
import datetime as dt

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Findings, Http, fetch_json, vcmp  # noqa: E402

SEC_HEADERS = {
    "strict-transport-security": ("medium", "Add HSTS: Strict-Transport-Security: max-age=31536000 (only once HTTPS works on every subdomain you include)."),
    "x-content-type-options": ("medium", "Header always set X-Content-Type-Options \"nosniff\""),
    "x-frame-options": ("medium", "Header always set X-Frame-Options \"SAMEORIGIN\" (or CSP frame-ancestors 'self')"),
    "referrer-policy": ("low", "Header always set Referrer-Policy \"strict-origin-when-cross-origin\""),
    "permissions-policy": ("low", "Header always set Permissions-Policy \"camera=(), microphone=(), geolocation=()\""),
    "content-security-policy": ("low", "Start with a report-only CSP; at minimum frame-ancestors 'self'; object-src 'none'; base-uri 'self'."),
}

# path, signature regex (bytes, matched on first bytes), severity, title, fix
EXPOSED_FILES = [
    (".env", rb"(?m)^\s*[A-Z_]{3,}\s*=", "critical", "Environment file (.env) is public", "Delete it from the web root or deny dotfiles in .htaccess / nginx."),
    (".git/HEAD", rb"^ref:\s*refs/", "critical", "Git repository is public (.git/)", "Deny /.git in server config; anyone can rebuild your source code and history."),
    (".git/config", rb"\[core\]", "critical", "Git config is public", "Deny /.git in server config."),
    (".svn/entries", rb"^\d+\s|dir\n", "high", "SVN metadata is public", "Deny /.svn."),
    (".hg/hgrc", rb"\[", "high", "Mercurial metadata is public", "Deny /.hg."),
    (".DS_Store", rb"Bud1", "low", ".DS_Store file lists folder contents", "Delete .DS_Store files and deny them."),
    ("wp-config.php.bak", rb"DB_(NAME|PASSWORD)", "critical", "wp-config backup is downloadable (database password leak)", "Delete the file now and rotate the DB password and salts."),
    ("wp-config.php.old", rb"DB_(NAME|PASSWORD)", "critical", "wp-config backup is downloadable", "Delete it and rotate the DB password and salts."),
    ("wp-config.php.save", rb"DB_(NAME|PASSWORD)", "critical", "wp-config editor save file is downloadable", "Delete it and rotate the DB password and salts."),
    ("wp-config.php.orig", rb"DB_(NAME|PASSWORD)", "critical", "wp-config backup is downloadable", "Delete it and rotate the DB password and salts."),
    ("wp-config.php~", rb"DB_(NAME|PASSWORD)", "critical", "wp-config editor backup is downloadable", "Delete it and rotate the DB password and salts."),
    ("wp-config.php.txt", rb"DB_(NAME|PASSWORD)", "critical", "wp-config copy is downloadable", "Delete it and rotate the DB password and salts."),
    (".wp-config.php.swp", rb"b0VIM|DB_", "critical", "wp-config vim swap file is downloadable", "Delete it and rotate the DB password and salts."),
    ("wp-config.bak", rb"DB_(NAME|PASSWORD)", "critical", "wp-config backup is downloadable", "Delete it and rotate the DB password and salts."),
    ("wp-config-backup.php.txt", rb"DB_(NAME|PASSWORD)", "critical", "wp-config backup is downloadable", "Delete it and rotate the DB password and salts."),
    ("wp-content/debug.log", rb"PHP (Notice|Warning|Fatal|Deprecated|Parse)|\[\d{2}-\w{3}-\d{4}", "high", "debug.log is public (paths, errors, sometimes data)", "Set WP_DEBUG_LOG to a path outside the web root, delete the log, deny *.log."),
    ("debug.log", rb"PHP (Notice|Warning|Fatal|Deprecated)", "high", "debug.log in web root is public", "Delete it and deny *.log."),
    ("error_log", rb"PHP (Notice|Warning|Fatal|Deprecated)|\[\d{2}-\w{3}-\d{4}", "medium", "PHP error_log is public", "Deny error_log in .htaccess and move logs outside the web root."),
    ("wp-admin/error_log", rb"PHP (Notice|Warning|Fatal|Deprecated)|\[\d{2}-\w{3}-\d{4}", "medium", "wp-admin/error_log is public", "Deny error_log."),
    ("php_errorlog", rb"PHP ", "medium", "php_errorlog is public", "Deny it."),
    ("phpinfo.php", rb"phpinfo\(\)|PHP Version", "high", "phpinfo() page is public", "Delete it: it reveals paths, modules, env vars and sometimes secrets."),
    ("info.php", rb"phpinfo\(\)|PHP Version", "high", "phpinfo() page is public (info.php)", "Delete it."),
    ("php.php", rb"phpinfo\(\)|PHP Version", "high", "phpinfo() page is public (php.php)", "Delete it."),
    ("test.php", rb"phpinfo\(\)|PHP Version", "high", "phpinfo() page is public (test.php)", "Delete it."),
    ("adminer.php", rb"(?i)adminer", "critical", "Adminer database tool is public", "Delete adminer.php: it is a login page straight into your database."),
    ("phpmyadmin/", rb"(?i)phpmyadmin", "high", "phpMyAdmin reachable on the site's domain", "Restrict by IP or remove; use the host panel's phpMyAdmin instead."),
    ("installer.php", rb"(?i)duplicator|installer", "critical", "Duplicator installer left on the server", "Delete installer.php, installer-backup.php and the archive; anyone could reinstall your site."),
    ("installer-backup.php", rb"(?i)duplicator|installer", "critical", "Duplicator installer backup left on the server", "Delete it."),
    ("searchreplacedb2.php", rb"(?i)search", "critical", "Search-Replace-DB script left on the server", "Delete it: it gives full DB access."),
    ("wp-admin/setup-config.php", rb"(?i)wp-config\.php.*already exists|setup-config", "info", "setup-config.php responds", "Normal on a configured site (it refuses to run). Optionally deny."),
    ("readme.html", rb"(?i)wordpress", "low", "readme.html is public (fingerprinting)", "Deny or delete readme.html (it comes back on core updates, so deny it in .htaccess)."),
    ("license.txt", rb"(?i)wordpress", "info", "license.txt is public (fingerprinting)", "Deny license.txt."),
    ("wp-config-sample.php", None, "info", "wp-config-sample.php responds", "Deny it (harmless but advertises WordPress)."),
    ("wp-content/uploads/", rb"(?i)<title>Index of|Directory listing|\[To Parent Directory\]", "medium", "Directory listing on uploads", "Options -Indexes (Apache) / autoindex off (nginx)."),
    ("wp-content/plugins/", rb"(?i)<title>Index of|Directory listing", "medium", "Directory listing on plugins (full plugin inventory)", "Options -Indexes, or add an empty index.php."),
    ("wp-content/themes/", rb"(?i)<title>Index of|Directory listing", "medium", "Directory listing on themes", "Options -Indexes."),
    ("wp-includes/", rb"(?i)<title>Index of|Directory listing", "medium", "Directory listing on wp-includes", "Options -Indexes."),
    ("wp-content/ai1wm-backups/", rb"(?i)<title>Index of|\.wpress", "critical", "All-in-One WP Migration backup folder is listable", "Move backups off the server; RewriteRule ^wp-content/ai1wm-backups/ - [F,L]."),
    ("wp-content/updraft/", rb"(?i)<title>Index of|backup_", "critical", "UpdraftPlus backup folder is listable", "Store backups off-site (remote storage) and deny the folder."),
    ("wp-content/backup-db/", rb"(?i)<title>Index of|\.sql", "critical", "Backup folder is listable", "Remove backups from the web root."),
    ("wp-content/backups-dup-lite/", rb"(?i)<title>Index of|\.zip|\.daf", "critical", "Duplicator backup folder is listable", "Remove packages from the web root."),
    ("wp-snapshots/", rb"(?i)<title>Index of|\.zip", "critical", "Duplicator wp-snapshots folder is listable", "Remove packages from the web root."),
    ("wp-content/uploads/wc-logs/", rb"(?i)<title>Index of|\.log", "high", "WooCommerce logs folder is listable", "Deny wc-logs; logs may contain order and API data."),
    ("wp-content/uploads/wpo-plugins-tables-list.json", rb"\{", "low", "WP-Optimize table list is public", "Deny it."),
    ("composer.json", rb"\"require\"|\"name\"", "low", "composer.json is public (dependency fingerprinting)", "Deny *.json/lock in the web root or move them out."),
    ("composer.lock", rb"\"packages\"", "low", "composer.lock is public (exact dependency versions)", "Deny it."),
    ("package.json", rb"\"dependencies\"|\"name\"", "info", "package.json is public", "Deny it."),
    (".htaccess", rb"(?i)rewrite|<ifmodule|deny|require", "high", ".htaccess is readable over HTTP", "Server misconfig: deny ^\\.ht files."),
    (".user.ini", rb"=", "high", ".user.ini is readable over HTTP", "Deny .user.ini (it can reveal auto_prepend_file paths)."),
    ("wp-content/wflogs/rules.php", rb"<\?php|wordfence", "info", "Wordfence logs folder responds", "Normally protected; verify it does not list or download."),
    ("xmlrpc.php?rsd", rb"(?i)<rsd", "info", "XML-RPC RSD endpoint responds", "Fine if XML-RPC is needed; else block xmlrpc.php."),
]

BACKUP_GUESSES = [
    "backup.zip", "backup.tar.gz", "backup.sql", "site.zip", "www.zip", "public_html.zip", "html.zip", "wordpress.zip",
    "db.sql", "dump.sql", "database.sql", "wp.sql", "mysql.sql", "data.sql", "{host}.zip", "{host}.sql", "{host}.tar.gz",
    "{hostbase}.zip", "{hostbase}.sql", "wp-content.zip", "backup.wpress", "{hostbase}.wpress",
]

ARCHIVE_SIGS = [
    (rb"^PK\x03\x04", "zip"), (rb"^\x1f\x8b", "gzip"), (rb"^BZh", "bzip2"), (rb"^7z\xbc\xaf", "7z"), (rb"^Rar!", "rar"),
    (rb"(?i)(CREATE TABLE|INSERT INTO|-- MySQL dump|-- phpMyAdmin SQL Dump|DROP TABLE)", "sql"),
]

RISKY_NAMESPACES = {
    "mwai/v1": "AI Engine: versions below 3.1.4 leaked an MCP bearer token in the REST index (admin takeover). Check version.",
    "mcp/v1": "MCP endpoint: confirm it requires authentication and is actually used.",
    "wp-abilities/v1": "WordPress Abilities API: confirm abilities exposed to anonymous users are intended.",
    "elementor/v1": "Elementor: keep updated; routes should need auth.",
    "wc/store/v1": "WooCommerce Store API: public by design; card-testing target. Rate limit checkout / use CAPTCHA on payment.",
    "wc/store": "WooCommerce Store API (legacy namespace).",
    "cartflows/v1": "CartFlows: check for public data routes.",
    "wcf/v1": "Cart abandonment / CartFlows: check routes for public personal data.",
    "contact-form-7/v1": "Contact Form 7: public feedback route is normal; keep updated.",
    "jetpack/v4": "Jetpack: requires XML-RPC/connection; keep updated.",
    "wpcode/v1": "WPCode: snippet management must require admin.",
    "code-snippets/v1": "Code Snippets: must require admin; snippets are arbitrary PHP.",
    "litespeed/v1": "LiteSpeed Cache: keep updated; several past unauth bugs.",
    "litespeed/v3": "LiteSpeed Cache: keep updated; several past unauth bugs.",
    "hostinger-ai-assistant/v1": "Host AI assistant: confirm routes require auth; remove if unused.",
    "wp-file-manager/v1": "File manager plugin: high-risk class (past unauth RCE). Remove if not essential.",
    "ultimate-member/v1": "Ultimate Member: past privilege-escalation bugs; keep updated.",
    "forminator/v1": "Forminator: keep updated.",
}

PLUGIN_GUESS_LIST = [
    "woocommerce", "elementor", "elementor-pro", "contact-form-7", "wordpress-seo", "seo-by-rank-math", "wpforms-lite",
    "classic-editor", "akismet", "jetpack", "wordfence", "really-simple-ssl", "litespeed-cache", "wp-rocket",
    "w3-total-cache", "wp-super-cache", "all-in-one-wp-migration", "updraftplus", "duplicator", "wp-file-manager",
    "file-manager-advanced", "ai-engine", "insert-headers-and-footers", "code-snippets", "wpcode-premium",
    "really-simple-captcha", "limit-login-attempts-reloaded", "wps-hide-login", "all-in-one-seo-pack",
    "advanced-custom-fields", "advanced-custom-fields-pro", "elementskit-lite", "essential-addons-for-elementor-lite",
    "royal-elementor-addons", "ultimate-member", "forminator", "ninja-forms", "gravityforms", "wp-mail-smtp",
    "redirection", "smart-slider-3", "revslider", "layerslider", "js_composer", "the-events-calendar", "mailchimp-for-wp",
    "woo-cart-abandonment-recovery", "woocommerce-payments", "woocommerce-gateway-stripe", "cartflows", "loginizer",
    "sucuri-scanner", "better-wp-security", "all-in-one-wp-security-and-firewall", "wp-statistics", "popup-maker",
    "duplicate-page", "duplicate-post", "wp-optimize", "autoptimize", "breeze", "hostinger", "litespeed-cache",
    "backuply", "backwpup", "wpvivid-backuprestore", "post-smtp", "easy-wp-smtp", "wp-fastest-cache", "beaver-builder-lite-version",
    "astra-sites", "starter-templates", "header-footer-elementor", "premium-addons-for-elementor", "happy-elementor-addons",
    "everest-forms", "user-registration", "profile-builder", "give", "learnpress", "tutor", "bbpress", "buddypress",
    "wp-user-avatar", "ml-slider", "nextgen-gallery", "envira-gallery-lite", "wpdiscuz", "tablepress", "shortcodes-ultimate",
]


def rand_token(n=10):
    return "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(n))


class Scanner:
    def __init__(self, base, http, f, args):
        self.base = base.rstrip("/") + "/"
        self.http = http
        self.f = f
        self.args = args
        self.home = None
        self.soft404 = None
        u = urllib.parse.urlparse(self.base)
        self.host = u.hostname or ""
        self.scheme = u.scheme
        self.plugins = {}
        self.themes = {}
        self.wp_version = None
        self.is_wp = False

    def url(self, path):
        return urllib.parse.urljoin(self.base, path.lstrip("/"))

    def get(self, path, **kw):
        sep = "&" if "?" in path else "?"
        bust = "" if kw.pop("nobust", False) or not self.args.cache_bust else "{}_cb={}".format(sep, rand_token(6))
        return self.http.request(self.url(path) + bust, **kw)

    def looks_soft404(self, r):
        if not self.soft404 or r.status != 200:
            return False
        s = self.soft404
        if s["status"] == 200 and abs(len(r.body) - s["len"]) < max(200, s["len"] * 0.05):
            return True
        return False

    # ------------------------------------------------------------------ #
    def baseline(self):
        r = self.get("/", follow=True)
        if r.status == 0:
            raise SystemExit("Cannot reach {}: {}".format(self.base, r.error))
        self.home = r
        body = r.text
        self.is_wp = bool(re.search(r"wp-content/|wp-includes/|wp-json|wp-emoji", body))
        self.f.inventory["home_status"] = r.status
        self.f.inventory["final_url"] = r.url
        self.f.inventory["is_wordpress"] = self.is_wp
        nf = self.get("/{}-{}.html".format(rand_token(12), rand_token(4)))
        self.soft404 = {"status": nf.status, "len": len(nf.body)}
        if nf.status == 200:
            self.f.note("Server answers 200 for missing pages (soft 404). File checks use content signatures to avoid false positives.")
        if not self.is_wp:
            self.f.note("No WordPress markers on the homepage; results may be partial (headless/cached/WAF challenge?).")
        # WAF / CDN fingerprints
        waf = []
        hdrs = {k.lower(): v for k, v in r.headers.items()}
        if "cf-ray" in hdrs:
            waf.append("Cloudflare")
        if "x-sucuri-id" in hdrs or "x-sucuri-cache" in hdrs:
            waf.append("Sucuri")
        if "x-litespeed-cache" in hdrs or "LiteSpeed" in hdrs.get("server", ""):
            waf.append("LiteSpeed")
        if "x-akamai-transformed" in hdrs or "akamai" in hdrs.get("server", "").lower():
            waf.append("Akamai")
        if "x-hcdn-request-id" in hdrs or "hcdn" in hdrs.get("server", "").lower():
            waf.append("Hostinger CDN")
        if "x-wpe-request-id" in hdrs:
            waf.append("WP Engine")
        if "x-kinsta-cache" in hdrs:
            waf.append("Kinsta")
        self.f.inventory["edge"] = waf
        if waf:
            self.f.note("Edge/CDN detected: {}. Purge its cache after changes; results may be cached.".format(", ".join(waf)))

    # ------------------------------------------------------------------ #
    def fingerprint(self):
        body = self.home.text
        m = re.search(r'<meta name="generator" content="WordPress ([0-9.]+)', body)
        if m:
            self.wp_version = m.group(1)
            self.f.add("version-generator-meta", "5", "low", "WordPress version in generator meta tag",
                       "<meta name=\"generator\" content=\"WordPress {}\">".format(self.wp_version),
                       "remove_action('wp_head','wp_generator'); also filter the_generator for feeds.")
        for slug, ver in re.findall(r"wp-content/plugins/([a-zA-Z0-9_\-]+)/[^\"'\s>]*?(?:\?ver=([0-9][0-9a-zA-Z.\-]*))?[\"'\s>]", body):
            if ver and slug not in self.plugins:
                self.plugins[slug] = ver
            else:
                self.plugins.setdefault(slug, None)
        for slug in re.findall(r"wp-content/themes/([a-zA-Z0-9_\-]+)/", body):
            self.themes.setdefault(slug, None)
        if not self.wp_version:
            feed = self.get("/feed/", follow=True)
            m = re.search(r"<generator>https?://wordpress\.org/\?v=([0-9.]+)</generator>", feed.text)
            if m:
                self.wp_version = m.group(1)
                self.f.add("version-feed", "5", "low", "WordPress version leaks in RSS feed generator", "feed <generator> v={}".format(m.group(1)),
                           "add_filter('the_generator', '__return_empty_string');")
        if not self.wp_version:
            m = re.search(r"wp-includes/[^\"']+\?ver=([0-9]\.[0-9.]+)", body)
            if m:
                self.wp_version = m.group(1) + " (guess from asset ?ver)"
        self.f.inventory["wp_version"] = self.wp_version
        # themes: read style.css version
        for slug in list(self.themes)[:5]:
            r = self.get("/wp-content/themes/{}/style.css".format(slug), range_bytes=4096)
            m = re.search(r"(?im)^\s*Version:\s*([0-9][^\s*]*)", r.text) if r.status in (200, 206) else None
            if m:
                self.themes[slug] = m.group(1)
        # plugins: readme.txt stable tag gives the installed version
        for slug in list(self.plugins):
            if self.plugins[slug]:
                continue
            r = self.get("/wp-content/plugins/{}/readme.txt".format(slug), range_bytes=4096)
            m = re.search(r"(?im)^\s*Stable tag:\s*([0-9][^\s]*)", r.text) if r.status in (200, 206) else None
            if m:
                self.plugins[slug] = m.group(1)
        if self.args.enumerate_plugins:
            for slug in PLUGIN_GUESS_LIST:
                if slug in self.plugins:
                    continue
                r = self.get("/wp-content/plugins/{}/readme.txt".format(slug), range_bytes=4096)
                if r.status in (200, 206) and re.search(r"(?i)===|Contributors:|Stable tag:", r.text) and not self.looks_soft404(r):
                    m = re.search(r"(?im)^\s*Stable tag:\s*([0-9][^\s]*)", r.text)
                    self.plugins[slug] = m.group(1) if m else None
        self.f.inventory["plugins"] = [{"slug": s, "version": v, "type": "plugin"} for s, v in sorted(self.plugins.items())]
        self.f.inventory["themes"] = [{"slug": s, "version": v, "type": "theme"} for s, v in sorted(self.themes.items())]
        readable = [s for s, v in self.plugins.items() if v]
        if readable:
            self.f.add("plugin-versions-public", "5", "info", "Plugin versions can be read from public files",
                       ", ".join("{} {}".format(s, self.plugins[s]) for s in sorted(readable)[:25]),
                       "Optional: deny readme.txt / changelog.txt under wp-content (see assets/htaccess-root.conf). Fixing versions matters more than hiding them.")

    # ------------------------------------------------------------------ #
    def check_core_version(self):
        if not self.wp_version or "guess" in str(self.wp_version) or self.args.offline:
            return
        data, err = fetch_json("https://api.wordpress.org/core/stable-check/1.0/", cache_name="core-stable-check.json", max_age_hours=12)
        if err or not data:
            self.f.note("Could not reach api.wordpress.org stable-check ({}).".format(err))
            return
        status = data.get(self.wp_version)
        if status == "insecure":
            self.f.add("core-insecure", "13", "critical", "WordPress core {} is flagged INSECURE by wordpress.org".format(self.wp_version),
                       "api.wordpress.org/core/stable-check says '{}'".format(status), "Update WordPress core now (Dashboard -> Updates), then enable auto-updates for minor/security releases.")
        elif status == "outdated":
            self.f.add("core-outdated", "13", "medium", "WordPress core {} is outdated".format(self.wp_version),
                       "stable-check: outdated", "Update to the latest release.")
        elif status == "latest":
            self.f.ok("13", "WordPress core is the latest release", self.wp_version)

    # ------------------------------------------------------------------ #
    def check_user_enum(self):
        leaked = []
        for i in range(1, self.args.max_author + 1):
            r = self.get("/?author={}".format(i))
            loc = r.header("location")
            m = re.search(r"/author/([^/?#]+)", loc or "")
            if r.status in (301, 302, 307, 308) and m:
                leaked.append(("?author={}".format(i), m.group(1)))
            elif r.status == 200 and not self.looks_soft404(r):
                # plain permalinks: no redirect, but the archive's <body class="... author author-<slug> author-<id>">
                body_tag = re.search(r"<body[^>]*class=[\"']([^\"']*)[\"']", r.text)
                classes = body_tag.group(1).split() if body_tag else []
                if "author" in classes:
                    slugs = [c[7:] for c in classes if c.startswith("author-") and not c[7:].isdigit()]
                    if slugs:
                        leaked.append(("?author={}".format(i), slugs[0]))
        if leaked:
            names = sorted({b for _, b in leaked})
            self.f.add("enum-author-param", "1", "critical", "Usernames leak through /?author=N redirects: {}".format(", ".join(names)),
                       "; ".join("{} -> /author/{}/".format(a, b) for a, b in leaked),
                       "Block ?author= for visitors (assets/mu-plugin + .htaccess rule) and change user_nicename so it is not the login.",
                       usernames=names)
        else:
            self.f.ok("1", "?author=N does not reveal usernames")

        rest_hits = []
        for path in ["/wp-json/wp/v2/users", "/wp-json/wp/v2/users/1", "/?rest_route=/wp/v2/users", "/wp-json/wp/v2/users?per_page=100"]:
            r = self.get(path)
            if r.status == 200:
                try:
                    data = json.loads(r.text)
                except Exception:
                    continue
                users = data if isinstance(data, list) else [data] if isinstance(data, dict) and "slug" in data else []
                for u in users:
                    if isinstance(u, dict) and "slug" in u:
                        rest_hits.append("{} -> id={} slug={} name={}".format(path, u.get("id"), u.get("slug"), u.get("name")))
        if rest_hits:
            self.f.add("enum-rest-users", "1", "critical", "REST API lists users to anonymous visitors",
                       "\n".join(sorted(set(rest_hits))[:15]),
                       "Require login for /wp/v2/users (rest_endpoints / rest_pre_dispatch filter, see assets/mu-plugin) + .htaccess layer.")
        else:
            self.f.ok("1", "REST /wp/v2/users is not public")

        for path, fid in [("/author-sitemap.xml", "enum-yoast-author-sitemap"), ("/wp-sitemap-users-1.xml", "enum-core-users-sitemap"),
                          ("/sitemap_author.xml", "enum-author-sitemap-aioseo"), ("/author-sitemap1.xml", "enum-author-sitemap-rankmath")]:
            r = self.get(path, follow=True)
            if r.status == 200 and "/author/" in r.text and "<loc>" in r.text:
                names = sorted(set(re.findall(r"/author/([^/<]+)/", r.text)))[:10]
                self.f.add(fid, "1", "high", "Author sitemap exposes user slugs ({})".format(path), ", ".join(names),
                           "Disable author sitemaps (Yoast: author archives off; core: wp_sitemaps_add_provider filter).")

        r = self.get("/wp-json/oembed/1.0/embed?url={}".format(urllib.parse.quote(self.base)), nobust=True)
        m = re.search(r'"author_name"\s*:\s*"([^"]+)"', r.text) if r.status == 200 else None
        if m:
            self.f.add("enum-oembed", "1", "medium", "oEmbed reveals the author's name", '"author_name":"{}"'.format(m.group(1)),
                       "Filter oembed_response_data to unset author_name and author_url.")
        feed = self.get("/feed/", follow=True)
        creators = sorted(set(re.findall(r"<dc:creator><!\[CDATA\[([^\]]+)\]\]></dc:creator>", feed.text)))
        if creators:
            self.f.add("enum-feed-creator", "1", "low", "RSS feed shows author display names", ", ".join(creators[:10]),
                       "Show the site name instead (the_author filter) or make display names non-identifying.")
        cls = sorted(set(re.findall(r"comment-author-([a-z0-9_\-\.@]+)", self.home.text)))
        if cls:
            self.f.add("enum-comment-class", "1", "medium", "comment-author-<username> CSS classes leak usernames", ", ".join(cls[:10]),
                       "Strip comment-author-* classes with the comment_class filter.")

    # ------------------------------------------------------------------ #
    def check_exposed_files(self):
        hostbase = self.host.split(".")[0] if self.host else "site"
        for path, sig, sev, title, fix in EXPOSED_FILES:
            r = self.get(path, range_bytes=4096)
            if r.status in (200, 206) and not self.looks_soft404(r):
                body = r.body[:4096]
                if sig is None or re.search(sig, body):
                    check = "2" if re.search(r"(?i)backup|wp-config|snapshots|updraft|ai1wm|dup", path) else "5"
                    self.f.add("exposed-" + re.sub(r"[^a-z0-9]+", "-", path.lower()).strip("-"), check,
                               sev, title, "{} -> HTTP {} ({} bytes sampled)".format(self.url(path), r.status, len(body)), fix)
        for guess in BACKUP_GUESSES:
            path = guess.format(host=self.host, hostbase=hostbase)
            r = self.get(path, range_bytes=512, method="GET")
            if r.status in (200, 206) and not self.looks_soft404(r):
                kind = None
                for sig, name in ARCHIVE_SIGS:
                    if re.search(sig, r.body[:512]):
                        kind = name
                        break
                if path.endswith(".wpress") and r.body[:4] and not r.body.lstrip().startswith(b"<"):
                    kind = kind or "wpress"
                if kind:
                    self.f.add("exposed-backup-" + re.sub(r"[^a-z0-9]+", "-", path.lower()), "2", "critical",
                               "Downloadable backup archive: /{}".format(path), "HTTP {} first bytes look like {}".format(r.status, kind),
                               "Delete it from the web root now. Treat the database as leaked: rotate all admin passwords, DB password, salts, API keys.")

    # ------------------------------------------------------------------ #
    def check_headers(self):
        r = self.home
        hdrs = {k.lower(): v for k, v in r.headers.items()}
        missing = []
        for h, (sev, fix) in SEC_HEADERS.items():
            if h == "x-frame-options" and "frame-ancestors" in hdrs.get("content-security-policy", ""):
                continue
            if h == "strict-transport-security" and not r.url.startswith("https"):
                continue
            if h not in hdrs:
                missing.append(h)
                self.f.add("header-missing-" + h, "6", sev, "Missing security header: {}".format(h), "GET {} -> no {}".format(r.url, h), fix)
        if not missing:
            self.f.ok("6", "All main security headers present")
        xp = hdrs.get("x-powered-by")
        if xp:
            self.f.add("header-x-powered-by", "6", "low", "X-Powered-By reveals stack: {}".format(xp), "x-powered-by: " + xp,
                       "Header always unset X-Powered-By; expose_php = Off in php.ini / .user.ini.")
        server = hdrs.get("server", "")
        if re.search(r"\d+\.\d+", server):
            self.f.add("header-server-version", "6", "low", "Server header shows version: {}".format(server), "server: " + server,
                       "ServerTokens Prod (Apache) / server_tokens off (nginx).")
        if hdrs.get("x-pingback"):
            self.f.add("header-x-pingback", "7", "low", "X-Pingback header advertises xmlrpc.php", "x-pingback: " + hdrs["x-pingback"],
                       "Remove it with the wp_headers filter (assets/mu-plugin does this).")
        # cookies
        cookies = [v for k, v in getattr(r, "raw_headers", []) if k.lower() == "set-cookie"]
        for c in cookies:
            name = c.split("=", 1)[0]
            low = c.lower()
            probs = []
            if r.url.startswith("https") and "secure" not in low:
                probs.append("Secure")
            if "httponly" not in low and not name.startswith(("wp-settings", "woocommerce_recently_viewed", "wp_lang")):
                probs.append("HttpOnly")
            if "samesite" not in low:
                probs.append("SameSite")
            if probs:
                self.f.add("cookie-flags-" + re.sub(r"[^a-z0-9]+", "-", name.lower())[:40], "X3", "low",
                           "Cookie {} is missing flags: {}".format(name, ", ".join(probs)), c[:200],
                           "Set session.cookie_secure/httponly/samesite in PHP config; fix the plugin that sets it.")

    # ------------------------------------------------------------------ #
    def check_https(self):
        if self.scheme == "https":
            http_url = "http://" + self.base.split("://", 1)[1]
            r = self.http.request(http_url, follow=False)
            loc = r.header("location")
            if r.status == 0:
                pass
            elif r.status in (301, 302, 307, 308) and loc.startswith("https://"):
                if r.status in (302, 307):
                    self.f.add("https-redirect-temporary", "X3", "low", "HTTP to HTTPS redirect is temporary ({})".format(r.status), loc,
                               "Use a 301 redirect so browsers and search engines remember HTTPS.")
                else:
                    self.f.ok("X3", "HTTP redirects to HTTPS", "{} -> {}".format(r.status, loc))
            elif r.status == 200:
                self.f.add("https-no-redirect", "X3", "high", "Site is served over plain HTTP without redirecting to HTTPS",
                           "{} -> 200".format(http_url), "Force HTTPS with a 301 at the server/CDN and set siteurl/home to https.")
            # certificate expiry
            try:
                port = urllib.parse.urlparse(self.base).port or 443
                ctx = ssl.create_default_context()
                with socket.create_connection((self.host, port), timeout=10) as sock:
                    with ctx.wrap_socket(sock, server_hostname=self.host) as s:
                        cert = s.getpeercert()
                        proto = s.version()
                exp = dt.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
                days = (exp - dt.datetime.utcnow()).days
                self.f.inventory["tls"] = {"protocol": proto, "expires": exp.isoformat(), "days_left": days}
                if days < 14:
                    self.f.add("tls-expiring", "X3", "high" if days < 5 else "medium", "TLS certificate expires in {} days".format(days),
                               cert["notAfter"], "Renew the certificate / check auto-renewal.")
                if proto in ("TLSv1", "TLSv1.1"):
                    self.f.add("tls-old-protocol", "X3", "medium", "Server negotiated old {}".format(proto), proto, "Disable TLS 1.0/1.1.")
            except ssl.SSLCertVerificationError as e:
                self.f.add("tls-invalid-cert", "X3", "high", "TLS certificate does not validate", str(e)[:300], "Install a valid certificate (Let's Encrypt).")
            except Exception as e:
                self.f.note("TLS check skipped: {}".format(e))
        else:
            r = self.http.request("https://" + self.base.split("://", 1)[1], follow=False)
            if r.status == 0:
                if not re.search(r"(localhost|\.test|\.local|127\.0\.0\.1)", self.host):
                    self.f.add("https-missing", "X3", "high", "Site has no working HTTPS", r.error or "", "Install a TLS certificate and redirect HTTP to HTTPS.")
            else:
                self.f.note("Scanned over http:// although HTTPS answers; rescan the https:// URL for header checks.")

    # ------------------------------------------------------------------ #
    def check_xmlrpc(self):
        body = '<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName><params></params></methodCall>'
        r = self.http.request(self.url("/xmlrpc.php"), method="POST", data=body, headers={"Content-Type": "text/xml"})
        methods = re.findall(r"<string>([a-zA-Z0-9_.]+)</string>", r.text)
        self.f.inventory["xmlrpc_status"] = r.status
        if r.status == 200 and methods:
            auth_methods = [m for m in methods if m.startswith(("wp.", "metaWeblog.", "blogger.", "mt."))]
            sev = "medium"
            title = "XML-RPC is enabled ({} methods)".format(len(methods))
            evidence = "system.listMethods -> {} methods; system.multicall={}; pingback.ping={}".format(
                len(methods), "system.multicall" in methods, "pingback.ping" in methods)
            self.f.add("xmlrpc-enabled", "7", sev, title, evidence,
                       "add_filter('xmlrpc_enabled','__return_false'); remove pingback methods; block xmlrpc.php fully if Jetpack/mobile apps are not used.")
            if "pingback.ping" in methods:
                self.f.add("xmlrpc-pingback", "7", "medium", "XML-RPC pingback.ping is available (DDoS reflection / SSRF-style port probing)",
                           "pingback.ping in listMethods", "Unset pingback.ping and pingback.extensions.getPingbacks via xmlrpc_methods filter.")
            if auth_methods and "system.multicall" in methods:
                # listMethods always lists auth methods, even when the xmlrpc_enabled filter refuses every login.
                # Only a login attempt tells them apart: fault 405 = logins disabled, 403 = logins accepted (guessable).
                fix = "Disable XML-RPC authentication (xmlrpc_enabled false, assets/mu-plugin) or block xmlrpc.php."
                if self.args.login_probe:
                    probe = ('<?xml version="1.0"?><methodCall><methodName>wp.getUsersBlogs</methodName><params>'
                             '<param><value><string>audit-{}</string></value></param><param><value><string>{}</string></value></param>'
                             '</params></methodCall>').format(rand_token(8), rand_token(16))
                    pr = self.http.request(self.url("/xmlrpc.php"), method="POST", data=probe, headers={"Content-Type": "text/xml"})
                    code = re.search(r"<name>faultCode</name>\s*<value>\s*<int>(\d+)</int>", pr.text)
                    if code and code.group(1) == "405":
                        self.f.ok("7", "XML-RPC logins are disabled (fault 405)")
                        for it in self.f.items:
                            if it["id"] == "xmlrpc-enabled" and "pingback.ping" not in methods:
                                it["severity"] = "low"
                                it["title"] += ": logins disabled and pingbacks removed"
                    else:
                        self.f.add("xmlrpc-multicall-bruteforce", "7", "high", "XML-RPC accepts logins: password guessing in bulk via system.multicall",
                                   "{} auth methods; a login with a random user got fault {}".format(len(auth_methods), code.group(1) if code else "?"), fix)
                else:
                    self.f.add("xmlrpc-auth-methods", "7", "review", "XML-RPC lists authentication methods (system.multicall brute force if logins are on)",
                               "{} auth methods listed. Re-run with --login-probe (one failed login, random user) to confirm.".format(len(auth_methods)), fix)
        elif r.status in (403, 404, 405, 410, 444):
            self.f.ok("7", "xmlrpc.php blocked or disabled", "HTTP {}".format(r.status))
        else:
            self.f.ok("7", "XML-RPC did not list methods", "HTTP {}".format(r.status))

    # ------------------------------------------------------------------ #
    def check_rest(self):
        r = self.get("/wp-json/", nobust=True, max_bytes=3_000_000)
        if r.status != 200:
            r = self.get("/?rest_route=/", nobust=True, max_bytes=3_000_000)
        try:
            idx = json.loads(r.text) if r.status == 200 else None
        except Exception:
            idx = None
        if not idx:
            self.f.note("REST index not readable (HTTP {}). Fine if intentionally restricted.".format(r.status))
            return
        namespaces = idx.get("namespaces", [])
        self.f.inventory["rest_namespaces"] = namespaces
        routes = idx.get("routes", {}) or {}
        self.f.inventory["rest_route_count"] = len(routes)
        for ns in namespaces:
            if ns in RISKY_NAMESPACES:
                sev = "high" if ns in ("mwai/v1", "mcp/v1", "wp-file-manager/v1") else "info"
                self.f.add("rest-ns-" + re.sub(r"[^a-z0-9]+", "-", ns), "10", sev, "REST namespace to review: {}".format(ns),
                           RISKY_NAMESPACES[ns], "Confirm the plugin is current and sensitive routes return 401/403 when logged out.")
        tokenish = []
        for route in routes:
            for part in route.split("/"):
                if len(part) >= 24 and re.fullmatch(r"[A-Za-z0-9_\-]+", part) and re.search(r"\d", part) and re.search(r"[A-Za-z]", part):
                    tokenish.append(route)
        if tokenish:
            self.f.add("rest-token-in-route", "10", "critical", "REST index contains route(s) with an embedded secret-looking token",
                       "\n".join(tokenish[:10]),
                       "This is the AI Engine < 3.1.4 MCP token leak pattern. Update the plugin, rotate the token, disable 'No-Auth URL'.")
        raw = r.text
        if re.search(r"(?i)\"(api[_-]?key|secret|bearer|token)\"\s*:\s*\"[A-Za-z0-9_\-]{20,}\"", raw):
            self.f.add("rest-index-secret", "10", "high", "REST index JSON contains a key/secret/token value", "pattern matched in /wp-json/",
                       "Find the plugin that adds it to the index and update/remove it.")
        if self.args.probe_rest:
            core = ("wp/v2", "oembed/1.0", "wp-site-health/v1", "wp-block-editor/v1", "batch/v1")
            open_routes = []
            n = 0
            for route, info in routes.items():
                if route.startswith(tuple("/" + c for c in core)) or "(?P<" in route or route.count("/") < 2:
                    continue
                methods = set()
                for ep in info.get("endpoints", []):
                    methods.update(ep.get("methods", []))
                if "GET" not in methods:
                    continue
                n += 1
                if n > 60:
                    break
                rr = self.get("/wp-json" + route, nobust=True)
                if rr.status == 200 and len(rr.body) > 2 and rr.text.strip() not in ("[]", "{}", "null", "true", "false"):
                    pii = bool(re.search(r"(?i)(\"email\"|@[a-z0-9\-]+\.[a-z]{2,}|\"phone\"|\"billing|\"address)", rr.text))
                    open_routes.append(("PII? " if pii else "") + "{} -> {} bytes".format(route, len(rr.body)))
            if open_routes:
                sev = "high" if any(o.startswith("PII?") for o in open_routes) else "review"
                self.f.add("rest-open-get-routes", "10", sev, "Custom REST routes answer anonymous GET with data ({})".format(len(open_routes)),
                           "\n".join(open_routes[:25]), "Check each route's permission_callback; personal data must need auth.")
        # CORS
        cr = self.http.request(self.url("/wp-json/"), headers={"Origin": "https://evil.example"})
        acao = cr.header("access-control-allow-origin")
        acac = cr.header("access-control-allow-credentials")
        if acao in ("https://evil.example", "*") and acac.lower() == "true":
            self.f.add("cors-reflect-credentials", "X4", "high", "REST API reflects any Origin with credentials",
                       "ACAO={} ACAC={}".format(acao, acac), "Remove the custom CORS code/plugin; only allow known origins.")

    # ------------------------------------------------------------------ #
    def check_login(self):
        r = self.get("/wp-login.php", nobust=True)
        hidden = r.status in (404, 403, 410) or (r.status in (301, 302) and "wp-login" not in r.header("location"))
        self.f.inventory["wp_login_status"] = r.status
        if r.status == 200 and "user_login" in r.text:
            self.f.add("login-default-url", "14", "low", "Default login page /wp-login.php is public",
                       "GET /wp-login.php -> 200 with login form",
                       "Optional: hide the login URL (WPS Hide Login), and in any case limit attempts + 2FA. Hiding is not a substitute for 2FA.")
            if not re.search(r"(?i)(recaptcha|hcaptcha|turnstile|wordfence|limit-login|loginizer|itsec|aiowps|two-factor|2fa|wp-2fa|cf-turnstile)", r.text):
                self.f.add("login-no-visible-protection", "14", "review", "No visible CAPTCHA / limit-login / 2FA marker on the login page",
                           "No known protection plugin fingerprint in wp-login.php HTML",
                           "Confirm in wp-admin that login attempts are limited and 2FA is on for admins (may be server-side and invisible).")
        elif hidden:
            self.f.ok("14", "wp-login.php is hidden or protected", "HTTP {}".format(r.status))
        if self.args.login_probe and r.status == 200 and "user_login" in r.text:
            user = "audit-" + rand_token(8)
            pr = self.http.request(self.url("/wp-login.php"), method="POST",
                                   data=urllib.parse.urlencode({"log": user, "pwd": rand_token(16), "wp-submit": "Log In", "testcookie": "1"}),
                                   headers={"Content-Type": "application/x-www-form-urlencoded", "Cookie": "wordpress_test_cookie=WP%20Cookie%20check"})
            if re.search(r"(?i)(is not registered|n'est pas enregistr|unknown username|no está registrado|nicht registriert)", pr.text):
                self.f.add("login-username-oracle", "3", "medium", "Login error tells whether a username exists",
                           "One login attempt with a random username returned the 'not registered' message",
                           "Return one generic error for unknown user and wrong password (authenticate/login_errors filter; assets/mu-plugin).")
        # registration
        rr = self.get("/wp-login.php?action=register", nobust=True)
        if rr.status == 200 and "user_email" in rr.text and "registration" in rr.text.lower() and "user_login" in rr.text:
            self.f.add("registration-open", "14", "review", "User registration form is open",
                       "/wp-login.php?action=register shows a form",
                       "Turn off 'Anyone can register' unless needed; check default_role is subscriber/customer.")

    # ------------------------------------------------------------------ #
    def check_misc(self):
        r = self.get("/wp-cron.php", nobust=True)
        if r.status == 200:
            self.f.add("wp-cron-public", "X12", "info", "wp-cron.php is publicly triggerable",
                       "GET /wp-cron.php -> 200", "On busy sites: define('DISABLE_WP_CRON', true) and run a real server cron.")
        r = self.get("/wp-admin/load-scripts.php?c=1&load%5Bchunk_0%5D=jquery-core&ver=1", nobust=True)
        if r.status == 200 and len(r.body) > 1000:
            self.f.add("load-scripts-public", "X12", "low", "load-scripts.php concatenation is public (CVE-2018-6389 style resource abuse)",
                       "GET /wp-admin/load-scripts.php -> 200", "define('CONCATENATE_SCRIPTS', false); or require auth for /wp-admin/load-*.php at the edge.")
        rb = self.get("/robots.txt", nobust=True)
        if rb.status == 200:
            interesting = [ln for ln in rb.text.splitlines() if re.search(r"(?i)disallow:.*(backup|old|admin[^-]|private|secret|dev|staging|test|\.sql|\.zip)", ln)]
            if interesting:
                self.f.add("robots-disclosure", "5", "info", "robots.txt points at interesting paths", "\n".join(interesting[:10]),
                           "Don't list secret paths in robots.txt; protect them instead.")
        # WooCommerce
        if any(s.startswith("woocommerce") for s in self.plugins) or "woocommerce" in self.home.text:
            self.f.inventory["woocommerce"] = True
            self.f.add("woo-present", "4", "review", "WooCommerce detected: checkout abuse, fake orders and card testing need server-side checks",
                       "woocommerce assets on homepage",
                       "Run the DB audit (orders per IP/phone) and review checkout rate limits / honeypot / CAPTCHA on payment.")
        # PHP version from header
        xp = self.home.header("x-powered-by")
        m = re.search(r"PHP/(\d+\.\d+)", xp or "")
        if m:
            self.f.inventory["php_version"] = m.group(1)
            if vcmp(m.group(1), "8.1") < 0:
                self.f.add("php-eol", "X8", "high", "PHP {} is end-of-life (no security fixes)".format(m.group(1)), "x-powered-by: " + xp,
                           "Upgrade to a supported PHP (8.2+ in 2026) in the hosting panel after testing on staging.")

    def run(self):
        self.baseline()
        self.fingerprint()
        self.check_core_version()
        self.check_user_enum()
        self.check_exposed_files()
        self.check_headers()
        self.check_https()
        self.check_xmlrpc()
        self.check_rest()
        self.check_login()
        self.check_misc()
        self.f.inventory["requests_sent"] = self.http.count


def main():
    ap = argparse.ArgumentParser(description="Non-destructive black-box WordPress security scan.")
    ap.add_argument("url", help="Site URL, e.g. https://example.com")
    ap.add_argument("--out", help="Write findings JSON here")
    ap.add_argument("--delay", type=float, default=0.4, help="Seconds between requests (default 0.4)")
    ap.add_argument("--timeout", type=int, default=20)
    ap.add_argument("--insecure", action="store_true", help="Skip TLS verification (local self-signed sites)")
    ap.add_argument("--max-author", type=int, default=5, help="How many ?author=N ids to try (default 5)")
    ap.add_argument("--no-cache-bust", dest="cache_bust", action="store_false", help="Don't append a random query param")
    ap.add_argument("--enumerate-plugins", action="store_true", help="Also probe ~90 popular plugin slugs (more requests)")
    ap.add_argument("--probe-rest", action="store_true", help="GET custom REST routes anonymously to find data leaks")
    ap.add_argument("--login-probe", action="store_true", help="Send ONE failed login with a random username to test the error message")
    ap.add_argument("--offline", action="store_true", help="Don't call api.wordpress.org")
    ap.add_argument("--user-agent", default=None)
    args = ap.parse_args()

    url = args.url if "://" in args.url else "https://" + args.url
    http = Http(delay=args.delay, timeout=args.timeout, insecure=args.insecure, **({"user_agent": args.user_agent} if args.user_agent else {}))
    f = Findings("remote_scan", url)
    Scanner(url, http, f, args).run()
    f.write(args.out)
    f.print_summary()
    if args.out:
        print("\nJSON written to {}".format(args.out))


if __name__ == "__main__":
    main()
