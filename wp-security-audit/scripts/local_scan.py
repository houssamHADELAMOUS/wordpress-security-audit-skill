#!/usr/bin/env python3
"""Offline security scan of a WordPress file tree (local install or FTP mirror).

It only READS files. It never executes PHP from the scanned site, because a
compromised site's code must be treated as hostile.

Sections (each maps to references/checklist.md):
  inventory      core version/locale, plugins, themes, mu-plugins, drop-ins
  checksums      core + wordpress.org plugins vs official MD5 (needs internet)
  wp-config      debug, salts, file editor, DB user, host-header URLs, ...
  exposure       backups, logs, VCS folders, installers, phpinfo, adminer
  uploads        executable files, missing .htaccess, PHP hidden in images
  server-config  .htaccess / .user.ini: auto_prepend, handlers, redirects
  malware        webshells, obfuscation, backdoor admins, hidden users, miners
  hygiene        duplicate/leftover plugins, file managers, default themes
  code-review    SAST leads in custom/premium code (SQLi, XSS, LFI, CSRF, authz,
                 object injection, SSRF, open redirect, privilege escalation)
  recent         recently modified PHP (incident response)
  permissions    world-writable files (from the FTP manifest)

Usage:
  python local_scan.py C:/laragon/www/mysite --out audit/findings/local.json
  python local_scan.py audit/mirror --manifest audit/manifest.json --out audit/findings/local.json
  python local_scan.py <path> --offline            # skip checksum downloads
  python local_scan.py <path> --sast all           # code-review every plugin, not only custom ones
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import datetime as dt

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import (Findings, core_checksums, plugin_checksums, md5_file, read_text, find_wp_root,  # noqa: E402
                    wp_core_version, list_plugins, list_themes, redact, rel, vcmp)

CORE_ROOT_FILES = {
    "index.php", "wp-activate.php", "wp-blog-header.php", "wp-comments-post.php", "wp-config.php", "wp-config-sample.php",
    "wp-cron.php", "wp-links-opml.php", "wp-load.php", "wp-login.php", "wp-mail.php", "wp-settings.php", "wp-signup.php",
    "wp-trackback.php", "xmlrpc.php", "readme.html", "license.txt",
}
DROPINS = {
    "advanced-cache.php": "page cache (WP Rocket, LiteSpeed, W3TC...)", "object-cache.php": "object cache (Redis, Memcached)",
    "db.php": "custom database class (Query Monitor, HyperDB, W3TC)", "db-error.php": "custom DB error page",
    "install.php": "custom install routine", "maintenance.php": "custom maintenance page", "sunrise.php": "multisite domain mapping",
    "blog-deleted.php": "multisite", "blog-inactive.php": "multisite", "blog-suspended.php": "multisite",
    "php-error.php": "custom fatal error page", "fatal-error-handler.php": "custom fatal error handler",
}
CODE_EXT = {".php", ".php3", ".php4", ".php5", ".php7", ".php8", ".phtml", ".phar", ".pht", ".inc", ".module"}
JS_EXT = {".js", ".mjs"}
EXEC_EXT_RE = re.compile(r"\.(php\d?|phtml|phar|pht|phps|cgi|pl|py|sh|asp|aspx|jsp|shtml)$", re.I)
DOUBLE_EXT_RE = re.compile(r"\.(php\d?|phtml|phar|pht)\.[a-z0-9]{2,4}$", re.I)
BACKUP_RE = re.compile(r"\.(wpress|sql|sql\.gz|sql\.zip|sql\.bz2|bak|daf|jpa|tar|tar\.gz|tgz|gz|zip|7z|rar)$", re.I)
SKIP_WALK = {"node_modules", ".git", ".svn", ".hg", ".idea", ".vscode"}
CACHE_DIRS = ("wp-content/cache/", "wp-content/litespeed/", "wp-content/et-cache/", "wp-content/uploads/cache/",
              "wp-content/w3tc-config/", "wp-content/wflogs/", "wp-content/upgrade/", "wp-content/uploads/elementor/css/")

# --------------------------------------------------------------------------- #
# Rule sets
# --------------------------------------------------------------------------- #
I = re.I
INPUT = r"\$_(?:GET|POST|REQUEST|COOKIE|FILES)"
# include/require as a statement, not 'include' => (array key), includes_url(), $x->include
KW_INCLUDE = r"(?<![\w'\"$>:-])(?:include|require)(?:_once)?(?![\w'\"])"
UNSAFE_INPUT = r"\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)"

# (id, severity, title, regex, flags, confidence, fix)
MALWARE_RULES = [
    ("mw-eval-input", "critical", "eval/assert of request data (webshell)",
     r"\b(?:eval|assert|create_function)\s*\(\s*(?:stripslashes\s*\(\s*|base64_decode\s*\(\s*|urldecode\s*\(\s*)?" + UNSAFE_INPUT, 0, "high",
     "Treat as a backdoor: remove the file/line, then follow the incident-response steps (references/malware-and-incident-response.md)."),
    ("mw-eval-decode", "high", "eval() of decoded/compressed data (obfuscated code)",
     r"\beval\s*\(\s*(?:\$\w+\s*\(\s*)?(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|rawurldecode|hex2bin|convert_uudecode|pack)\s*\(", 0, "high",
     "Decode it safely (print, never execute) and compare with the official file. Reinstall the component from a trusted source."),
    ("mw-decode-chain", "high", "Nested decode chain (gzinflate(base64_decode(...)))",
     r"\b(?:gzinflate|gzuncompress|gzdecode|str_rot13)\s*\(\s*(?:base64_decode|str_rot13|gzinflate)\s*\(", 0, "medium",
     "Common in malware and in some license-check code. Inspect; reinstall from vendor."),
    ("mw-input-callable", "critical", "Request data called as a function ($_POST['x'](...))",
     INPUT + r"\s*\[[^\]]{1,40}\]\s*\(", 0, "high", "Backdoor pattern. Remove and investigate."),
    ("mw-callfunc-input", "critical", "Request data used as a callback",
     r"\b(?:call_user_func(?:_array)?|array_map|array_filter|array_walk|usort|uasort|register_shutdown_function|register_tick_function|iterator_apply)\s*\(\s*" + INPUT, 0, "high",
     "Backdoor pattern. Remove and investigate."),
    ("mw-shell-input", "critical", "OS command built from request data",
     r"\b(?:system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\([^;]{0,120}" + UNSAFE_INPUT, 0, "high",
     "Remote command execution. Remove; check server for further compromise."),
    ("mw-backtick-input", "critical", "Backtick shell execution with request data", r"`[^`\n]{0,120}" + INPUT, 0, "high",
     "Remote command execution. Remove."),
    ("mw-preg-e", "high", "preg_replace with /e modifier (code execution)",
     r"preg_replace\s*\(\s*['\"]([^\w\s\\])[^'\"]{0,200}\1[imsxuADSUXJ]*e[imsxuADSUXJ]*['\"]", 0, "medium",
     "Legacy code execution trick. Replace with preg_replace_callback or remove."),
    ("mw-hex-include", "high", "include/require of a hex-encoded path",
     KW_INCLUDE + r"\s*\(?\s*['\"](?:\\x[0-9a-fA-F]{2}|\\[0-7]{3}){4,}", 0, "high",
     "Classic hidden-loader backdoor (often loads a fake .ico). Remove both files."),
    ("mw-include-nonphp", "high", "include/require of an image/ico/txt file",
     KW_INCLUDE + r"\s*\(?\s*[^;\n]{0,160}\.(?:ico|png|jpe?g|gif|bmp|svg|txt|log)['\"]\s*\)?\s*;", I, "medium",
     "Code is being loaded from a non-PHP file: open that file; it usually holds the payload."),
    ("mw-webshell-marker", "critical", "Known webshell / mailer marker",
     r"(?:FilesMan|WSOsetcookie|WSO_VERSION|b374k|r57shell|c99shell|c99_buff|IndoXploit|AnonymousFox|ALFA_DATA|alfacgiapi|"
     r"Leaf PHPMailer|leafmailer|wp-vcd|div_code_name|tmpcontentx|Mister Spy|MrSpy|Hacked By|uname\s+-a.{0,40}/etc/passwd|"
     r"\bfx29sh\b|\bP\.A\.S\.\b|Bypass Shell|BlackShell|wso\s*shell|webshell)", I, "high",
     "Webshell or spam mailer. Remove, rotate every credential, check for more files with the same mtime."),
    ("mw-wpvcd", "critical", "WP-VCD malware (nulled themes/plugins dropper)",
     r"(?:wp-vcd\.php|wp-tmp\.php|class\.theme-modules\.php|class\.plugin-modules\.php|\$tmpcontent\s*=\s*@?file_get_contents\s*\(\s*['\"]http)", I, "high",
     "WP-VCD spreads through nulled themes/plugins. Remove the nulled component, clean every theme's functions.php, wp-includes extras."),
    ("mw-strrev-decode", "high", "Reversed function name (e.g. strrev('edoced_46esab'))",
     r"strrev\s*\(\s*['\"](?:edoced_46esab|etalfnizg|tressa|lave|cexe_llehs|metsys)['\"]", I, "high", "Obfuscated backdoor. Remove."),
    ("mw-globals-obf", "medium", "Obfuscated variable/function indirection",
     r"(?:\$\{\s*['\"]\\x[0-9a-fA-F]{2}|\$GLOBALS\s*\[\s*['\"](?:\\x[0-9a-fA-F]{2}|[O0_]{6,})|\$[O0_]{8,}\s*\(|(?:\$\w+\s*\(\s*){3}\$)", 0, "medium",
     "Typical of encoded malware (and of some ionCube-free license encoders). Inspect."),
    ("mw-chr-chain", "medium", "Long chr() concatenation", r"(?:chr\s*\(\s*\d+\s*\)\s*\.\s*){10,}", I, "medium", "Obfuscation. Inspect."),
    ("mw-upload-to-input-path", "critical", "Uploader that writes to a path chosen by the request",
     r"move_uploaded_file\s*\(\s*\$_FILES\s*\[[^\]]+\]\s*\[\s*['\"]tmp_name['\"]\s*\]\s*,\s*[^;]{0,80}\$_(?:GET|POST|REQUEST)", 0, "high",
     "File-upload backdoor. Remove."),
    ("mw-write-php", "medium", "Code writes a .php file", r"\b(?:file_put_contents|fwrite|fputs)\s*\([^;\n]{0,200}\.php['\"]", I, "low",
     "Legit for caches/installers; suspicious elsewhere. Check what is written and from where."),
    ("mw-miner", "high", "Cryptominer reference", r"(?:coinhive|cryptonight|coinimp|webminepool|cryptoloot|minero\.cc|monero\s*miner)", I, "high",
     "Remove the script and find how it was injected (file or database)."),
    ("mw-remote-payload", "high", "Fetches remote code then runs/writes it",
     r"(?:file_get_contents|wp_remote_get|wp_remote_retrieve_body|curl_exec|fopen|stream_get_contents)\s*\([^;\n]{0,200}\)\s*;?[^;\n]{0,80}\b(?:eval|assert|include|require|create_function)\b", I, "medium",
     "Remote code execution / update-from-attacker pattern. Inspect the URL."),
]

JS_RULES = [
    ("js-packer", "low", "Packed JavaScript (eval(function(p,a,c,k,e,...)))", r"eval\(function\(p,a,c,k,e,[rd]\)", 0, "low",
     "Common in old libraries and in injected malware. Compare with the original library file."),
    ("js-fromcharcode", "medium", "Long String.fromCharCode payload", r"String\.fromCharCode\(\s*(?:\d+\s*,\s*){40,}", 0, "medium",
     "Typical injected redirect/skimmer. Compare with original file."),
    ("js-docwrite-unescape", "medium", "document.write(unescape(...))", r"document\.write\s*\(\s*unescape\s*\(", 0, "medium", "Typical injected script."),
    ("js-atob-script", "medium", "Decodes base64 and injects a script", r"atob\s*\(\s*['\"][A-Za-z0-9+/=]{120,}['\"]\s*\)", 0, "low",
     "Inspect what is decoded; card skimmers often use this."),
    ("js-skimmer", "high", "Possible card skimmer (reads card fields and sends them out)",
     r"(?:cc_number|cardnumber|card-number|cvv|cvc).{0,300}(?:XMLHttpRequest|fetch\s*\(|navigator\.sendBeacon|new\s+Image\s*\(\s*\)\.src)", I, "low",
     "Verify against the payment plugin's original JS. Skimmers are often injected into checkout scripts."),
    ("mw-miner", "high", "Cryptominer reference", r"(?:coinhive|cryptonight|coinimp|webminepool|cryptoloot)", I, "high", "Remove."),
]

NULLED_RULES = [
    ("nulled-marker", "high", "Nulled / redistributed copy marker",
     r"(?:\bnulled\b|gpl\s?times|babiato|wpnull|null24|codelist\.cc|gplplus|gpldl|festingervault|wplocker|freshwp|themelock|nulljungle|"
     r"gpl-?vault|weadown|downloadfreethemes|nulledfire|wordpressnull)", I, "medium",
     "Delete it and reinstall a genuine copy from the vendor account. Nulled code is the #1 source of WordPress backdoors."),
    ("nulled-license-bypass", "medium", "License check forced to 'valid'",
     r"update_option\s*\(\s*['\"][a-z0-9_\-]*licen[sc]e[a-z0-9_\-]*['\"]\s*,\s*['\"](?:valid|active|activated|ok)['\"]", I, "medium",
     "Typical of nulled plugins. Reinstall from the vendor."),
]

SECRET_RULES = [
    ("secret-stripe-live", "high", "Stripe live secret key in code", r"\b[sr]k_live_[0-9a-zA-Z]{20,}", 0, "high", "Rotate the key in Stripe; load it from wp-config/env."),
    ("secret-aws", "high", "AWS access key id in code", r"\bAKIA[0-9A-Z]{16}\b", 0, "high", "Rotate in AWS IAM."),
    ("secret-google", "medium", "Google API key in code", r"\bAIza[0-9A-Za-z_\-]{35}\b", 0, "medium", "Restrict the key by referrer/API in Google Cloud, or rotate."),
    ("secret-github", "high", "GitHub token in code", r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{36}\b", 0, "high", "Revoke the token."),
    ("secret-slack", "high", "Slack token in code", r"\bxox[bpas]-[A-Za-z0-9\-]{20,}", 0, "high", "Revoke the token."),
    ("secret-private-key", "high", "Private key in code", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", 0, "high", "Remove and rotate."),
    ("secret-openai", "high", "OpenAI/Anthropic API key in code", r"\b(?:sk-(?:proj-)?[A-Za-z0-9_\-]{32,}|sk-ant-[A-Za-z0-9_\-]{30,})", 0, "medium",
     "Rotate the key; store it in wp-config/env, never in theme/plugin files."),
]

SAST_LINE_RULES = [
    ("sast-sqli-input", "high", "SQL query built with request data",
     r"\$wpdb\s*->\s*(?:query|get_results|get_row|get_var|get_col)\s*\([^;]*" + INPUT, 0, "medium",
     "Use $wpdb->prepare() with %d/%s/%i placeholders; never concatenate input."),
    ("sast-sqli-interp", "review", "SQL query with interpolated/concatenated variable (no prepare)",
     r"\$wpdb\s*->\s*(?:query|get_results|get_row|get_var|get_col)\s*\(\s*(?:\"[^\"]*\$\w|'[^']*'\s*\.\s*\$(?!wpdb->\w+\b\s*\.)|\"[^\"]*\{\$)", 0, "low",
     "Trace where the variable comes from. If any part is user-controlled, switch to $wpdb->prepare()."),
    ("sast-sqli-prepare-interp", "review", "Variable interpolated INSIDE $wpdb->prepare() (prepare does not protect it)",
     r"->\s*prepare\s*\(\s*\"[^\"]*\$(?!wpdb)\w", 0, "low", "Move the variable to a placeholder argument."),
    ("sast-xss-echo-input", "high", "Request data echoed without escaping (reflected XSS)",
     r"(?:\becho\b|\bprint\b|<\?=)[^;]*" + r"(?:\$_(?:GET|POST|REQUEST|COOKIE)|\$_SERVER\s*\[\s*['\"](?:PHP_SELF|REQUEST_URI|QUERY_STRING|HTTP_REFERER|HTTP_USER_AGENT|HTTP_HOST)['\"])", 0, "medium",
     "Escape on output: esc_html(), esc_attr(), esc_url(), wp_kses_post()."),
    ("sast-lfi", "critical", "include/require path from request data (LFI/RFI)",
     KW_INCLUDE + r"[^;=]*" + INPUT, 0, "medium", "Never include a path from input; map allowed values to fixed files."),
    ("sast-file-op-input", "high", "File read/write/delete with a path from request data (path traversal)",
     r"\b(?:file_get_contents|readfile|fopen|file|unlink|file_put_contents|copy|rename|rmdir|mkdir|wp_delete_file|fpassthru)\s*\([^;]*" + INPUT, 0, "medium",
     "Validate against an allowlist; use basename()/realpath() and confirm the result stays in the intended folder."),
    ("sast-unserialize-input", "high", "unserialize() of request data (PHP object injection)",
     r"\b(?:maybe_)?unserialize\s*\([^;]*" + INPUT, 0, "medium", "Use json_decode() instead, or unserialize(..., ['allowed_classes' => false])."),
    ("sast-ssrf", "high", "HTTP request to a URL from request data (SSRF)",
     r"\b(?:wp_remote_get|wp_remote_post|wp_remote_request|wp_remote_head|download_url|file_get_contents|curl_init|fsockopen)\s*\([^;]*" + INPUT, 0, "medium",
     "Use wp_safe_remote_get() and validate the host against an allowlist."),
    ("sast-open-redirect", "medium", "Redirect to a URL from request data (open redirect)",
     r"(?:\bwp_redirect\s*\(|header\s*\(\s*['\"]Location:)[^;]*" + INPUT, I, "medium", "Use wp_safe_redirect() / wp_validate_redirect()."),
    ("sast-update-option-input", "critical", "update_option() with request-controlled option name/value (site takeover)",
     r"\bupdate_(?:site_)?option\s*\(\s*(?:sanitize_\w+\s*\(\s*|wp_unslash\s*\(\s*)?" + INPUT, 0, "medium",
     "Never let input choose the option name. Allowlist option keys and check current_user_can('manage_options') + nonce."),
    ("sast-user-meta-input", "critical", "User meta key chosen by request data (can write wp_capabilities)",
     r"\b(?:update_user_meta|update_user_option|add_user_meta|update_metadata)\s*\([^,]+,\s*(?:sanitize_\w+\s*\(\s*|wp_unslash\s*\(\s*)?" + INPUT, 0, "medium",
     "Allowlist meta keys; never accept the key from the request."),
    ("sast-role-input", "critical", "User role taken from request data (privilege escalation)",
     r"(?:['\"]role['\"]\s*=>\s*(?:sanitize_\w+\s*\(\s*|wp_unslash\s*\(\s*)?" + INPUT + r"|->\s*(?:set_role|add_role|add_cap)\s*\(\s*(?:sanitize_\w+\s*\(\s*)?" + INPUT + ")", 0, "medium",
     "Hard-code the role, or allowlist non-privileged roles server-side."),
    ("sast-user-from-input", "critical", "wp_insert_user/wp_update_user fed directly from request array",
     r"\bwp_(?:insert|update)_user\s*\(\s*(?:wp_unslash\s*\(\s*)?\$_(?:POST|REQUEST|GET)\s*\)", 0, "high", "Build the array field by field; never pass $_POST."),
    ("sast-auth-bypass", "critical", "Login/session set from request data (authentication bypass)",
     r"\b(?:wp_set_auth_cookie|wp_set_current_user)\s*\(\s*(?:(?:int|absint|intval)\s*\(\s*)?" + INPUT, 0, "high",
     "Only call these after verifying a password/OTP/signed token."),
    ("sast-extract-input", "high", "extract() on request data (variable overwrite)", r"\bextract\s*\(\s*" + INPUT, 0, "high", "Read the keys you need explicitly."),
    ("sast-cmd-var", "review", "Shell command with a variable", r"\b(?:exec|system|shell_exec|passthru|popen|proc_open)\s*\(\s*[^)'\"]*\$", 0, "low",
     "Make sure no part comes from users; use escapeshellarg()."),
    ("sast-loose-token-compare", "medium", "Loose == comparison against a request token (type juggling)",
     r"(?:==|!=)\s*" + INPUT + r"\s*\[\s*['\"][^'\"]*(?:token|key|secret|hash|code|nonce|sig)[^'\"]*['\"]\s*\]", I, "medium",
     "Use hash_equals() for secrets and === elsewhere."),
    ("sast-weak-random", "low", "Weak randomness for a secret value",
     r"(?:token|secret|password|reset|otp|api_?key|coupon)[^;\n]{0,60}=\s*[^;\n]{0,40}\b(?:rand|mt_rand|uniqid|lcg_value|microtime|md5\s*\(\s*time)\s*\(", I, "low",
     "Use wp_generate_password(), random_bytes() or wp_rand()."),
    ("sast-xff-trust", "info", "Trusts X-Forwarded-For / client IP headers", r"\$_SERVER\s*\[\s*['\"]HTTP_(?:X_FORWARDED_FOR|CLIENT_IP|X_REAL_IP)['\"]", 0, "low",
     "Spoofable unless the site is behind a proxy you control. Don't use it for security decisions without that."),
    ("sast-svg-upload", "review", "SVG uploads enabled", r"['\"]svg['\"]\s*=>\s*['\"]image/svg\+xml['\"]", 0, "low",
     "SVG can carry JavaScript (stored XSS). Sanitize SVGs (e.g. Safe SVG) or restrict uploads to admins."),
]

STATE_CHANGERS = r"(?:update_option|add_option|delete_option|wp_insert_post|wp_update_post|wp_delete_post|update_post_meta|update_user_meta|" \
                 r"wp_insert_user|wp_update_user|wp_delete_user|\$wpdb\s*->\s*(?:insert|update|delete|query|replace)|move_uploaded_file|" \
                 r"file_put_contents|unlink|wp_mail|set_role|wp_set_auth_cookie|wp_handle_upload|media_handle_upload|activate_plugin|switch_theme)"
DATA_LEAKERS = r"(?:get_users|get_userdata|get_user_by|WP_User_Query|\$wpdb\s*->\s*get_(?:results|row|col|var)|wc_get_orders|get_post_meta|get_option)"


# --------------------------------------------------------------------------- #

def compile_rules(rules):
    return [(rid, sev, title, re.compile(rx, flags), conf, fix) for rid, sev, title, rx, flags, conf, fix in rules]


MALWARE = compile_rules(MALWARE_RULES)
JSR = compile_rules(JS_RULES)
NULLED = compile_rules(NULLED_RULES)
SECRETS = compile_rules(SECRET_RULES)
SAST = compile_rules(SAST_LINE_RULES)

SANITIZERS_ON_LINE = re.compile(r"(?:\b(?:esc_html|esc_attr|esc_url|esc_js|esc_textarea|esc_sql|wp_kses\w*|intval|absint|floatval|htmlspecialchars|htmlentities|"
                                r"sanitize_\w+|wp_json_encode|json_encode|number_format|prepare)\b|\(\s*(?:int|float|bool)\s*\))")


def _is_comment(line):
    """True for lines that are only a comment. A line like `/* x */ eval(...)`
    is NOT a comment: code after a closed block comment still counts."""
    s = line.lstrip()
    if s.startswith(("/*", "*")):
        end = s.find("*/")
        return end == -1 or not s[end + 2:].strip()
    return s.startswith(("//", "#")) and not s.startswith("#[")


class Scan:
    def __init__(self, root, args, f):
        self.root = root
        self.args = args
        self.f = f
        self.verified = set()        # rel paths that match official checksums
        self.unverified_components = set()  # rel dirs of plugins/themes with no official checksums
        self.manifest = None
        self.files = []              # rel paths of all files found locally
        self.hits = {}               # rule id -> count, to cap noise
        self.component_of = {}

    # ------------------------------------------------------------------ #
    def add_hit(self, fid, check, sev, title, evidence, fix, conf, path):
        key = fid
        self.hits[key] = self.hits.get(key, 0) + 1
        cap = self.args.max_per_rule
        if self.hits[key] == cap + 1:
            self.f.note("Rule {} hit more than {} times; further hits omitted (re-run with --max-per-rule).".format(fid, cap))
        if self.hits[key] > cap:
            return
        self.f.add("{}:{}".format(fid, path), check, sev, title, evidence, fix, confidence=conf, rule=fid, file=path)

    # ------------------------------------------------------------------ #
    def walk(self):
        for dp, dns, fns in os.walk(self.root):
            dns[:] = [d for d in dns if d not in SKIP_WALK]
            for fn in fns:
                self.files.append(rel(os.path.join(dp, fn), self.root))
        if self.args.manifest:
            with open(self.args.manifest, "r", encoding="utf-8-sig") as fh:
                self.manifest = json.load(fh)

    def all_paths(self):
        """Local files + remote-only files from the manifest (with sizes)."""
        out = {p: None for p in self.files}
        if self.manifest:
            for e in self.manifest.get("entries", []):
                if e.get("type") == "file":
                    out[e["path"]] = e.get("size")
        return out

    def abspath(self, relp):
        return os.path.join(self.root, *relp.split("/"))

    # ------------------------------------------------------------------ #
    def inventory(self):
        ver, locale, req_php = wp_core_version(self.root)
        plugins = list_plugins(self.root)
        themes = list_themes(self.root)
        mu_dir = os.path.join(self.root, "wp-content", "mu-plugins")
        mu = sorted(os.listdir(mu_dir)) if os.path.isdir(mu_dir) else []
        dropins = [d for d in DROPINS if os.path.isfile(os.path.join(self.root, "wp-content", d))]
        self.f.inventory.update({
            "wp_root": self.root, "wp_version": ver, "locale": locale, "required_php": req_php,
            "plugins": plugins, "themes": themes, "mu_plugins": mu, "dropins": dropins,
        })
        for p in plugins:
            self.component_of[p["path"]] = p
        for t in themes:
            self.component_of[t["path"]] = t
        if mu:
            self.f.add("mu-plugins-present", "11", "review", "Must-use plugins present ({}): they always run and are hidden from the Plugins screen".format(len(mu)),
                       ", ".join(mu[:30]), "Confirm each file is yours/your host's. Attackers love mu-plugins for persistence.")
        for d in dropins:
            self.f.add("dropin-" + d, "11", "info", "Drop-in present: wp-content/{} ({})".format(d, DROPINS[d]), "wp-content/" + d,
                       "Confirm a known plugin created it (header/comment names the plugin).")
        return ver, locale

    # ------------------------------------------------------------------ #
    def checksums(self, ver, locale):
        if self.args.offline or not ver:
            self.f.note("Checksum verification skipped ({}).".format("offline" if self.args.offline else "core version unknown"))
            return
        sums, err = core_checksums(ver, locale)
        if err:
            self.f.note("Core checksums unavailable for {} {}: {}".format(ver, locale, err))
        else:
            modified, missing = [], []
            for path, md5 in sums.items():
                if path.startswith("wp-content/"):
                    # bundled themes/plugins: mark untouched copies as verified, never report them missing
                    ap = self.abspath(path)
                    if os.path.isfile(ap) and md5_file(ap) == md5:
                        self.verified.add(path)
                    continue
                ap = self.abspath(path)
                if not os.path.isfile(ap):
                    missing.append(path)
                    continue
                if md5_file(ap) == md5:
                    self.verified.add(path)
                else:
                    modified.append(path)
            official = set(sums)
            extra = [p for p in self.files if (p.startswith("wp-admin/") or p.startswith("wp-includes/")) and p not in official]
            extra_code = [p for p in extra if os.path.splitext(p)[1].lower() in CODE_EXT | {".ico", ".js", ".txt", ".html"}]
            if modified:
                sev = "critical" if any(m.endswith(".php") for m in modified) else "high"
                self.f.add("core-modified", "11", sev, "{} WordPress core file(s) differ from the official {} release".format(len(modified), ver),
                           "\n".join(modified[:40]), "Reinstall core (Dashboard -> Updates -> Re-install, or wp core download --force --skip-content) "
                           "after saving a copy of the modified files for analysis.")
            else:
                self.f.ok("11", "All core files match official checksums", "WordPress {} {}".format(ver, locale))
            if extra_code:
                self.f.add("core-extra-files", "11", "critical", "{} unexpected file(s) inside wp-admin/ or wp-includes/".format(len(extra_code)),
                           "\n".join(extra_code[:40]), "Core folders should contain only official files. Inspect, then delete and reinstall core.")
            if missing:
                self.f.add("core-missing-files", "11", "low", "{} core file(s) missing".format(len(missing)), "\n".join(missing[:15]),
                           "Re-install core to restore them.")
            # root
            root_extra = [p for p in self.files if "/" not in p and p not in CORE_ROOT_FILES]
            root_php = [p for p in root_extra if EXEC_EXT_RE.search(p)]
            if root_php:
                self.f.add("root-extra-php", "11", "high", "Non-core executable file(s) in the web root", "\n".join(root_php[:30]),
                           "Identify each one. Unknown PHP files in the root are a common backdoor location (e.g. random-name.php, wp-l0gin.php).",
                           confidence="medium")
        # plugins
        for p in self.f.inventory.get("plugins", []):
            if p.get("single_file") or not p.get("version"):
                self.unverified_components.add(p["path"])
                continue
            psums, perr = plugin_checksums(p["slug"], p["version"])
            if perr:
                p["wporg"] = False
                self.unverified_components.add(p["path"])
                continue
            p["wporg"] = True
            base = p["path"] + "/"
            mod, extra_php = [], []
            for path, md5s in psums.items():
                ap = self.abspath(base + path)
                if os.path.isfile(ap):
                    if md5_file(ap) in md5s:
                        self.verified.add(base + path)
                    else:
                        mod.append(path)
            official = set(psums)
            for fp in self.files:
                if fp.startswith(base):
                    sub = fp[len(base):]
                    if sub not in official and EXEC_EXT_RE.search(sub):
                        extra_php.append(sub)
            if mod or extra_php:
                sev = "critical" if extra_php else "high"
                self.f.add("plugin-tampered-" + p["slug"], "11", sev,
                           "Plugin {} {} differs from wordpress.org ({} modified, {} extra executable files)".format(p["slug"], p["version"], len(mod), len(extra_php)),
                           "modified: {}\nextra: {}".format(", ".join(mod[:15]), ", ".join(extra_php[:15])),
                           "Delete the plugin folder and reinstall the same version from wordpress.org; inspect the extra files first.",
                           confidence="high" if extra_php else "medium")
            time.sleep(0.05)
        for t in self.f.inventory.get("themes", []):
            self.unverified_components.add(t["path"])  # themes have no checksum API; reviewed by rules
        n_ver = sum(1 for p in self.f.inventory.get("plugins", []) if p.get("wporg"))
        self.f.note("Checksums: {} core/plugin files verified and skipped by the heuristics; {} wordpress.org plugins verified.".format(len(self.verified), n_ver))

    # ------------------------------------------------------------------ #
    def wp_config(self):
        cfg = os.path.join(self.root, "wp-config.php")
        above = os.path.join(os.path.dirname(self.root), "wp-config.php")
        path = cfg if os.path.isfile(cfg) else above if os.path.isfile(above) else None
        if not path:
            self.f.note("wp-config.php not found locally (not downloaded, or kept above the web root).")
            return
        text = read_text(path)
        defs = {}
        for m in re.finditer(r"define\s*\(\s*['\"](\w+)['\"]\s*,\s*(.+?)\s*\)\s*;", text):
            defs[m.group(1)] = m.group(2).strip()
        self.f.inventory["wp_config_constants"] = sorted(defs)

        def truthy(name):
            v = defs.get(name, "").lower()
            return v in ("true", "1", "'1'", '"1"')

        if truthy("WP_DEBUG"):
            self.f.add("config-wp-debug", "15", "medium", "WP_DEBUG is true", "define('WP_DEBUG', {})".format(defs["WP_DEBUG"]),
                       "Fine on a local copy; must be false in production.")
            if defs.get("WP_DEBUG_DISPLAY", "true").lower() not in ("false", "0"):
                self.f.add("config-debug-display", "15", "medium", "Errors are displayed to visitors (WP_DEBUG_DISPLAY not false)",
                           "WP_DEBUG on, WP_DEBUG_DISPLAY={}".format(defs.get("WP_DEBUG_DISPLAY", "(default true)")),
                           "define('WP_DEBUG_DISPLAY', false); @ini_set('display_errors', 0);")
        if defs.get("WP_DEBUG_LOG", "").lower() in ("true", "1"):
            self.f.add("config-debug-log-default", "15", "high", "WP_DEBUG_LOG writes to wp-content/debug.log (publicly downloadable by default)",
                       "define('WP_DEBUG_LOG', {})".format(defs["WP_DEBUG_LOG"]),
                       "Point it outside the web root: define('WP_DEBUG_LOG', '/home/user/logs/wp-debug.log'); and deny *.log.")
        if not truthy("DISALLOW_FILE_EDIT") and not truthy("DISALLOW_FILE_MODS"):
            self.f.add("config-file-edit", "8", "medium", "Theme/plugin file editor is enabled in wp-admin",
                       "DISALLOW_FILE_EDIT not set", "define('DISALLOW_FILE_EDIT', true); in wp-config.php")
        else:
            self.f.ok("8", "File editor disabled")
        salts = ["AUTH_KEY", "SECURE_AUTH_KEY", "LOGGED_IN_KEY", "NONCE_KEY", "AUTH_SALT", "SECURE_AUTH_SALT", "LOGGED_IN_SALT", "NONCE_SALT"]
        missing = [s for s in salts if s not in defs]
        weak = [s for s in salts if s in defs and ("put your unique phrase here" in defs[s] or len(defs[s].strip("'\"")) < 32)]
        vals = [defs[s] for s in salts if s in defs]
        if missing or weak:
            self.f.add("config-salts-weak", "15", "high", "Authentication keys/salts missing or default",
                       "missing: {} weak: {}".format(", ".join(missing) or "-", ", ".join(weak) or "-"),
                       "Generate new ones at https://api.wordpress.org/secret-key/1.1/salt/ (this logs everyone out).")
        elif len(set(vals)) < len(vals):
            self.f.add("config-salts-duplicate", "15", "medium", "Some salts are identical", "duplicate values", "Regenerate all salts.")
        else:
            self.f.ok("15", "Unique salts present")
        m = re.search(r"\$table_prefix\s*=\s*['\"]([^'\"]*)['\"]", text)
        if m:
            self.f.inventory["table_prefix"] = m.group(1)
            if m.group(1) == "wp_":
                self.f.add("config-table-prefix", "X9", "info", "Default table prefix wp_", "$table_prefix = 'wp_'",
                           "Low value on its own; only change it on a fresh install or with a tested migration.")
        if re.search(r"['\"]root['\"]", defs.get("DB_USER", "")):
            self.f.add("config-db-root", "15", "medium", "Database user is root", "DB_USER = root",
                       "Use a dedicated DB user with rights on this database only.")
        if defs.get("DB_PASSWORD", "x").strip("'\"") == "":
            self.f.add("config-db-empty-pass", "15", "medium", "Database password is empty", "DB_PASSWORD = ''",
                       "Fine on a local dev box; never in production.")
        if truthy("WP_ALLOW_REPAIR"):
            self.f.add("config-allow-repair", "15", "high", "WP_ALLOW_REPAIR is on (repair page is public, no login needed)",
                       "define('WP_ALLOW_REPAIR', true)", "Remove the line.")
        if defs.get("AUTOMATIC_UPDATER_DISABLED", "").lower() == "true" or defs.get("WP_AUTO_UPDATE_CORE", "").lower() == "false":
            self.f.add("config-autoupdate-off", "13", "medium", "Automatic core updates are disabled",
                       "AUTOMATIC_UPDATER_DISABLED/WP_AUTO_UPDATE_CORE", "Allow at least minor (security) core updates: define('WP_AUTO_UPDATE_CORE', 'minor');")
        if not truthy("FORCE_SSL_ADMIN"):
            self.f.add("config-force-ssl-admin", "X3", "low", "FORCE_SSL_ADMIN not set", "-", "define('FORCE_SSL_ADMIN', true); once HTTPS works.")
        for k in ("WP_HOME", "WP_SITEURL"):
            if k in defs and re.search(r"\$_SERVER\s*\[\s*['\"]HTTP_HOST", defs[k]):
                self.f.add("config-host-header-" + k.lower(), "X5", "medium",
                           "{} is built from the Host header (host-header injection: poisoned links, password-reset and cache poisoning)".format(k),
                           "define('{}', {})".format(k, redact(defs[k])[:120]),
                           "Hard-code the real URL in production (define('{}', 'https://example.com');). Acceptable only on a local dev box.".format(k))
        if re.search(r"ini_set\s*\(\s*['\"]display_errors['\"]\s*,\s*['\"]?(1|on|true)", text, I):
            self.f.add("config-display-errors", "15", "medium", "display_errors forced on in wp-config", "ini_set('display_errors', 1)", "Remove it in production.")
        bad = re.search(r"(?:eval\s*\(|base64_decode\s*\(|gzinflate\s*\(|@include\s*['\"]|include\s*\(?\s*['\"]\\x|\$_(?:GET|POST|REQUEST|COOKIE))", text)
        if bad:
            line = text.count("\n", 0, bad.start()) + 1
            self.f.add("config-suspicious-code", "11", "high", "Suspicious code inside wp-config.php", "wp-config.php:{}: {}".format(line, redact(text.splitlines()[line - 1])[:200]),
                       "wp-config.php should only define constants. Inspect and clean.", confidence="medium")

    # ------------------------------------------------------------------ #
    def exposure(self):
        paths = self.all_paths()
        backups, logs, vcs, tools = [], [], [], []
        for p, size in paths.items():
            low = p.lower()
            name = low.rsplit("/", 1)[-1]
            if any(low.startswith(c) for c in ("wp-content/cache/",)):
                continue
            if BACKUP_RE.search(low):
                in_component = low.startswith(("wp-content/plugins/", "wp-content/themes/")) and not re.search(r"(backup|dump|\.sql|\.wpress)", low)
                if low.endswith((".gz", ".zip")) and in_component:
                    continue  # bundled plugin zips (TGM etc.)
                if low.endswith(".bak") and "/node_modules/" in low:
                    continue
                backups.append((p, size))
            elif name in ("debug.log", "error_log", "php_errorlog", "php_error.log") or (low.endswith(".log") and not low.startswith("wp-content/uploads/wc-logs/")):
                logs.append((p, size))
            elif re.search(r"(^|/)\.(git|svn|hg)/", low) or name in (".env", ".env.local", ".env.production"):
                vcs.append(p)
            elif name in ("adminer.php", "phpinfo.php", "info.php", "installer.php", "installer-backup.php", "searchreplacedb2.php",
                          "srdb.php", "wp-config.php.bak", "wp-config.bak", "wp-config.php.old", "wp-config.php.save",
                          "wp-config.php.orig", "wp-config.php~", "wp-config.txt", ".wp-config.php.swp", "php.php", "test.php"):
                tools.append(p)
        if backups:
            crit = [b for b in backups if re.search(r"\.(wpress|sql|sql\.gz|sql\.zip|daf|jpa)$|ai1wm-backups|updraft|backup", b[0], I) or "/" not in b[0]]
            sev = "critical" if crit else "high"
            self.f.add("exposure-backups", "2", sev, "{} backup/archive file(s) inside the web root".format(len(backups)),
                       "\n".join("{} ({})".format(p, _size(s)) for p, s in sorted(backups, key=lambda x: -(x[1] or 0))[:30]),
                       "Download them to a safe place, then delete from the server. If they were reachable, treat the DB as leaked (rotate passwords). "
                       "Confirm reachability with remote_scan or: curl -s -o /dev/null -r 0-99 -w '%{http_code}' SITE/<path>")
        else:
            self.f.ok("2", "No backup archives found in the web root")
        if logs:
            self.f.add("exposure-logs", "5", "medium", "{} log file(s) inside the web root".format(len(logs)),
                       "\n".join("{} ({})".format(p, _size(s)) for p, s in logs[:20]),
                       "Move logs outside public_html or deny *.log; check remote_scan to see if they download.")
        if vcs:
            self.f.add("exposure-vcs-env", "5", "high", "VCS folders or .env files inside the web root", "\n".join(vcs[:10]),
                       "Remove them from the deployed site, or deny dotfiles at the server.")
        for t in tools:
            sev = "critical" if re.search(r"(adminer|installer|searchreplace|srdb|wp-config)", t, I) else "high"
            self.f.add("exposure-tool-" + re.sub(r"[^a-z0-9]+", "-", t.lower()), "5", sev, "Dangerous leftover file: {}".format(t), t, "Delete it.")
        for f_ in ("readme.html", "license.txt", "wp-config-sample.php"):
            if f_ in paths:
                self.f.add("exposure-fingerprint-" + f_, "5", "info", "{} present (fingerprinting; recreated on updates)".format(f_), f_,
                           "Deny in .htaccess (assets/htaccess-root.conf) rather than deleting.")
        if self.f.inventory.get("wp_version") is None and self.manifest:
            pass

    # ------------------------------------------------------------------ #
    def uploads(self):
        paths = self.all_paths()
        up = "wp-content/uploads/"
        execs, doubles = [], []
        for p in paths:
            if not p.startswith(up):
                continue
            low = p.lower()
            if EXEC_EXT_RE.search(low):
                ap = self.abspath(p)
                if os.path.isfile(ap):
                    t = read_text(ap, 2000)
                    if re.fullmatch(r"\s*<\?php\s*(//[^\n]*|/\*.*?\*/|#[^\n]*)?\s*(\?>)?\s*", t, re.S) or "silence is golden" in t.lower():
                        continue
                execs.append(p)
            elif DOUBLE_EXT_RE.search(low):
                doubles.append(p)
        if execs:
            self.f.add("uploads-executable", "9", "critical", "{} executable script(s) in wp-content/uploads".format(len(execs)), "\n".join(execs[:40]),
                       "Uploads must never contain PHP. Inspect each (some cache/form plugins write PHP there - verify), delete malicious ones, "
                       "and add assets/htaccess-uploads.conf as wp-content/uploads/.htaccess.")
        if doubles:
            self.f.add("uploads-double-ext", "9", "high", "Double-extension files in uploads (e.g. shell.php.jpg)", "\n".join(doubles[:20]),
                       "Delete; check the server does not execute them (AddHandler rules).")
        # PHP hidden in images (only for files we have locally)
        hidden = []
        for p in self.files:
            if p.startswith(up) and re.search(r"\.(jpe?g|png|gif|ico|webp|bmp|svg|txt|css|pdf)$", p, I):
                ap = self.abspath(p)
                try:
                    if os.path.getsize(ap) > self.args.image_scan_max:
                        continue
                    with open(ap, "rb") as fh:
                        data = fh.read()
                except OSError:
                    continue
                if re.search(rb"<\?php|<\?=|eval\s*\(|base64_decode\s*\(|\$_(?:GET|POST|REQUEST|COOKIE)\[", data):
                    hidden.append(p)
                elif p.lower().endswith(".svg") and re.search(rb"(?i)<script|on(load|error|click)\s*=|javascript:", data):
                    hidden.append(p + "  (SVG with script)")
        if hidden:
            self.f.add("uploads-php-in-media", "9", "critical", "Media files containing PHP or script code", "\n".join(hidden[:30]),
                       "Payloads hidden in images are loaded by an include() elsewhere: find the loader (grep for the filename) and delete both.")
        if os.path.isdir(self.abspath(up)) or any(p.startswith(up) for p in paths):
            ht = self.abspath(up + ".htaccess")
            content = read_text(ht) if os.path.isfile(ht) else ""
            if not content and (up + ".htaccess") not in paths:
                self.f.add("uploads-no-htaccess", "9", "medium", "No .htaccess in wp-content/uploads (PHP could run there on Apache/LiteSpeed)",
                           "wp-content/uploads/.htaccess missing", "Add assets/htaccess-uploads.conf as wp-content/uploads/.htaccess; then check images still load. "
                           "On nginx use the location block in assets/nginx-wordpress-security.conf.")
            elif content and not re.search(r"(?i)(php|phtml|phar)", content):
                self.f.add("uploads-htaccess-weak", "9", "low", "uploads/.htaccess exists but does not block PHP", "content has no php rule",
                           "Add the FilesMatch block from assets/htaccess-uploads.conf.")
            elif content:
                self.f.ok("9", "uploads/.htaccess blocks scripts")

    # ------------------------------------------------------------------ #
    def server_config(self):
        targets = [p for p in self.files if p.rsplit("/", 1)[-1].lower() in (".htaccess", ".user.ini", "php.ini", "web.config")]
        root_ht = read_text(self.abspath(".htaccess")) if ".htaccess" in self.files else ""
        for p in targets:
            text = read_text(self.abspath(p))
            lines = text.splitlines()
            for i, ln in enumerate(lines, 1):
                s = ln.strip()
                if not s or s.startswith("#") or s.startswith(";"):
                    continue
                if re.search(r"(?i)auto_(prepend|append)_file", s) and not re.search(r"(?i)wordfence-waf\.php|wordfence|malcare|ninjafirewall|sucuri|aios-bootstrap|bootstrap\.php.*(aiowps|ithemes)", s):
                    self.f.add("srv-auto-prepend:" + p, "11", "high", "auto_prepend/append_file in {} (runs a file before every request)".format(p),
                               "{}:{}: {}".format(p, i, s[:200]), "Legit for WAFs (Wordfence, NinjaFirewall). Otherwise it is a loader for malware: inspect the target file.",
                               confidence="medium")
                if re.search(r"(?i)^(AddHandler|AddType|SetHandler|ForceType)\b.*(php|x-httpd)", s) and re.search(r"(?i)\.(jpe?g|png|gif|ico|txt|html?|svg|css|js)\b", s):
                    self.f.add("srv-image-handler:" + p, "11", "critical", "Server told to execute images/text as PHP", "{}:{}: {}".format(p, i, s[:200]),
                               "Remove the directive; find and delete the PHP hidden in those files.")
                if re.search(r"(?i)^RewriteCond\s+%\{HTTP_(USER_AGENT|REFERER)\}.*(google|bing|yahoo|yandex|android|iphone|mobile|facebook)", s):
                    nxt = " ".join(lines[i:i + 3])
                    if re.search(r"(?i)RewriteRule\s+.*https?://(?!(www\.)?" + re.escape(self.args.domain or "x-no-domain") + ")", nxt):
                        self.f.add("srv-conditional-redirect:" + p, "11", "critical", "Conditional redirect to an external site (SEO/mobile redirect hack)",
                                   "{}:{}: {} / {}".format(p, i, s[:120], nxt[:160]), "Remove the rules and look for the file that re-adds them (often cron or a mu-plugin).")
                if re.search(r"(?i)^RewriteRule\s+.*\s+https?://", s) and p != ".htaccess" and "wp-content" in p:
                    self.f.add("srv-nested-external-rewrite:" + p, "11", "high", "Nested .htaccess redirects to an external URL", "{}:{}: {}".format(p, i, s[:200]),
                               "Nested .htaccess files rarely need redirects. Inspect.", confidence="medium")
                if re.search(r"(?i)php_(value|flag)\s+(display_errors\s+(on|1)|allow_url_include\s+(on|1))", s):
                    self.f.add("srv-php-flag:" + p, "15", "medium", "Risky PHP flag in {}".format(p), "{}:{}: {}".format(p, i, s), "Remove it.")
            if p != ".htaccess" and p.startswith("wp-content/") and not p.startswith("wp-content/uploads/") and re.search(r"(?i)(allow from all|require all granted)", text) \
                    and re.search(r"(?i)\.php", text):
                self.f.add("srv-allow-php:" + p, "11", "medium", "Nested .htaccess explicitly allows PHP access", p,
                           "Check which plugin created it; attackers drop these to re-enable blocked shells.", confidence="low")
        if root_ht:
            have = {
                "dir-listing": bool(re.search(r"(?i)Options\s+.*-Indexes", root_ht)),
                "author-block": bool(re.search(r"(?i)author", root_ht)),
                "headers": bool(re.search(r"(?i)X-Content-Type-Options", root_ht)),
                "dotfiles": bool(re.search(r"(?i)\\\.(git|env)|\.git|\.env", root_ht)),
                "backups": bool(re.search(r"(?i)wpress|ai1wm|\.sql", root_ht)),
            }
            self.f.inventory["root_htaccess_hardening"] = have
            missing = [k for k, v in have.items() if not v]
            if missing:
                self.f.add("srv-root-htaccess-hardening", "5", "low", "Root .htaccess lacks hardening rules: {}".format(", ".join(missing)),
                           "rules present: " + ", ".join(k for k, v in have.items() if v), "Add the block from assets/htaccess-root.conf (Apache/LiteSpeed).")

    # ------------------------------------------------------------------ #
    def component_for(self, relp):
        parts = relp.split("/")
        if len(parts) >= 3 and parts[0] == "wp-content" and parts[1] in ("plugins", "themes"):
            return "/".join(parts[:3])
        return None

    def code_scan(self):
        sast_mode = self.args.sast
        ajax_files = []
        n_scanned = 0
        for p in self.files:
            if p in self.verified:
                continue
            low = p.lower()
            if any(low.startswith(c) for c in CACHE_DIRS):
                continue
            ext = os.path.splitext(low)[1]
            is_code = ext in CODE_EXT or low.endswith(".ico")
            is_js = ext in JS_EXT
            if not (is_code or is_js):
                continue
            ap = self.abspath(p)
            try:
                size = os.path.getsize(ap)
            except OSError:
                continue
            if size > self.args.max_file_size or size == 0:
                continue
            raw = read_text(ap)
            n_scanned += 1
            comp = self.component_for(p)
            if low.endswith(".ico"):
                if re.search(r"<\?php|eval\s*\(|base64_decode", raw):
                    self.add_hit("mw-php-in-ico", "11", "critical", "PHP code inside a .ico file", p, "Delete it and the include() that loads it.", "high", p)
                continue
            lines = raw.splitlines()
            in_core = low.startswith(("wp-admin/", "wp-includes/")) or ("/" not in p and p in CORE_ROOT_FILES)
            # long lines / blobs (core legitimately has a few; it is covered by checksums instead)
            if is_code and not in_core:
                longest = max((len(l) for l in lines), default=0)
                if longest > 5000 and not re.search(r"(vendor|lib|libs|languages|lang|i18n)/", low):
                    self.add_hit("mw-long-line", "11", "medium", "Very long line in PHP file ({} chars): typical of injected/obfuscated code".format(longest),
                                 p, "Open the file; compare with the original release.", "low", p)
                b64 = re.search(r"['\"][A-Za-z0-9+/]{3000,}={0,2}['\"]", raw)
                if b64 and not re.search(r"data:image|data:font|\.(svg|woff)", raw[max(0, b64.start() - 80):b64.start()]):
                    line = raw.count("\n", 0, b64.start()) + 1
                    self.add_hit("mw-big-base64", "11", "medium", "Large base64 blob in PHP", "{}:{}".format(p, line),
                                 "Decode safely (never execute) to see what it is.", "low", p)
                if raw.count("goto ") > 60:
                    self.add_hit("mw-goto-obf", "11", "high", "Heavy goto obfuscation", "{} ({} gotos)".format(p, raw.count("goto ")),
                                 "Typical of encoded malware. Inspect.", "medium", p)
            rules = MALWARE if is_code else JSR
            for i, ln in enumerate(lines, 1):
                seg = ln[:6000]
                # docblocks/comments mention `$_POST` etc. constantly; malware hides in code, not prose
                if is_code and _is_comment(seg):
                    continue
                for rid, sev, title, rx, conf, fix in rules:
                    if rx.search(seg):
                        if rid == "mw-backtick-input" and re.search(r"(?i)\b(select|update|insert|delete|from|where|alter|create|join)\b", seg):
                            continue  # SQL identifiers in backticks
                        self.add_hit(rid, "11", sev, title, "{}:{}: {}".format(p, i, redact(seg.strip())[:220]), fix, conf, p)
                for rid, sev, title, rx, conf, fix in SECRETS:
                    if rx.search(seg):
                        self.add_hit(rid, "X10", sev, title, "{}:{}: {}".format(p, i, redact(seg.strip())[:160]), fix, conf, p)
            if not is_code or in_core:
                # Core files are judged by checksums (modified/extra), not by these heuristics.
                continue
            # file-level backdoor combos
            if re.search(r"\bwp_(?:create|insert)_user\s*\(", raw) and re.search(r"['\"]administrator['\"]", raw):
                hook = re.search(r"add_action\s*\(\s*['\"](init|wp_head|wp_footer|wp_loaded|template_redirect|plugins_loaded)['\"]", raw)
                outside_plugin = comp is None or "functions.php" in low or low.startswith("wp-content/themes/")
                sev = "critical" if (hook and outside_plugin) else "review"
                self.add_hit("mw-admin-creator", "11", sev, "Code creates users with the administrator role",
                             p + ("  (runs on " + hook.group(1) + ")" if hook else ""),
                             "Legit in migration/membership plugins; in a theme's functions.php or mu-plugin it is a classic backdoor. Inspect.",
                             "medium", p)
            if re.search(r"['\"]pre_user_query['\"]", raw) and re.search(r"query_where", raw) and re.search(r"user_login|ID\s*!=|ID\s*<>|NOT IN", raw):
                self.add_hit("mw-hide-users", "11", "high", "Code hides users from the Users screen (pre_user_query)", p,
                             "Classic persistence trick to hide a rogue admin. Inspect; then list admins from the database.", "medium", p)
            if re.search(r"add_filter\s*\(\s*['\"]all_plugins['\"]", raw) and re.search(r"unset\s*\(", raw):
                self.add_hit("mw-hide-plugins", "11", "medium", "Code removes entries from the plugins list (all_plugins filter)", p,
                             "White-label tools do this legitimately; malware does it to hide itself. Inspect.", "low", p)
            # nulled + SAST only where no official checksums exist
            unverified = comp in self.unverified_components if comp else (low.startswith("wp-content/mu-plugins/") or "/" not in p)
            if unverified or sast_mode == "all":
                for i, ln in enumerate(lines, 1):
                    seg = ln[:4000]
                    for rid, sev, title, rx, conf, fix in NULLED:
                        if rx.search(seg):
                            self.add_hit(rid, "11", sev, title, "{}:{}: {}".format(p, i, seg.strip()[:200]), fix, conf, p)
            if sast_mode != "none" and (unverified or sast_mode == "all") and not re.search(r"/(vendor|node_modules|tests?)/", low):
                for i, ln in enumerate(lines, 1):
                    seg = ln[:4000]
                    if _is_comment(seg):
                        continue
                    fired = set()
                    for rid, sev, title, rx, conf, fix in SAST:
                        if rx.search(seg):
                            if rid in ("sast-sqli-interp", "sast-sqli-prepare-interp"):
                                # table names like {$wpdb->prefix} / $wpdb->posts are safe; and don't repeat a stronger hit
                                no_tables = re.sub(r"\{\$wpdb\s*->\s*\w+\}|\$wpdb\s*->\s*(?!(?:query|get_results|get_row|get_var|get_col|prepare)\b)\w+", "", seg)
                                if "sast-sqli-input" in fired or not rx.search(no_tables):
                                    continue
                            if rid in ("sast-xss-echo-input", "sast-sqli-input", "sast-sqli-interp"):
                                # isset()/empty() only test the input; casts/escapers neutralise it
                                stripped = re.sub(r"\b(?:isset|empty)\s*\([^()]*\)", "", seg)
                                if not rx.search(stripped) or SANITIZERS_ON_LINE.search(seg):
                                    continue
                            fired.add(rid)
                            self.add_hit(rid, "X1", sev, title, "{}:{}: {}".format(p, i, seg.strip()[:220]), fix, conf, p)
                if re.search(r"add_action\s*\(\s*['\"](?:wp_ajax_|admin_post_)", raw) or "register_rest_route" in raw:
                    ajax_files.append((p, raw))
                if re.search(r"move_uploaded_file\s*\(|wp_handle_upload\s*\(", raw) and not re.search(r"wp_check_filetype(_and_ext)?|finfo_|mime_content_type|getimagesize|wp_handle_upload_prefilter|'mimes'\s*=>", raw):
                    self.add_hit("sast-upload-unvalidated", "X1", "high", "File upload without visible type validation", p,
                                 "Validate with wp_check_filetype_and_ext() + an extension allowlist; store outside webroot or block execution.", "low", p)
        self.f.inventory["code_files_scanned"] = n_scanned
        self.entrypoints(ajax_files)

    # ------------------------------------------------------------------ #
    def entrypoints(self, files):
        """Map wp_ajax_/admin_post_/REST handlers and check nonce + capability."""
        bodies = {}
        for p, raw in files:
            for m in re.finditer(r"function\s+&?\s*(\w+)\s*\([^)]*\)\s*(?::\s*\??[\w\\]+\s*)?\{", raw):
                body = _brace_body(raw, m.end() - 1)
                bodies.setdefault(m.group(1), (p, raw.count("\n", 0, m.start()) + 1, body))
        public, weak = [], []
        for p, raw in files:
            for m in re.finditer(r"add_action\s*\(\s*['\"](wp_ajax_nopriv_|wp_ajax_|admin_post_nopriv_|admin_post_)([\w\-]+)['\"]\s*,\s*([^;]+?)\)\s*;", raw):
                kind, action, cb = m.group(1), m.group(2), m.group(3)
                fn = None
                mm = re.search(r"['\"](\w+)['\"]\s*\]?\s*\)?\s*(?:,\s*\d+.*)?$", cb.strip())
                if mm:
                    fn = mm.group(1)
                line = raw.count("\n", 0, m.start()) + 1
                info = bodies.get(fn) if fn else None
                if not info:
                    continue
                fp, fline, body = info
                has_nonce = bool(re.search(r"check_ajax_referer|wp_verify_nonce|check_admin_referer", body))
                has_cap = bool(re.search(r"current_user_can|user_can\s*\(|is_super_admin", body))
                changes = re.findall(STATE_CHANGERS, body)
                leaks = re.findall(DATA_LEAKERS, body)
                loc = "{}:{} -> {}() at {}:{}".format(p, line, fn, fp, fline)
                if kind in ("wp_ajax_nopriv_", "admin_post_nopriv_"):
                    public.append("{}{}  {}{}".format(kind, action, loc, "  [changes data]" if changes else ""))
                    if changes and not has_nonce:
                        weak.append(("high", "Public (no login) handler changes data without a nonce: {}{}".format(kind, action),
                                     loc + "\n calls: " + ", ".join(sorted(set(changes))[:6])))
                    if leaks and re.search(r"wp_send_json|echo|print|json_encode", body) and not has_cap:
                        weak.append(("review", "Public handler returns stored data: {}{} (check for personal data leak)".format(kind, action),
                                     loc + "\n reads: " + ", ".join(sorted(set(leaks))[:6])))
                else:
                    own_data_only = bool(changes) and set(changes) <= {"update_user_meta", "update_post_meta"} \
                        and "get_current_user_id" in body and not re.search(INPUT + r"\s*\[[^\]]*(?:key|meta|user_id|uid)[^\]]*\]", body, I)
                    if not has_cap and (changes or leaks):
                        sev = "low" if own_data_only else ("high" if changes else "medium")
                        weak.append((sev,
                                     "AJAX handler {}{} has no capability check: ANY logged-in user (subscriber/customer) can call it{}".format(
                                         kind, action, " (appears to change only the caller's own data)" if own_data_only else ""),
                                     loc + "\n calls: " + ", ".join(sorted(set(changes + leaks))[:6])))
                    if not has_nonce and changes:
                        weak.append(("medium", "AJAX handler {}{} changes data without a nonce check (CSRF)".format(kind, action), loc))
        for m_file, raw in files:
            for m in re.finditer(r"(?<!function )\bregister_rest_route\s*\(", raw):
                ls = raw.rfind("\n", 0, m.start()) + 1
                if _is_comment(raw[ls:m.start() + 1]):
                    continue
                chunk = raw[m.start(): m.start() + 1500]
                route = re.search(r"register_rest_route\s*\(\s*([^,]+),\s*([^,]+),", chunk)
                rname = re.sub(r"\s+", " ", (route.group(1).strip() + " " + route.group(2).strip()))[:90] if route else "?"
                line = raw.count("\n", 0, m.start()) + 1
                if "permission_callback" not in chunk:
                    weak.append(("medium", "REST route without permission_callback: {}".format(rname), "{}:{}".format(m_file, line)))
                elif re.search(r"['\"]permission_callback['\"]\s*=>\s*['\"]__return_true['\"]", chunk):
                    public.append("REST {}  {}:{}  (permission_callback __return_true)".format(rname, m_file, line))
        if public:
            self.f.add("entrypoints-public", "10", "review", "{} public (no-login) entry points in custom code".format(len(public)),
                       "\n".join(public[:40]), "Review each: rate limit, validate input, never return personal data, nonce for state changes.",
                       confidence="high")
        for sev, title, ev in weak[:80]:
            self.f.add("entrypoint:" + re.sub(r"[^a-z0-9]+", "-", title.lower())[:80], "X1", sev, title, ev,
                       "Add current_user_can('<cap>') and check_ajax_referer('<action>') at the top of the handler; sanitize input; escape output.",
                       confidence="medium")

    # ------------------------------------------------------------------ #
    def hygiene(self):
        plugins = self.f.inventory.get("plugins", [])
        themes = self.f.inventory.get("themes", [])
        slugs = {p["slug"] for p in plugins}
        not_plugins = [p["slug"] for p in plugins if not p.get("is_plugin") and not p.get("single_file")]
        if not_plugins:
            self.f.add("hygiene-junk-plugin-dirs", "12", "low", "Folders in plugins/ that are not plugins", ", ".join(not_plugins),
                       "Remove leftovers (e.g. PaxHeaders from tar extraction, old copies, renamed folders).")
        groups = {
            "SEO": ["wordpress-seo", "seo-by-rank-math", "all-in-one-seo-pack", "autodescription", "wp-seopress"],
            "cache": ["litespeed-cache", "wp-rocket", "w3-total-cache", "wp-super-cache", "wp-fastest-cache", "breeze", "sg-cachepress", "hummingbird-performance", "wp-optimize"],
            "security": ["wordfence", "better-wp-security", "all-in-one-wp-security-and-firewall", "sucuri-scanner", "ninjafirewall", "malcare-security", "defender-security"],
            "backup/migration": ["all-in-one-wp-migration", "duplicator", "updraftplus", "backwpup", "wpvivid-backuprestore", "migrate-guru", "wp-migrate-db", "backuply", "duplicator-pro"],
            "variation swatches": ["woo-variation-swatches", "woo-variation-swatches-pro", "variation-swatches-for-woocommerce", "wpc-variation-swatches"],
            "page-builder addons": ["royal-elementor-addons", "wpr-addons-pro", "essential-addons-for-elementor-lite", "elementskit-lite", "happy-elementor-addons",
                                    "premium-addons-for-elementor", "header-footer-elementor", "ultimate-elementor", "unlimited-elements-for-elementor"],
            "SMTP": ["wp-mail-smtp", "post-smtp", "easy-wp-smtp", "fluent-smtp"],
            "code snippets": ["insert-headers-and-footers", "wpcode-premium", "code-snippets", "header-and-footer-scripts", "woody-ad-snippets"],
            "duplicate content tools": ["duplicate-page", "duplicate-post", "post-duplicator"],
        }
        for g, members in groups.items():
            have = sorted(slugs & set(members))
            if len(have) > 1:
                self.f.add("hygiene-overlap-" + re.sub(r"[^a-z]+", "-", g), "12", "low", "Several {} plugins installed: {}".format(g, ", ".join(have)), ", ".join(have),
                           "Keep one; delete the others (inactive plugins are still attackable files).")
        mig = sorted(slugs & {"all-in-one-wp-migration", "duplicator", "migrate-guru", "wp-migrate-db", "duplicator-pro"})
        if mig:
            self.f.add("hygiene-migration-plugins", "12", "low", "Migration plugin(s) still installed: {}".format(", ".join(mig)), ", ".join(mig),
                       "Delete after the migration is done; remove any backups they left in wp-content.")
        fm = sorted(slugs & {"wp-file-manager", "file-manager-advanced", "filester", "file-manager", "wp-file-manager-pro"})
        if fm:
            self.f.add("hygiene-file-manager", "12", "medium", "File-manager plugin installed: {}".format(", ".join(fm)), ", ".join(fm),
                       "A browser file manager is a full-server-access target (wp-file-manager had a mass-exploited unauth RCE). Remove it; use SFTP.")
        twenty = [t["slug"] for t in themes if t["slug"].startswith("twenty")]
        if len(themes) > 2 or len(twenty) > 1:
            self.f.add("hygiene-themes", "12", "low", "{} themes installed ({} default Twenty-X)".format(len(themes), len(twenty)),
                       ", ".join(t["slug"] for t in themes), "Keep the active theme, its parent, and at most one default theme as fallback. Delete the rest.")
        prem = [p["slug"] for p in plugins if p.get("is_plugin") and p.get("wporg") is False]
        if prem:
            self.f.add("hygiene-non-wporg", "13", "review", "{} plugin(s) not verifiable against wordpress.org (premium/custom)".format(len(prem)),
                       ", ".join(prem), "Check each in Wordfence/Patchstack/WPScan by name + version. Reinstall premium ones from the vendor account "
                       "to rule out nulled copies; review custom ones with references/code-review.md.")

    # ------------------------------------------------------------------ #
    def recent(self):
        cutoff = time.time() - self.args.recent_days * 86400
        recent = []
        if self.manifest:
            for e in self.manifest.get("entries", []):
                if e.get("type") == "file" and EXEC_EXT_RE.search(e["path"]) and e.get("mtime"):
                    try:
                        ts = dt.datetime.fromisoformat(e["mtime"][:19]).timestamp()
                    except ValueError:
                        continue
                    if ts > cutoff:
                        recent.append((ts, e["path"]))
        else:
            for p in self.files:
                if EXEC_EXT_RE.search(p) and not any(p.lower().startswith(c) for c in CACHE_DIRS):
                    try:
                        ts = os.path.getmtime(self.abspath(p))
                    except OSError:
                        continue
                    if ts > cutoff:
                        recent.append((ts, p))
        if recent:
            recent.sort(reverse=True)
            buckets = {}
            for ts, p in recent:
                buckets.setdefault(dt.datetime.fromtimestamp(ts).strftime("%Y-%m-%d"), []).append(p)
            ev = "\n".join("{}: {} files, e.g. {}".format(d, len(v), ", ".join(v[:4])) for d, v in list(buckets.items())[:12])
            self.f.add("recent-php-changes", "11", "info", "{} executable files changed in the last {} days".format(len(recent), self.args.recent_days), ev,
                       "Match the dates with updates you did. Files changed on a day nobody updated anything deserve a look. "
                       "(Local copies/mirrors may show download time instead of server mtime.)")

    def permissions(self):
        if not self.manifest:
            return
        ww, cfg = [], None
        for e in self.manifest.get("entries", []):
            mode = e.get("mode")
            if not mode or not re.fullmatch(r"[0-7]{3,4}", str(mode)):
                continue
            m = int(str(mode), 8)
            if m & 0o002:
                ww.append("{} {}".format(mode, e["path"]))
            if e["path"] == "wp-config.php":
                cfg = mode
        if ww:
            self.f.add("perms-world-writable", "15", "medium", "{} world-writable files/folders".format(len(ww)), "\n".join(ww[:30]),
                       "Folders 755, files 644, wp-config.php 640 or 600 (ask the host what their PHP user needs).")
        if cfg and int(cfg, 8) & 0o004:
            self.f.add("perms-wp-config-world-readable", "15", "low", "wp-config.php is world-readable ({})".format(cfg), "wp-config.php " + cfg,
                       "Use 640 or 600 if the host runs PHP as your user (most cPanel/suPHP/LSAPI setups).")

    def run(self):
        self.walk()
        ver, locale = self.inventory()
        self.checksums(ver, locale)
        self.wp_config()
        self.exposure()
        self.uploads()
        self.server_config()
        self.code_scan()
        self.hygiene()
        self.recent()
        self.permissions()


def _brace_body(text, open_idx, limit=60000):
    depth = 0
    i = open_idx
    end = min(len(text), open_idx + limit)
    in_str = None
    while i < end:
        c = text[i]
        if in_str:
            if c == "\\":
                i += 2
                continue
            if c == in_str:
                in_str = None
        elif c in ("'", '"'):
            in_str = c
        elif c == "/" and text[i:i + 2] == "//":
            nl = text.find("\n", i)
            i = nl if nl != -1 else end
            continue
        elif c == "/" and text[i:i + 2] == "/*":
            cl = text.find("*/", i + 2)
            i = cl + 2 if cl != -1 else end
            continue
        elif c == "#":
            nl = text.find("\n", i)
            i = nl if nl != -1 else end
            continue
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return text[open_idx:i + 1]
        i += 1
    return text[open_idx:end]


def _size(n):
    if n is None:
        return "local"
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return "{:.0f} {}".format(n, unit)
        n /= 1024
    return "{:.1f} TB".format(n)


def main():
    ap = argparse.ArgumentParser(description="Offline WordPress file-tree security scan (read-only).")
    ap.add_argument("path", help="WordPress root or a folder containing it (FTP mirror)")
    ap.add_argument("--out", help="Findings JSON path")
    ap.add_argument("--manifest", help="manifest.json from ftp_pull.py (adds remote-only files, mtimes, permissions)")
    ap.add_argument("--offline", action="store_true", help="Skip checksum downloads (more heuristic noise)")
    ap.add_argument("--sast", choices=["custom", "all", "none"], default="custom",
                    help="Code-review rules on custom/premium code only (default), on everything, or off")
    ap.add_argument("--domain", help="Site domain, to tell internal from external redirects in .htaccess")
    ap.add_argument("--recent-days", type=int, default=30)
    ap.add_argument("--max-file-size", type=int, default=2_000_000)
    ap.add_argument("--image-scan-max", type=int, default=600_000, help="Read media files up to this size looking for hidden PHP")
    ap.add_argument("--max-per-rule", type=int, default=25)
    args = ap.parse_args()

    root = find_wp_root(args.path)
    if not root:
        raise SystemExit("No WordPress install found in {} (looked for wp-includes/version.php up to 2 levels down).".format(args.path))
    f = Findings("local_scan", root)
    t0 = time.time()
    Scan(root, args, f).run()
    f.inventory["scan_seconds"] = round(time.time() - t0, 1)
    f.write(args.out)
    f.print_summary()
    if args.out:
        print("\nJSON written to {}".format(args.out))


if __name__ == "__main__":
    main()
