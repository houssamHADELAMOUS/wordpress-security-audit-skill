---
name: wp-security-audit
description: Full security audit and hardening of a WordPress or WooCommerce site, local (Laragon, XAMPP, LocalWP, Docker) or in production through FTP, FTPS, SFTP, SSH/WP-CLI or the hosting panel. Finds user enumeration, public backups, info leaks, weak admin logins, XML-RPC brute force, exposed REST/AI/MCP endpoints, PHP in uploads, malware/backdoors/nulled plugins (checksum verification), known CVEs in core/plugins/themes, closed or abandoned plugins, wp-config and server misconfiguration, checkout spam and card testing, and SQLi/XSS/CSRF/privilege-escalation bugs in custom code. Then writes a prioritized report and deploys a tested hardening kit (mu-plugin, .htaccess/nginx, wp-config). Use this whenever the user wants to audit, secure, harden, pentest or check a WordPress/WooCommerce site, asks "is my WordPress site safe / hacked", mentions wp-admin, wp-config, plugins vulnerabilities, Wordfence findings, fake orders, spam redirects, an unknown admin user, or gives FTP access to a WordPress site, even if they don't say "audit".
license: MIT (see LICENSE). Copyright (c) 2026 Houssam Hadelamous
metadata:
  author: Houssam Hadelamous
  website: https://hdscoder.com
  repository: https://github.com/houssamHADELAMOUS/wordpress-security-audit-skill
---

# WordPress Security Audit

Audit a WordPress site the way a careful security consultant does: collect evidence with read-only tools, verify every finding by hand, report it in plain language, then fix with the owner's approval, one change at a time.

The source checklist is `references/checklist.md` (15 checks, with tests and fixes). The scripts automate most of it; your judgment covers the rest: triage, code review, and deciding what matters for *this* site.

## Rules of engagement

These keep the audit safe for the site, its customers, and the auditor:

- **Authorization**: audit only sites the user owns or is authorized to test. If that's unclear (e.g. a competitor's URL), ask before sending any request.
- **Read-only until told otherwise**: scanning, downloading and reading are fine; uploading, deleting, editing settings, updating plugins or running write SQL on a site needs the user's explicit go-ahead for that specific change. Approval for one change doesn't cover the next.
- **Non-destructive testing only**: no brute force, no exploit payloads, no DoS, no form spam. The scripts send GET/HEAD requests plus one XML-RPC `listMethods` call. `--login-probe` (one failed login on `wp-login.php` and one through XML-RPC, both with a random non-existent username) and `--probe-rest` (anonymous GETs on custom routes) are opt-in: mention them and let the user choose. Without `--login-probe` the scanner can't tell whether XML-RPC logins are disabled, so it reports that as "review".
- **Never execute the site's code**: a compromised site's PHP is hostile. Don't run, include or serve files from a mirror. `wp_db_audit.php` parses `wp-config.php` as text for this reason.
- **Credentials**: get them into a file outside the project (`references/access-modes.md`), never into commands, reports or memory. Don't print secrets: the scripts redact them. If the user pasted a password in chat, remind them once to rotate it after the audit.
- **Personal data**: DB results and reports can contain customer emails, phones and IPs. Keep them in the audit workspace and tell the user the report is sensitive.

## Step 0: Intake

Work out what you have before asking questions; ask only for what's missing, in one message:

1. **Target**: production URL and/or local path. If a local path, find the WP root (`wp-includes/version.php`).
2. **Access**: none (black-box only) / local files / FTP, FTPS or SFTP / SSH / hosting panel (phpMyAdmin). See `references/access-modes.md`.
3. **Database**: local MySQL running, SSH, phpMyAdmin, or a dump.
4. **Context**: WooCommerce? CDN/WAF (Cloudflare)? Jetpack or the WooCommerce mobile app (they need XML-RPC)? Any current symptoms (redirects, spam, unknown admins, host warnings)? Symptoms mean you also follow `references/malware-and-incident-response.md`.
5. **Owner's IP allowlisted** in the security plugin? Enumeration probes can trigger auto-bans (checklist "Lessons learned" #1).

Create a workspace: `wp-audits/<site>-<YYYYMMDD>/` with `findings/`. Keep it out of any git repo (a mirror contains `wp-config.php`).

Scripts live in this skill's `scripts/` folder (next to this file). Use the absolute path to it. Python 3.8+ with the standard library only (SFTP needs `paramiko`: ask before installing). Run `python` on Windows, `python3` on macOS/Linux. `wp_db_audit.php` needs PHP CLI with `mysqli`.

**Any agent can run this skill** (Claude Code, Codex, Cursor, Gemini CLI, Copilot, ...). It needs only: run shell commands, read files, and (optionally) web search. If your environment can't run commands, give the user the exact commands for each step, ask them to paste the JSON or terminal output back, and continue from there. If you can't search the web, list the components that still need a vulnerability lookup in the report as "not checked".

## Step 1: Black-box scan (if there is a URL)

```bash
python scripts/remote_scan.py https://example.com --out wp-audits/<site>/findings/remote.json
#   local vhost:   python scripts/remote_scan.py http://site.test --insecure --delay 0.05 --out ...
#   optional:      --enumerate-plugins  --probe-rest  --login-probe  --max-author 10
```
Covers checklist 1, 2, 5, 6, 7, 10, 14 plus HTTPS/TLS/cookies/CORS/PHP version. ~80 requests at 0.4 s spacing. It detects soft-404 servers and validates file content, so a 200 alone never becomes a finding.

## Step 2: Get the files

- **Local**: nothing to do, scan in place.
- **FTP/FTPS/SFTP** (read-only mirror of code + a manifest of every file, including media/backups that are not downloaded):
  ```bash
  python scripts/ftp_pull.py --creds <path/to/site.ini> --dest wp-audits/<site>/mirror --out wp-audits/<site>/findings/ftp.json
  ```
  Big sites: start with `--only wp-content` or `--list-only`. Allow time: tens of thousands of files take a while over FTP. Run it in the background and keep working on Step 1 results.
- **SSH**: WP-CLI commands in `references/access-modes.md`, or rsync the code down.

## Step 3: Offline scan

```bash
python scripts/local_scan.py <wp-root-or-mirror> [--manifest wp-audits/<site>/manifest.json] --domain example.com \
       --out wp-audits/<site>/findings/local.json
```
Covers checklist 2, 5, 8, 9, 11, 12, 15 plus code review. It verifies core and wordpress.org plugins against official checksums (internet needed; `--offline` skips this but leaves more noise), then runs malware heuristics only on files that are **not** verified-original. Code-review (SAST) rules run on custom/premium code only (`--sast all` to include everything).

## Step 4: Known vulnerabilities

```bash
python scripts/vuln_lookup.py --inventory wp-audits/<site>/findings/local.json --inventory wp-audits/<site>/findings/remote.json \
       --out wp-audits/<site>/findings/vulns.json
```
Without keys it checks wordpress.org: core insecure/outdated, latest versions, **closed** plugins (with reason) and abandoned ones. With `WORDFENCE_API_KEY` (free: wordfence.com account → Integrations; the feed is the v3 API, older keyless versions were retired in 2026) or `WPSCAN_API_TOKEN` set, it matches every component version against those databases. Ask the user to set the variable in their own shell or a `.env` outside the project; don't put keys in commands.

Without a vulnerability database, close the gap yourself: for each premium/custom/outdated component, web-search `"<plugin name> <version> vulnerability"` and check Wordfence/Patchstack/WPScan (links are in the JSON). Only versions **at or below the last affected version** matter. Say in the report which components were checked and how.

## Step 5: Database

```bash
php scripts/wp_db_audit.php --path=<wp-root> --out=wp-audits/<site>/findings/db.json
```
Admins (weak/guessable logins, recent unknown admins, hidden-prefix capabilities), `default_role`, open registration, application passwords, 2FA/login-limiter presence, injected scripts in options/posts, stored code snippets, suspicious cron hooks, WooCommerce orders per IP/phone, CDN IPs recorded on orders, DB user privileges. No PHP or DB at hand → `scripts/db-audit.sql` in phpMyAdmin (SELECT-only), or the WP-CLI commands in `references/access-modes.md`.

## Step 6: Triage (this is the actual audit)

The scripts produce leads; the report must contain verified findings. For every critical/high/review item:

1. **Open the evidence**: read the file at the line, fetch the URL, look at the DB row.
2. **Decide**: confirmed, false positive (why), or needs a runtime check (what to test).
3. **Adjust severity to this site**: a `wp_ajax_` handler without capability check on a store with 10,000 customer accounts is worse than on a site with one user; `WP_DEBUG` on a local copy is "make sure it never ships", not a production finding.
4. **Look past the rules**: read the custom plugins and the child theme's `functions.php` yourself with `references/code-review.md` (the four questions for every entry point). This is where unknown vulnerabilities are, and no script finds logic bugs.
5. **Connect the dots**: an unknown admin created on the same day a vulnerable plugin was exploitable, PHP files in uploads with the same mtime, an injected option: that's an incident, so switch to `references/malware-and-incident-response.md`.

Core files (`wp-admin/`, `wp-includes/`) are judged by checksums, not heuristics: if the scan ran `--offline`, say core integrity was not verified. Common false positives: `eval`/`base64` inside verified vendor libraries, minified JS, `wp_create_user` in membership/migration plugins, `all_plugins` filters in white-label tools, `auto_prepend_file` pointing to `wordfence-waf.php`, `.php` files that Elementor/forms plugins write to `uploads` (check content), bundled `.zip` in themes (TGM).

Record decisions in `wp-audits/<site>/triage.json`:
```json
{"exposure-backups": {"status": "confirmed", "note": "ai1wm .wpress downloadable (206)"},
 "mw-eval-decode:wp-content/plugins/x/lib/a.php": {"status": "false_positive", "note": "vendor template engine, matches vendor zip"}}
```
Statuses: `confirmed`, `false_positive`, `accepted_risk`, `fixed`. An optional `"severity"` overrides the script's rating.

## Step 7: Report

```bash
python scripts/make_report.py wp-audits/<site>/findings/*.json --triage wp-audits/<site>/triage.json \
       --site https://example.com --out wp-audits/<site>/report.md
```
Then edit the two `<!-- ASSISTANT -->` blocks:
- **Executive summary** (for the site owner, not a security engineer): overall risk in one sentence; whether there are signs of compromise; the 3 most important actions; what was **not** tested (e.g. "no DB access", "no vulnerability database key: plugins checked manually by web search").
- **Next steps**: a numbered fix plan ordered by severity × effort, marking what the hardening kit fixes automatically. End with "rotate the FTP/hosting/DB passwords used for this audit" and "re-run the scan after fixes".

Severity scale: **critical** = exploitable now or already compromised (public backup, webshell, unknown admin, unauth RCE/priv-esc CVE); **high** = likely to lead to compromise (user enumeration plus no 2FA, XML-RPC multicall, insecure core, auth bug in custom code); **medium** = weakens defenses (missing headers, file editor on, debug log); **low/info** = hygiene and fingerprinting; **review** = needs a human decision.

The report describes the site's weaknesses: keep it private, and don't upload or share it anywhere unless the user asks.

## Step 8: Fix and harden (only with approval)

Present the plan, then apply changes **one at a time** following `references/hardening-deploy.md` (backup → change → smoke test → next). The kit:

| File | Deploy to | Fixes |
|---|---|---|
| `assets/mu-plugin/site-security.php` | `wp-content/mu-plugins/` | enumeration (1), name masking, generic login errors + login limiter (3, 14), XML-RPC auth off + pingbacks (7), file editor (8), headers (6), short scanner auto-bans, WooCommerce checkout limits/honeypot/fake phones/link rejection + IP/phone blocklists with admin page and order-screen buttons (4) |
| `assets/ssec-allow.php` | `wp-content/ssec-allow.php` | owner IP allowlist (deploy **first**) |
| `assets/htaccess-root.conf` | root `.htaccess`, above `# BEGIN WordPress` | file/backup/dotfile blocking, wp-includes, enumeration, headers (1, 2, 5, 6) |
| `assets/htaccess-uploads.conf` | `wp-content/uploads/.htaccess` | no scripts in uploads (9) |
| `assets/nginx-wordpress-security.conf` | nginx server block | same as both `.htaccess` files, for nginx hosts |
| `assets/wp-config-hardening.php` | lines for `wp-config.php` | debug off, file editor, SSL admin, auto-updates (8, 15) |

Adapt before deploying: Jetpack/mobile app → keep XML-RPC in `auth_off` mode; Cloudflare → `SSEC_IP_SOURCE = cloudflare`; store country → `SSEC_WC_PHONE_REGEX`; nginx → no `.htaccess`. Things that need the owner in wp-admin (2FA setup, creating a new admin, deleting the old one, plugin updates) become a clear checklist for them, or you do them via WP-CLI with approval.

After fixes: re-run `remote_scan.py` (and `local_scan.py` if files changed), compare with the first run, mark fixed items in `triage.json`, regenerate the report.

## Reference map

| Need | Read |
|---|---|
| The 15 checks with manual tests and fixes, lessons learned, 60-second scan | `references/checklist.md` |
| HTTPS/TLS, CORS, host-header injection, card testing, PHP versions, secrets, email spoofing, multisite, supply chain, vulnerability-class map | `references/extended-checks.md` |
| Reviewing custom code: triage method, vulnerable vs fixed examples, greps | `references/code-review.md` |
| Signs of hacking, where malware hides, known families, incident-response steps | `references/malware-and-incident-response.md` |
| Getting files/DB in each environment, credentials, host specifics, WP-CLI | `references/access-modes.md` |
| Deploying the hardening kit safely, smoke tests, rollback | `references/hardening-deploy.md` |

## Script reference

| Script | Reads | Writes | Notes |
|---|---|---|---|
| `remote_scan.py <url>` | the live site over HTTP | findings JSON | `--insecure` for local TLS, `--delay`, `--offline` |
| `ftp_pull.py --creds f --dest d` | remote server (list + download) | mirror + `manifest.json` | never writes remotely; `--only`, `--list-only`, `--workers`, `--allow-plain` |
| `local_scan.py <path>` | WP files (+ manifest) | findings JSON | `--manifest`, `--domain`, `--sast custom/all/none`, `--offline`, `--recent-days` |
| `vuln_lookup.py --inventory f` | inventory JSON + online DBs | findings JSON | env `WORDFENCE_API_KEY`, `WPSCAN_API_TOKEN`; `--component type:slug:ver` |
| `wp_db_audit.php --path=p` | wp-config (as text) + MySQL (SELECT only) | findings JSON | `--db-*` overrides, `--db-pass-env` |
| `db-audit.sql` | run in phpMyAdmin | n/a | replace `wp_` prefix |
| `make_report.py files…` | all findings JSON + triage | `report.md` | `--include-info` |

All findings share one schema (`id`, `check`, `severity`, `title`, `evidence`, `fix`, `confidence`), so you can also read the JSON directly.
