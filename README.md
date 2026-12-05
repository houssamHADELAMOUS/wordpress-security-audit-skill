# WordPress Security Audit Skill

An **AI agent skill** that audits a WordPress or WooCommerce site for known vulnerabilities and attack paths, writes a prioritized report, and hardens the site with a tested kit. It works on a **local install** (Laragon, XAMPP, LocalWP, Docker) or a **production site** reached through FTP, FTPS, SFTP, SSH/WP-CLI, the hosting panel, or just its URL.

It follows the open [Agent Skills](https://agentskills.io) format (`SKILL.md` + scripts + references), so it runs in **Claude Code, OpenAI Codex, Cursor, Gemini CLI, GitHub Copilot** and any other agent that can read files and run shell commands.

> Use it only on sites you own or are authorized to test. The tools are read-only and non-destructive by design, and every change to a site needs your explicit approval.

---

## Contents
- [What it does](#what-it-does)
- [What it checks](#what-it-checks)
- [How an audit runs](#how-an-audit-runs)
- [Install](#install)
- [Use](#use)
- [Run the scripts without an agent](#run-the-scripts-without-an-agent)
- [The hardening kit](#the-hardening-kit)
- [Safety rules built into the skill](#safety-rules-built-into-the-skill)
- [Requirements](#requirements)
- [Repository layout](#repository-layout)
- [How it was tested](#how-it-was-tested)
- [Limitations](#limitations)
- [Contributing](#contributing)

---

## What it does

You give your AI agent a site (a URL, a local folder, or FTP access) and ask something like *"audit my WordPress site"*. The skill turns the agent into a careful security consultant:

1. **Collects evidence** with bundled scanners: a black-box HTTP scan, an offline file scan, a vulnerability lookup and a database audit.
2. **Verifies every finding by hand.** It reads the flagged file, URL or database row, then marks each one confirmed or false positive. A scanner hit alone never goes in the report.
3. **Reviews custom code**: custom plugins, child themes and premium plugins, where no CVE database can help.
4. **Writes a report** in plain language, with an executive summary, a coverage table for every check, evidence, and a fix plan ordered by risk.
5. **Hardens the site, but only with your approval**, one change at a time, with backups, smoke tests and rollback steps.

## What it checks

The core is a 15-point checklist ([`references/checklist.md`](wp-security-audit/references/checklist.md)), extended with the vulnerability classes that actually get WordPress sites hacked.

| # | Check | Typical severity |
|---|---|---|
| 1 | User enumeration (`?author=`, REST `/wp/v2/users`, author sitemaps, oEmbed, feeds, comment classes) | Critical |
| 2 | Public backups (`.wpress`, `.sql`, `.zip`, Duplicator/Updraft/AIOWPM folders) | Critical |
| 3 | Admin username is an email, `admin`, the site name, or the public slug | High |
| 4 | Checkout / form spam, fake orders, card testing (orders per IP and phone) | High |
| 5 | Info leaks: `debug.log`, `.env`, `.git`, `phpinfo`, Adminer, installer leftovers, `readme.html`, directory listing | Medium–Critical |
| 6 | Security headers, `X-Powered-By`, server version | Medium |
| 7 | XML-RPC: `system.multicall` brute force, pingback DDoS | Medium–High |
| 8 | Theme/plugin file editor enabled | Medium |
| 9 | PHP execution in uploads, PHP hidden in images/`.ico`, double extensions, malicious SVG | Critical |
| 10 | Exposed REST / AI / MCP endpoints (e.g. AI Engine token leak), open routes returning personal data | Medium–Critical |
| 11 | Malware, backdoors, nulled plugins: core and plugin **checksum verification**, webshell signatures, WP-VCD, rogue admin creators, hidden users, `.htaccess` redirect hacks, `auto_prepend_file`, injected JS, cryptominers | Critical if found |
| 12 | Unused, duplicate, leftover plugins and themes, file-manager plugins | Low–Medium |
| 13 | Known vulnerabilities in core/plugins/themes; **closed** and **abandoned** plugins | Varies |
| 14 | Login hardening: 2FA, attempt limits, `default_role`, open registration, Application Passwords | High |
| 15 | Hosting and credentials: `wp-config` (debug, salts, DB user), permissions, plain FTP, DB privileges | High |

**Extended checks:**
- **Custom code review (SAST + manual):** SQL injection, XSS, CSRF, missing capability checks on AJAX/REST handlers, LFI/path traversal, arbitrary file upload/delete, PHP object injection, SSRF, open redirect, privilege escalation (`update_option`, user meta, role from request), auth bypass, weak tokens.
- **Transport and configuration:** HTTPS/TLS and cookie flags, CORS with credentials, host-header injection, PHP end-of-life, secrets in code.
- **Domain and resource abuse:** email spoofing (SPF/DKIM/DMARC), `wp-cron`/`load-scripts` abuse, multisite specifics.
- **Supply chain:** nulled, closed, abandoned, or sold plugins.

## How an audit runs

```
 Intake ──► 1. Black-box HTTP scan (remote_scan.py)
        ──► 2. Get files: local folder | FTP/SFTP mirror (ftp_pull.py) | SSH + WP-CLI
        ──► 3. Offline scan (local_scan.py): checksums, config, uploads, malware, code review
        ──► 4. Known vulnerabilities (vuln_lookup.py + web research)
        ──► 5. Database audit (wp_db_audit.php or db-audit.sql in phpMyAdmin)
        ──► 6. Triage: the agent verifies each lead, reviews custom code, spots incidents
        ──► 7. Report (make_report.py + written summary and fix plan)
        ──► 8. Hardening, only with approval: one change at a time, smoke test, rollback ready
```

If the evidence points to an active compromise (unknown admin, webshell, modified core), the skill switches to its [incident-response playbook](wp-security-audit/references/malware-and-incident-response.md): preserve evidence, contain, find the entry point, clean, verify, and monitor.

## Install

Clone the repo, then run the installer. It copies `wp-security-audit/` into each agent's skills folder.

```bash
git clone https://github.com/houssamHADELAMOUS/wordpress-security-audit-skill.git
cd wordpress-security-audit-skill

./install.sh                    # macOS / Linux / Git Bash: all agents
./install.sh claude codex       # only some agents
./install.sh --project ~/my-wp  # per-project install
```
```powershell
.\install.ps1                          # Windows PowerShell: all agents
.\install.ps1 -Agents claude,codex
.\install.ps1 -Project C:\laragon\www\mysite
```

Where each agent looks for skills (folders differ between tools and versions; check your tool's docs if the skill isn't picked up):

| Agent | Personal (all projects) | Per project |
|---|---|---|
| Claude Code | `~/.claude/skills/` | `.claude/skills/` |
| OpenAI Codex | `~/.codex/skills/` (or `$CODEX_HOME/skills`) | `.agents/skills/` or `.codex/skills/` |
| GitHub Copilot | `~/.copilot/skills/` | `.github/skills/` |
| Gemini CLI | `~/.gemini/skills/` | `.gemini/skills/` |
| Cursor and others | `~/.agents/skills/` | `.agents/skills/` |

**Agents without skill support:** open this repository as the workspace. [`AGENTS.md`](AGENTS.md) tells the agent to read `wp-security-audit/SKILL.md` and follow it. Or paste `SKILL.md` into the agent's instructions and keep the folder next to it.

## Use

Ask in plain language. The skill triggers on WordPress security requests even when you don't say "audit".

```text
Audit my WordPress site https://example.com. I have SFTP access and it's a WooCommerce store behind Cloudflare.
Check my local site at C:/laragon/www/myshop for vulnerabilities and malware.
My site redirects to a casino site on mobile and there's an admin user I don't know. Help.
Is the custom plugin in wp-content/plugins/my-orders safe? Review it for SQLi and access-control bugs.
Harden my site with the kit, but walk me through each change first.
```

**Giving FTP access safely.** Don't paste passwords into the chat. Create a file outside the project, e.g. `~/.wp-audit/mysite.ini`, and tell the agent its path:

```ini
[server]
protocol = sftp            ; sftp | ftps | ftp
host = ftp.example.com
port = 22
user = audit@example.com
password = ...
remote_root = /public_html
```

Use a temporary FTP account if your host allows it, and **change the password after the audit**.

**Optional vulnerability databases:**
- `WORDFENCE_API_KEY`: free key from a wordfence.com account, under Integrations. Used with the Intelligence v3 feed.
- `WPSCAN_API_TOKEN`: free tier, 25 lookups per day.

Without either key, the skill checks wordpress.org (core marked insecure, closed or abandoned plugins, outdated versions) and researches the rest on the web.

## Run the scripts without an agent

Every scanner is a plain command-line tool. Each writes a JSON findings file, and all of them use the same format.

```bash
S=wp-security-audit/scripts
python $S/remote_scan.py https://example.com --out audit/findings/remote.json
python $S/ftp_pull.py --creds ~/.wp-audit/site.ini --dest audit/mirror --out audit/findings/ftp.json
python $S/local_scan.py audit/mirror --manifest audit/manifest.json --domain example.com --out audit/findings/local.json
python $S/vuln_lookup.py --inventory audit/findings/local.json --inventory audit/findings/remote.json --out audit/findings/vulns.json
php    $S/wp_db_audit.php --path=/path/to/wordpress --out=audit/findings/db.json
python $S/make_report.py audit/findings/*.json --site https://example.com --out audit/report.md
```

| Script | What it does | Writes to the site? |
|---|---|---|
| `remote_scan.py` | Black-box HTTP scan of ~80 polite requests. Detects soft-404 servers, so a plain 200 is never reported. `--enumerate-plugins`, `--probe-rest` and `--login-probe` are opt-in. | No |
| `ftp_pull.py` | Lists every remote file (size, mtime, permissions) and downloads only code. Media and backups are listed but not downloaded. Supports FTPS, SFTP (needs `paramiko`), and plain FTP only with `--allow-plain`. Resumable, with parallel connections. | No (list + download only) |
| `local_scan.py` | Verifies core and wordpress.org plugins against official checksums, then runs malware, config, uploads, `.htaccess` and code-review rules on everything that isn't an original file. Never executes site code. | No |
| `vuln_lookup.py` | wordpress.org status (insecure, outdated, closed with reason, abandoned) plus the Wordfence and WPScan databases. | No |
| `wp_db_audit.php` | Reads `wp-config.php` as text (never runs it) and sends only SELECT queries. | No |
| `db-audit.sql` | The same checks as paste-in SQL for phpMyAdmin. | No |
| `make_report.py` | Merges findings and triage decisions into `report.md`. | No |

## The hardening kit

Everything in [`wp-security-audit/assets/`](wp-security-audit/assets/) was tested on a running WordPress (see [How it was tested](#how-it-was-tested)).

| File | Goes to | What it fixes |
|---|---|---|
| `mu-plugin/site-security.php` | `wp-content/mu-plugins/` | Blocks user enumeration and masks author names. Same error message for an unknown user and a wrong password. Login attempt limiter. Turns off XML-RPC logins and pingbacks, the file editor, and the version tag. Sends security headers. Short auto-bans for scanners probing `/.env`, `/.git`, etc. WooCommerce: per-IP and per-phone order limits, honeypot, fake-phone and link rejection, IP/phone blocklists with an admin page (Tools → Site Security) and "block" buttons on the order screen. |
| `ssec-allow.php` | `wp-content/` | Owner IP allowlist. Deploy it first so you can't lock yourself out. |
| `htaccess-root.conf` | root `.htaccess` | Blocks backups, logs, dotfiles, config copies, direct `wp-includes` access and enumeration URLs. Adds security headers. |
| `htaccess-uploads.conf` | `wp-content/uploads/.htaccess` | No scripts in uploads. |
| `nginx-wordpress-security.conf` | nginx server block | Same rules for nginx hosts. |
| `wp-config-hardening.php` | `wp-config.php` | Debug off, file editor off, SSL admin, automatic security updates. |

Every feature of the mu-plugin can be switched with a constant in `wp-config.php`, for example `define('SSEC_IP_SOURCE', 'cloudflare');` or `define('SSEC_WC_PHONE_REGEX', '/^(?:\+212|0)[5-7]\d{8}$/');`. Emergency off-switch: rename the file, or `define('SSEC_DISABLE', true);`.

## Safety rules built into the skill

- **Authorized sites only.** If ownership is unclear, the agent asks first.
- **Read-only until you approve each change.** Approval for one change doesn't cover the next.
- **No brute force, exploit payloads, DoS or form spam.** Only GET/HEAD requests and one XML-RPC `listMethods` call by default.
- **The audited site's code is never executed.** A hacked site's PHP is treated as hostile.
- **Credentials stay out of the chat, commands, reports and memory.** Scripts redact secrets from their output.
- **Reports are private.** They describe the site's weaknesses and can contain customer data.

## Requirements

- Python 3.8 or newer. Standard library only; `paramiko` is needed only for SFTP.
- PHP CLI with `mysqli`, only for `wp_db_audit.php`.
- Internet access for checksum and vulnerability lookups (recommended; `--offline` works without it).
- An AI agent that can run shell commands and read files. Web search is optional but recommended.

## Repository layout

```
wordpress-security-audit-skill/
├── README.md               this file
├── AGENTS.md               instructions for agents without skill support (Codex etc.)
├── install.sh / install.ps1
└── wp-security-audit/      the skill (copy this folder into your agent's skills directory)
    ├── SKILL.md            the playbook the agent follows
    ├── scripts/            remote_scan, ftp_pull, local_scan, vuln_lookup, wp_db_audit, db-audit.sql, make_report
    ├── references/         checklist, extended checks, code review, malware & incident response,
    │                       access modes (local/FTP/SSH/DB), safe deployment
    └── assets/             hardening kit (mu-plugin, .htaccess, nginx, wp-config, allowlist)
```

## How it was tested

- **Clean WordPress plus the official Contact Form 7 plugin:** 0 critical, high or medium findings. About 2,750 files were verified by checksum.
- **A deliberately hacked copy** with ~20 planted problems: all were detected at the right severity. The planted problems included:
  - an extra core file and a modified core file
  - WP-VCD code in a theme and a nulled "pro" plugin
  - a rogue-admin mu-plugin that hides its user
  - PHP inside `.jpg`/`.ico` files and an uploads `.htaccess` that executes images
  - a mobile redirect hack and an `auto_prepend_file` in `.user.ini`
  - public backups, `.env`, Adminer, and a weak `wp-config`
  - a custom plugin with SQLi, XSS, LFI, object injection, open redirect, arbitrary `update_option`, role-from-request and a hard-coded API key
- **Mock servers:** a vulnerable one (all ~30 issues reported) and a hardened one that answers 200 for every URL (no false criticals or highs).
- **A live WordPress before and after the mu-plugin:** 2 critical and 1 high finding dropped to 0 critical, high and medium. Also verified on that site:
  - unknown user and wrong password show the same login error
  - lockout on the 6th failed login
  - auto-ban after scanner probes
  - the admin page renders with no PHP warnings
  - editors keep REST access to users, which the block editor needs

## Limitations

- Scanners produce **leads**, and the agent's triage turns them into findings. Logic bugs and business-logic flaws in custom code still need human-level review; the skill guides that, but it doesn't replace a professional penetration test.
- Known-CVE matching for premium plugins depends on the Wordfence/WPScan keys or on web research.
- `.htaccess` rules apply to Apache and LiteSpeed only. Use the nginx file on nginx hosts.
- Some checks need access you may not have, such as database access or raw server logs. The report lists what was **not** tested.

## Contributing

Issues and pull requests are welcome: new detection rules, false-positive fixes, host-specific notes. When you change a scanner rule, run it on a clean WordPress (expect no critical or high findings) and on a deliberately broken copy (expect detection) before opening the PR.

---

**Disclaimer:** this project is for defending sites you own or are authorized to test. You are responsible for how you use it.
