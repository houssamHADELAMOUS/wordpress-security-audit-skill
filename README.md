<div align="center">

# 🛡️ WordPress Security Audit Skill

### Turn your AI coding agent into a WordPress security consultant

**Audit · Verify · Report · Harden**: local or production, over FTP, SFTP, SSH, or just a URL.

<br>

[![Agent Skills](https://img.shields.io/badge/Agent_Skills-SKILL.md-6E56CF?style=for-the-badge)](https://agentskills.io)
[![WordPress](https://img.shields.io/badge/WordPress-21759B?style=for-the-badge&logo=wordpress&logoColor=white)](https://wordpress.org)
[![WooCommerce](https://img.shields.io/badge/WooCommerce-96588A?style=for-the-badge&logo=woocommerce&logoColor=white)](https://woocommerce.com)

[![Claude Code](https://img.shields.io/badge/Claude_Code-D97757?style=flat-square&logo=anthropic&logoColor=white)](#-install)
[![Codex](https://img.shields.io/badge/OpenAI_Codex-412991?style=flat-square&logo=openai&logoColor=white)](#-install)
[![Cursor](https://img.shields.io/badge/Cursor-000000?style=flat-square&logo=cursor&logoColor=white)](#-install)
[![Gemini CLI](https://img.shields.io/badge/Gemini_CLI-8E75B2?style=flat-square&logo=googlegemini&logoColor=white)](#-install)
[![GitHub Copilot](https://img.shields.io/badge/GitHub_Copilot-000000?style=flat-square&logo=githubcopilot&logoColor=white)](#-install)
[![Python](https://img.shields.io/badge/Python-3.8+-3776AB?style=flat-square&logo=python&logoColor=white)](#-requirements)
[![PHP](https://img.shields.io/badge/PHP-mysqli-777BB4?style=flat-square&logo=php&logoColor=white)](#-requirements)
[![Zero deps](https://img.shields.io/badge/dependencies-stdlib_only-2EA44F?style=flat-square)](#-requirements)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow?style=flat-square)](LICENSE)

[![Author](https://img.shields.io/badge/by-Houssam_Hadelamous-0A66C2?style=flat-square)](https://hdscoder.com)
[![Website](https://img.shields.io/badge/🌐_hdscoder.com-visit-FF5722?style=flat-square)](https://hdscoder.com)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen?style=flat-square)](CONTRIBUTING.md)

<br>

[**What it does**](#-what-it-does) •
[**Checks**](#-what-it-checks) •
[**How it works**](#%EF%B8%8F-how-an-audit-runs) •
[**Install**](#-install) •
[**Use**](#-use) •
[**Hardening kit**](#-the-hardening-kit) •
[**Tested**](#-how-it-was-tested)

</div>

<br>

> [!IMPORTANT]
> **Only use this on sites you own or are authorized to test.** The tools are read-only and non-destructive by design, and the agent asks for your approval before **every** change to a site.

<br>

## ✨ What it does

You point your agent at a site (a URL, a local folder, or FTP access) and say *"audit my WordPress site"*. The skill takes it from there:

<table>
<tr>
<td width="50%" valign="top">

### 🔎 Collects evidence
Five bundled scanners: a black-box HTTP scan, a read-only FTP/SFTP mirror, an offline file scan with **official checksum verification**, a known-vulnerability lookup, and a read-only database audit.

</td>
<td width="50%" valign="top">

### 🧠 Verifies every finding
The agent opens each flagged file, URL or database row and marks it **confirmed** or **false positive**. A scanner hit never goes into the report unchecked.

</td>
</tr>
<tr>
<td valign="top">

### 🧑‍💻 Reviews custom code
Custom plugins, child themes and premium plugins have no CVE entries. The skill hunts SQLi, XSS, CSRF, broken access control and privilege escalation in them.

</td>
<td valign="top">

### 🔒 Hardens with your approval
A tested kit (mu-plugin, `.htaccess`, nginx, `wp-config`) deployed **one change at a time**, with backups, smoke tests and a rollback for each step.

</td>
</tr>
</table>

<br>

## 🎯 What it checks

The core is a 15-point checklist, extended with the vulnerability classes that actually get WordPress sites hacked.

| | # | Check | What it looks for |
|:-:|:-:|---|---|
| 🔴 | 1 | **User enumeration** | `?author=`, REST `/wp/v2/users`, author sitemaps, oEmbed, feeds, comment CSS classes |
| 🔴 | 2 | **Public backups** | `.wpress`, `.sql`, `.zip`, AIOWPM / Updraft / Duplicator folders |
| 🟠 | 3 | **Admin username** | login is an email, `admin`, the site name, or the public slug |
| 🟠 | 4 | **Checkout spam & fake orders** | orders per IP and phone, card testing, CDN IPs on orders |
| 🟡 | 5 | **Info leaks** | `debug.log`, `.env`, `.git`, phpinfo, Adminer, installer leftovers, directory listing |
| 🟡 | 6 | **Security headers** | HSTS, nosniff, frame options, referrer policy, `X-Powered-By` |
| 🟡 | 7 | **XML-RPC** | `system.multicall` brute force, pingback DDoS |
| 🟡 | 8 | **File editor** | theme/plugin editor enabled in wp-admin |
| 🔴 | 9 | **PHP in uploads** | scripts, PHP hidden in `.jpg`/`.ico`, double extensions, SVG with script |
| 🟡 | 10 | **REST / AI / MCP endpoints** | AI Engine token leak, open routes returning personal data |
| 🔴 | 11 | **Malware & backdoors** | checksum diff, webshells, WP-VCD, rogue admins, hidden users, redirect hacks, `auto_prepend_file`, skimmers, miners, nulled code |
| 🟢 | 12 | **Unused plugins & themes** | duplicates, leftovers, file-manager plugins |
| 🔴 | 13 | **Known vulnerabilities** | CVEs in core/plugins/themes, **closed** and **abandoned** plugins |
| 🟠 | 14 | **Login hardening** | 2FA, attempt limits, `default_role`, open registration, Application Passwords |
| 🟠 | 15 | **Hosting & credentials** | `wp-config` (debug, salts, DB user), permissions, plain FTP, DB privileges |

<sub>🔴 critical · 🟠 high · 🟡 medium · 🟢 low: the typical severity. Each finding is re-rated for the site being audited.</sub>

<details>
<summary><b>➕ Extended checks</b> (click to expand)</summary>
<br>

| Area | Covered |
|---|---|
| **Custom code (SAST + manual)** | SQL injection · XSS · CSRF · missing capability checks on AJAX/REST · LFI & path traversal · arbitrary file upload/delete · PHP object injection · SSRF · open redirect · privilege escalation (`update_option`, user meta, role from request) · auth bypass · weak tokens |
| **Transport** | HTTPS redirect · TLS version & expiry · cookie flags · CORS with credentials |
| **Configuration** | host-header injection · PHP end-of-life · secrets in code · DB user privileges |
| **Abuse** | `wp-cron` and `load-scripts.php` resource abuse · comment/form/registration spam |
| **Supply chain** | nulled · closed · abandoned · sold plugins |
| **Other** | email spoofing (SPF/DKIM/DMARC) · multisite · WAF, monitoring and backups |

</details>

<br>

## ⚙️ How an audit runs

```mermaid
flowchart LR
    A([🗣️ Intake]) --> B[🌐 Black-box<br/>HTTP scan]
    B --> C[📥 Get files<br/>local · FTP · SSH]
    C --> D[🔬 Offline scan<br/>checksums · malware · code]
    D --> E[📚 Known<br/>vulnerabilities]
    E --> F[🗄️ Database<br/>audit]
    F --> G{🧠 Triage}
    G -->|confirmed| H[📝 Report]
    G -->|signs of hacking| I[🚨 Incident<br/>response]
    I --> H
    H --> J[🔒 Harden<br/>with approval]
    J -.->|re-scan| B
```

| Step | Tool | Writes to the site? |
|---|---|:-:|
| Black-box scan (~80 polite requests, soft-404 aware) | `remote_scan.py` | ❌ |
| Read-only mirror + full file manifest | `ftp_pull.py` | ❌ |
| Checksums, config, uploads, `.htaccess`, malware, code review | `local_scan.py` | ❌ |
| wordpress.org status + Wordfence / WPScan databases | `vuln_lookup.py` | ❌ |
| Admins, roles, injections, cron, orders (SELECT only) | `wp_db_audit.php` · `db-audit.sql` | ❌ |
| Merge findings + triage into a report | `make_report.py` | ❌ |
| Hardening kit | `assets/` | ✅ only after you approve each change |

<br>

## 📦 Install

```bash
git clone https://github.com/houssamHADELAMOUS/wordpress-security-audit-skill.git
cd wordpress-security-audit-skill
```

<details open>
<summary><b>🐧 macOS / Linux / Git Bash</b></summary>

```bash
./install.sh                    # every supported agent
./install.sh claude codex       # only the ones you use
./install.sh --project ~/my-wp  # just one project
```
</details>

<details>
<summary><b>🪟 Windows PowerShell</b></summary>

```powershell
.\install.ps1                          # every supported agent
.\install.ps1 -Agents claude,codex     # only the ones you use
.\install.ps1 -Project C:\laragon\www\mysite
```
</details>

<details>
<summary><b>📁 Where each agent looks for skills</b></summary>
<br>

| Agent | Personal (all projects) | Per project |
|---|---|---|
| <img src="https://cdn.simpleicons.org/anthropic" width="14"> Claude Code | `~/.claude/skills/` | `.claude/skills/` |
| <img src="https://cdn.simpleicons.org/openai" width="14"> OpenAI Codex | `~/.codex/skills/` | `.agents/skills/` · `.codex/skills/` |
| <img src="https://cdn.simpleicons.org/githubcopilot" width="14"> GitHub Copilot | `~/.copilot/skills/` | `.github/skills/` |
| <img src="https://cdn.simpleicons.org/googlegemini" width="14"> Gemini CLI | `~/.gemini/skills/` | `.gemini/skills/` |
| <img src="https://cdn.simpleicons.org/cursor" width="14"> Cursor & others | `~/.agents/skills/` | `.agents/skills/` |

Folders differ between tools and versions. If the skill isn't picked up, check your tool's docs.
</details>

> [!TIP]
> **Agent without skill support?** Open this repo as the workspace: [`AGENTS.md`](AGENTS.md) tells the agent to read `wp-security-audit/SKILL.md` and follow it.

<br>

## 💬 Use

Just ask in plain language. The skill triggers on WordPress security requests even when you don't say "audit".

```text
🛡️  Audit my WordPress site https://example.com. I have SFTP access; it's a WooCommerce store behind Cloudflare.
💻  Check my local site at C:/laragon/www/myshop for vulnerabilities and malware.
🚨  My site redirects to a casino on mobile and there's an admin user I don't know. Help.
🧑‍💻  Is my custom plugin wp-content/plugins/my-orders safe? Review it for SQLi and access-control bugs.
🔒  Harden my site with the kit, but walk me through each change first.
```

<details>
<summary><b>🔑 Giving FTP access safely</b></summary>
<br>

Don't paste passwords into the chat. Create a file **outside** the project, e.g. `~/.wp-audit/mysite.ini`, and give the agent its path:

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
</details>

<details>
<summary><b>🗃️ Optional vulnerability databases</b></summary>
<br>

| Variable | Source | Cost |
|---|---|---|
| `WORDFENCE_API_KEY` | wordfence.com account → Integrations (Intelligence v3 feed) | Free |
| `WPSCAN_API_TOKEN` | wpscan.com | Free tier, 25 lookups/day |

Without either, the skill still checks wordpress.org (core marked insecure, **closed** and **abandoned** plugins, outdated versions) and researches the rest on the web.
</details>

<details>
<summary><b>🖥️ Run the scripts without an agent</b></summary>
<br>

Every scanner is a plain CLI tool, and all of them write the same JSON findings format.

```bash
S=wp-security-audit/scripts
python $S/remote_scan.py https://example.com --out audit/findings/remote.json
python $S/ftp_pull.py --creds ~/.wp-audit/site.ini --dest audit/mirror --out audit/findings/ftp.json
python $S/local_scan.py audit/mirror --manifest audit/manifest.json --domain example.com --out audit/findings/local.json
python $S/vuln_lookup.py --inventory audit/findings/local.json --inventory audit/findings/remote.json --out audit/findings/vulns.json
php    $S/wp_db_audit.php --path=/path/to/wordpress --out=audit/findings/db.json
python $S/make_report.py audit/findings/*.json --site https://example.com --out audit/report.md
```

Useful flags: `--enumerate-plugins`, `--probe-rest`, `--login-probe` (opt-in, one failed login with a random user), `--offline`, `--sast all`, `--list-only`, `--only wp-content`.
</details>

<br>

## 🧰 The hardening kit

| File | Deploy to | Fixes |
|---|---|---|
| 🔌 `mu-plugin/site-security.php` | `wp-content/mu-plugins/` | enumeration · name masking · generic login errors · login limiter · XML-RPC logins & pingbacks off · file editor off · security headers · scanner auto-bans · WooCommerce order limits, honeypot, fake-phone & link rejection · IP/phone blocklists with admin page |
| ✅ `ssec-allow.php` | `wp-content/` | owner IP allowlist: **deploy first** so you can't lock yourself out |
| 📄 `htaccess-root.conf` | root `.htaccess` | backups, logs, dotfiles, config copies, `wp-includes`, enumeration, headers |
| 🖼️ `htaccess-uploads.conf` | `wp-content/uploads/.htaccess` | no scripts in uploads |
| 🟩 `nginx-wordpress-security.conf` | nginx server block | the same rules for nginx hosts |
| ⚙️ `wp-config-hardening.php` | `wp-config.php` | debug off · editor off · SSL admin · auto security updates |

Every mu-plugin feature has a switch in `wp-config.php`:

```php
define('SSEC_IP_SOURCE', 'cloudflare');                       // behind Cloudflare
define('SSEC_WC_PHONE_REGEX', '/^(?:\+212|0)[5-7]\d{8}$/');   // validate phones for your country
define('SSEC_DISABLE', true);                                 // 🚑 emergency off-switch
```

<br>

## 🔐 Safety rules built into the skill

| | Rule |
|:-:|---|
| 🪪 | **Authorized sites only.** If ownership is unclear, the agent asks first. |
| 👀 | **Read-only until you approve each change.** Approval for one change doesn't cover the next. |
| 🚫 | **No brute force, exploit payloads, DoS or form spam.** Only GET/HEAD requests plus one XML-RPC `listMethods` call by default. |
| 🧪 | **The audited site's code is never executed.** A hacked site's PHP is treated as hostile. |
| 🔑 | **Credentials stay out of the chat, commands, reports and memory.** Scripts redact secrets from their output. |
| 🤐 | **Reports stay private.** They describe the site's weaknesses and can contain customer data. |

<br>

## 🧪 How it was tested

<table>
<tr>
<td align="center" width="25%"><h3>0</h3><sub>critical / high / medium findings on a <b>clean</b> WordPress<br>(~2,750 files verified by checksum)</sub></td>
<td align="center" width="25%"><h3>20 / 20</h3><sub>planted problems detected in a <b>deliberately hacked</b> copy</sub></td>
<td align="center" width="25%"><h3>0</h3><sub>false criticals or highs on a server that answers <b>200 to every URL</b></sub></td>
<td align="center" width="25%"><h3>3 → 0</h3><sub>critical + high findings on a <b>live WordPress</b> after the hardening kit</sub></td>
</tr>
</table>

<details>
<summary><b>What was planted and verified</b></summary>
<br>

**Hacked copy:**
- an extra core file and a modified core file
- WP-VCD code in a theme and a nulled "pro" plugin
- a rogue-admin mu-plugin that hides its user
- PHP inside `.jpg`/`.ico` files and an uploads `.htaccess` that executes images
- a mobile redirect hack and an `auto_prepend_file` in `.user.ini`
- public backups, `.env`, Adminer, and a weak `wp-config`
- a custom plugin with SQLi, XSS, LFI, object injection, open redirect, arbitrary `update_option`, role-from-request and a hard-coded API key

**Live WordPress with the kit installed:**
- unknown user and wrong password show the same login error
- lockout on the 6th failed login
- auto-ban after scanner probes
- the admin page renders with no PHP warnings
- editors keep REST access to users, which the block editor needs

</details>

<br>

## 📋 Requirements

| Need | For |
|---|---|
| 🐍 Python 3.8+ (standard library only) | all scanners; `paramiko` only for SFTP |
| 🐘 PHP CLI with `mysqli` | `wp_db_audit.php` only |
| 🌐 Internet | checksum and vulnerability lookups (`--offline` works without it) |
| 🤖 An agent that runs shell commands and reads files | web search is optional but recommended |

<br>

## 🗂️ Repository layout

```
wordpress-security-audit-skill/
├── 📘 README.md
├── 🤖 AGENTS.md                 ← for agents without skill support
├── 📥 install.sh · install.ps1
└── 🛡️ wp-security-audit/        ← the skill: copy this folder into your agent's skills directory
    ├── SKILL.md                 ← the playbook the agent follows
    ├── scripts/                 ← remote_scan · ftp_pull · local_scan · vuln_lookup · wp_db_audit · make_report
    ├── references/              ← checklist · extended checks · code review · malware & IR · access modes · deployment
    └── assets/                  ← hardening kit
```

<br>

## ⚠️ Limitations

> [!NOTE]
> - Scanners produce **leads**; the agent's triage turns them into findings. Business-logic flaws still need human-level review. The skill guides that review, but it is not a replacement for a professional penetration test.
> - Known-CVE matching for premium plugins depends on the Wordfence/WPScan keys or on web research.
> - `.htaccess` rules apply to Apache and LiteSpeed only; use the nginx file on nginx hosts.
> - The report always lists what was **not** tested (e.g. no database access).

<br>

## 🤝 Contributing

Found a missing check or a false positive? **Pull requests are welcome.**

1. Open an issue: **Missing check** or **Bug / false positive**.
2. Fork the repo and make your change on a branch.
3. Test it on a clean WordPress (no new critical/high findings) and on a broken copy (the rule fires).
4. Open a pull request. Every PR is reviewed by the maintainer before it is merged.

Read [CONTRIBUTING.md](CONTRIBUTING.md) for the rules (read-only tools, no exploit code, standard-library Python, keep the author credit).

<br>

## 👤 Author

<table>
<tr>
<td>

**Houssam Hadelamous**
WordPress developer & security

🌐 **[hdscoder.com](https://hdscoder.com)**
🐙 [@houssamHADELAMOUS](https://github.com/houssamHADELAMOUS)

Need a professional WordPress audit, cleanup or hardening? Get in touch through **[hdscoder.com](https://hdscoder.com)**.

</td>
</tr>
</table>

<br>

## 📄 License

[MIT](LICENSE) © 2026 **Houssam Hadelamous** ([hdscoder.com](https://hdscoder.com)).
You can use and adapt this skill freely. Keep the copyright notice and author credit in every copy.

<br>

<div align="center">

---

**Built for defenders.** Use only on sites you own or are authorized to test.

⭐ If this skill helped secure your site, consider starring the repo.

<br>

<sub>Crafted with ❤️ by <b>Houssam Hadelamous</b> · <a href="https://hdscoder.com">hdscoder.com</a></sub>

</div>
