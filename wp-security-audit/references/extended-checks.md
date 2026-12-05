# Extended checks (beyond the 15-point checklist)

The scripts tag these with check ids `X1`…`X12`. Each lists how to test, what bad looks like, and the fix.
Read the section you need; you don't need the whole file.

## Contents
- [X1 Custom code review](#x1-custom-code-review)
- [X2 Supply chain: nulled, closed, abandoned, ownership changes](#x2-supply-chain)
- [X3 HTTPS, TLS, cookies](#x3-https-tls-cookies)
- [X4 CORS](#x4-cors)
- [X5 Host-header injection](#x5-host-header-injection)
- [X6 WooCommerce payment abuse (card testing)](#x6-woocommerce-card-testing)
- [X7 Comments, forms and registration spam](#x7-spam-surfaces)
- [X8 PHP and server software](#x8-php-and-server)
- [X9 Database hygiene](#x9-database-hygiene)
- [X10 Secrets in code and in the database](#x10-secrets)
- [X11 Email domain spoofing (SPF/DKIM/DMARC)](#x11-email-spoofing)
- [X12 Resource abuse (wp-cron, load-scripts, search)](#x12-resource-abuse)
- [X13 Multisite specifics](#x13-multisite)
- [X14 WAF, monitoring, backups](#x14-waf-monitoring-backups)
- [Vulnerability classes quick map](#vulnerability-classes-quick-map)

---

## X1 Custom code review
Custom plugins, child themes, snippets and premium plugins have **no CVE entries**, so nobody else is checking them. `local_scan.py --sast custom` lists leads; you confirm them by reading the code. Method and patterns: `references/code-review.md`.

## X2 Supply chain
- **Nulled** ("free pro") plugins/themes are the main source of backdoors (WP-VCD and others). Signs: no license, odd `Update URI`, `nulled`/`gpl` marker strings, license option forced to `valid`, extra PHP files compared with the vendor zip. Fix: delete, reinstall from the vendor account.
- **Closed on wordpress.org**: `vuln_lookup.py` reads the closure reason. "Security Issue" closures with no fix are critical.
- **Abandoned** (no update for 2+ years): no one will patch the next bug. Replace if it handles input, uploads, users or payments.
- **Ownership changes**: plugins sold to a new owner have shipped malicious updates before (e.g. Display Widgets). If a plugin's author changed recently and an update added remote calls or obfuscated code, investigate.
- **Bundled plugins inside themes** (TGM `*.zip`, e.g. old Revolution Slider) are often years out of date. Check the version inside.

## X3 HTTPS, TLS, cookies
Test: `remote_scan.py` (HTTP→HTTPS 301, cert validity/expiry, TLS version, HSTS, cookie flags).
- Bad: HTTP serves pages, 302 instead of 301, cert expiring < 14 days, TLS 1.0/1.1, mixed content, session cookies without `Secure`/`HttpOnly`/`SameSite`.
- Fix: redirect at the edge (host panel / Cloudflare "Always use HTTPS"), `siteurl`/`home` in https, `FORCE_SSL_ADMIN`, HSTS once everything is HTTPS. Mixed content: Search-replace `http://domain` → `https://domain` in the DB (WP-CLI `wp search-replace` with `--dry-run` first; it handles serialized data).

## X4 CORS
Test: `curl -sI -H "Origin: https://evil.example" SITE/wp-json/` — bad if `Access-Control-Allow-Origin: https://evil.example` **and** `Access-Control-Allow-Credentials: true`. That lets any site read logged-in users' REST data.
Fix: remove the custom CORS snippet/plugin; allow only known origins.

## X5 Host-header injection
`wp-config.php` with `define('WP_HOME', 'http://' . $_SERVER['HTTP_HOST'])` makes every generated URL attacker-controlled when the server accepts any Host header (default vhost). Impact: poisoned password-reset links (WordPress builds reset links from `network_site_url()`), cache poisoning with a CDN.
Test: `curl -s -H "Host: evil.example" SITE/ | grep -o 'evil.example' | head -1` (only on your own site).
Fix: hard-code `WP_HOME`/`WP_SITEURL` in production; dynamic values are acceptable only on local dev copies (and then make sure that file never deploys).

## X6 WooCommerce card testing
Bots use the checkout (or the public **Store API** `wc/store/v1/checkout`) to test stolen cards with tiny orders. Signs: bursts of failed orders, same IP/user agent, random names, $1 orders, payment gateway alerts.
Fix: rate limits per IP/email (mu-plugin), CAPTCHA/Turnstile on checkout, gateway-side Radar/fraud rules (Stripe Radar), require account for low-value orders if abuse persists, disable unused gateways. WooCommerce has a built-in "rate limit checkout" option in recent versions (`woocommerce_rate_limit_checkout`): check it.

## X7 Spam surfaces
- Comments: disable on pages/products where not needed, Akismet/Antispam Bee, close comments on old posts.
- Forms: honeypot + time trap + CAPTCHA; reject links in name fields; rate limit `admin-ajax.php` form actions.
- Registration: `users_can_register` off unless needed; email verification for WooCommerce "My Account" registration; `default_role` must be `subscriber`/`customer`.
- Outgoing spam: if the host reports mail abuse, look for mailer scripts (`local_scan.py` webshell/mailer markers) and compromised SMTP credentials.

## X8 PHP and server
- PHP versions without security support (8.0 and below in 2026; check https://www.php.net/supported-versions.php) are high risk. Upgrade in the host panel after testing on staging.
- `expose_php = Off`, `display_errors = Off`, `allow_url_include = Off` (default), `disable_functions` for `exec,passthru,shell_exec,system,proc_open,popen` if no plugin needs them (some backup/image plugins do: test).
- `open_basedir` set by the host on shared hosting stops one hacked site reading others.
- phpinfo: create a temporary file with a random name to read these values, then delete it; never leave `phpinfo.php` on the server.

## X9 Database hygiene
- Table prefix `wp_` is only a minor obscurity item; don't change it on a live site without a tested migration.
- DB user with `ALL PRIVILEGES ON *.*` or `FILE` turns any SQL injection into file read/write. Restrict to one database.
- Remote MySQL (port 3306 open to the internet) should be closed or IP-restricted in the host panel.
- phpMyAdmin on the site's domain (`/phpmyadmin`): remove or IP-restrict.
- Huge autoloaded options (> 1 MB) slow every page and often hide junk from removed plugins.

## X10 Secrets
- Keys in theme/plugin code (Stripe, AWS, Google, OpenAI, SMTP passwords) leak through backups, Git and file-disclosure bugs. Move them to `wp-config.php` constants or environment variables, and rotate any key that was in a public repo or backup.
- Plugin settings in `wp_options` (SMTP passwords, API keys) are readable by anyone who gets the DB: one more reason a leaked backup means "rotate everything".

## X11 Email spoofing
Test (Windows): `nslookup -type=TXT example.com` (SPF: `v=spf1 ... -all` or `~all`), `nslookup -type=TXT _dmarc.example.com` (DMARC `p=quarantine` or `reject`), DKIM selector from the mail provider (e.g. `google._domainkey`).
Bad: no SPF, `+all`, no DMARC → anyone can send mail as the shop (phishing customers).
Fix: publish SPF/DKIM from the mail provider, start DMARC at `p=none` with reports, move to `quarantine`.

## X12 Resource abuse
- `wp-cron.php` hit by bots runs scheduled jobs on every hit: on busy sites `DISABLE_WP_CRON` + real cron.
- `load-scripts.php?load[]=...` (CVE-2018-6389): unauthenticated CPU use. `define('CONCATENATE_SCRIPTS', false);` or block at the edge for logged-out users.
- Search (`/?s=`) and WooCommerce filters with many parameters can be slow: rate limit at the CDN/WAF.
- `xmlrpc.php` pingbacks: reflection DDoS (checklist #7).

## X13 Multisite
- Super admins: `wp_sitemeta` → `site_admins`. Review the list.
- Network-activated plugins (`active_sitewide_plugins` in `wp_sitemeta`).
- `sunrise.php` drop-in: domain mapping code; inspect.
- Each site's `{prefix}{id}_options` needs the same `default_role` check.

## X14 WAF, monitoring, backups
- WAF at the edge (Cloudflare, Sucuri) or in PHP (Wordfence). Remember a PHP WAF loads via `auto_prepend_file` (see `.user.ini`): that's expected.
- Uptime + file-change monitoring + login alerts.
- Backups: automatic, **off-site**, encrypted, retained 30+ days, **restore tested**. Never in `public_html`.

---

## Vulnerability classes quick map
What actually gets WordPress sites hacked, mapped to where this skill checks it:

| Class | Typical WordPress shape | Checked by |
|---|---|---|
| Known plugin/theme CVEs | outdated Elementor addon, LiteSpeed, file managers, form plugins | `vuln_lookup.py`, checklist 13 |
| Unauthenticated privilege escalation | registration with `role` param, `update_option` via nopriv AJAX, `wp_set_auth_cookie` with user id | `local_scan.py` SAST, code-review.md §5 |
| Broken access control | `wp_ajax_` handler without `current_user_can`, REST `__return_true` | `local_scan.py` entrypoints, `remote_scan.py --probe-rest` |
| SQL injection | `$wpdb->query("... $_GET[x]")` | SAST, code-review.md §1 |
| Stored/reflected XSS | unescaped shortcode attributes, `echo $_GET`, SVG uploads | SAST, code-review.md §2 |
| CSRF | state change without nonce | entrypoints, code-review.md §3 |
| Arbitrary file upload → RCE | `move_uploaded_file` without type checks, PHP allowed in uploads | SAST, checklist 9 |
| LFI / path traversal / arbitrary file read & delete | `include $_GET['tpl']`, `unlink($_POST['file'])` (delete wp-config → reinstall takeover) | SAST, code-review.md §4 |
| PHP object injection | `unserialize($_COOKIE[..])` + gadget chains in plugins | SAST |
| SSRF | `wp_remote_get($_GET['url'])` | SAST |
| Open redirect | `wp_redirect($_GET['to'])` | SAST |
| Credential attacks | brute force via wp-login/XML-RPC multicall, user enumeration, no 2FA | checklists 1, 3, 7, 14 |
| Information disclosure | backups, debug.log, .git, .env, phpinfo, REST users | checklists 2, 5 |
| Malware persistence | mu-plugins, drop-ins, fake plugins, cron, DB-stored snippets, `.htaccess`, `auto_prepend_file` | checklist 11, malware-and-incident-response.md |
| Misconfiguration | debug on, file editor on, default_role admin, open registration | checklists 8, 14, 15 |
| Supply chain | nulled, closed, abandoned, sold plugins | X2 |
