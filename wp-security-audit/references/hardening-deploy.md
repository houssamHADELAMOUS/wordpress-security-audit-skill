# Deploying fixes safely

Every change below touches a live site. Get an explicit "go" from the user for each step on production. On a local copy, still keep originals.

## Contents
- [Rules](#rules)
- [Before the first change](#before-the-first-change)
- [Order of changes](#order-of-changes)
- [Smoke test after every change](#smoke-test)
- [Kit installation details](#kit-installation-details)
- [Rollback](#rollback)
- [Uploading over FTP](#uploading-over-ftp)

---

## Rules
1. **One change at a time**, smoke test, then the next one. Two changes at once make a broken site hard to diagnose.
2. **Keep the original** of every file you change (`audit/originals/<path>` locally, plus `<file>.pre-security` on the server for `.htaccess`/`wp-config.php` if the user agrees). The root `.htaccess` block denies `*.pre-security`, but on nginx or before that block exists, a server-side copy of `wp-config.php` is downloadable: prefer keeping originals locally only.
3. **Never edit plugin or core files** to fix something: updates overwrite them. Fixes go in `wp-config.php`, the mu-plugin, `.htaccess`/nginx, settings, or the custom plugin that has the bug.
4. **Allowlist the owner IP first** (`wp-content/ssec-allow.php`) so the auto-ban and login limiter can't lock them out.
5. **Purge caches** (LiteSpeed/WP Rocket/host cache + CDN) after each change, and test with a cache-buster (`?x=<random>`).
6. Page-builder content (Elementor `_elementor_data`) lives in the DB: change it in the builder, not in theme files.

## Before the first change
- Fresh backup (files + DB), stored off-server. Verify the archive opens.
- Record baseline: `remote_scan.py` JSON, homepage HTTP status, a product page, cart/checkout, `/wp-json/`, wp-admin login.
- Find the server type: `Server:` header, host docs. Apache/LiteSpeed read `.htaccess`; nginx ignores it.
- Find the PHP handler for `.user.ini` vs `php.ini` if you need PHP settings.

## Order of changes
Ordered for impact and lowest breakage risk:
1. Remove public backups, logs, installer leftovers, phpinfo/adminer (checklist 2, 5). Pure deletion of files nobody needs; confirm the list with the user first.
2. Updates: core, then plugins one by one (security-relevant first), themes. Delete unused/duplicate/closed plugins and extra themes (12, 13).
3. `wp-config.php` lines from `assets/wp-config-hardening.php` (8, 15). Salts change logs everyone out: warn first.
4. `wp-content/ssec-allow.php`, then the mu-plugin `assets/mu-plugin/site-security.php` (1, 3, 4, 7, 14). Configure `SSEC_IP_SOURCE` for CDN/proxy setups; set `SSEC_WC_PHONE_REGEX` for the store's country if wanted.
5. `wp-content/uploads/.htaccess` from `assets/htaccess-uploads.conf` (9). Check images.
6. Root `.htaccess` block from `assets/htaccess-root.conf`, **above** `# BEGIN WordPress` (1, 2, 5, 6). nginx: `assets/nginx-wordpress-security.conf` through the host.
7. Accounts: new non-obvious admin login, delete old one (reassign content), 2FA for admins/shop managers, revoke unused Application Passwords, `default_role` check (3, 14).
8. Optional: hide login URL (WPS Hide Login), CAPTCHA on login/checkout, WAF/CDN.
9. Rotate the FTP/hosting/DB passwords used during the audit (15).

## Smoke test
After each change (logged out, in a private window, with a cache-buster):
- Homepage, a category/archive, a single post/product → 200, looks normal
- Cart → add to cart → checkout page loads (don't place an order on production unless the user wants a test order)
- An image from `/wp-content/uploads/` → 200
- `/wp-json/` → 200 JSON
- `/wp-login.php` (or the hidden login URL) → login works for the owner
- Contact form submits (if any)
- Then re-run the targeted `remote_scan.py` checks (e.g. `?author=1` → 403/404)

## Kit installation details
- **mu-plugin**: upload to `wp-content/mu-plugins/site-security.php` (create the folder). It appears under Plugins → Must-Use. Its admin page: Tools → Site Security (shows the IP it sees: compare with your real IP to validate `SSEC_IP_SOURCE`).
- **Feature switches** in `wp-config.php`, e.g. `define('SSEC_XMLRPC_MODE', 'allow');` if Jetpack breaks.
- **Things that can break**:
  - Jetpack / WooCommerce mobile app need XML-RPC: keep `SSEC_XMLRPC_MODE` at `auth_off` (default) and don't uncomment the `.htaccess` xmlrpc block. Jetpack also needs `/wp-json/` reachable.
  - Block editor needs `/wp/v2/users` for authors: allowed for users who can `edit_posts`.
  - Headless/mobile apps that list authors publicly: turn `SSEC_BLOCK_USER_ENUM` off and solve differently.
  - Some form/booking plugins write PHP to `uploads/`: the uploads `.htaccess` blocks them; check the plugin's docs.
  - `.htaccess` `Options` not allowed on some hosts (500 error) → remove the `Options -Indexes` lines and add empty `index.php` files instead.
  - Duplicate headers (CDN + `.htaccess` + mu-plugin) are harmless but messy; keep one layer when possible (`SSEC_HEADERS` false if `.htaccess` sets them).

## Rollback
- mu-plugin: rename `site-security.php` → `site-security.php.off` over FTP (instant), or `define('SSEC_DISABLE', true);`.
- `.htaccess`: delete the `# BEGIN Site Security … # END Site Security` block, or restore the original.
- `wp-config.php`: restore the original copy.
- Locked out by the login limiter: wait `SSEC_LOGIN_LOCKOUT_MIN`, or add the IP to `ssec-allow.php`.
- Banned: add the IP to `ssec-allow.php`, or delete the `ssec_bans` option (`wp option delete ssec_bans`).

## Uploading over FTP
`ftp_pull.py` is read-only by design. For deploying, either:
- the user uploads the prepared files with their FTP client (FileZilla/WinSCP) or the host's file manager: give exact local path → remote path pairs; or
- with explicit consent, a one-off Python `ftplib`/`paramiko` upload of the specific files, after downloading the current remote version into `audit/originals/` first.
Always confirm the remote path, and re-download the file afterwards to verify the content.
