# WordPress / WooCommerce Security Audit Checklist

A reusable checklist for auditing any WordPress site. Each item lists **how to test**, **what a bad result looks like**, and **how to fix it**.

Replace `SITE` with the site you are checking (e.g. `https://example.com`).
Commands use `curl`, which works in Git Bash and as `curl.exe` in PowerShell.

---

## Overview

| # | Check | Typical severity |
|---|-------|------------------|
| 1 | User enumeration (admin name / login visible) | Critical |
| 2 | Public backups (`.wpress`, `.sql`, `.zip`) | Critical |
| 3 | Admin username is an email or easy to guess | High |
| 4 | Checkout / form spam and fake orders | High |
| 5 | Info leaks through public files | Medium |
| 6 | Missing security headers | Medium |
| 7 | XML-RPC enabled | Medium |
| 8 | File editor enabled in wp-admin | Medium |
| 9 | PHP execution in uploads | Medium |
| 10 | Exposed REST / AI / MCP endpoints | Medium |
| 11 | Malware, backdoors, nulled plugins | Critical if found |
| 12 | Unused / duplicate plugins and themes | Low |
| 13 | Known vulnerabilities in installed versions | Varies |
| 14 | Login and account hardening | High |
| 15 | Hosting and credentials hygiene | High |

---

## 1. User enumeration / admin identity leak — Critical

The site reveals usernames, display names or emails to anyone. Attackers use the login name to brute-force, and the real name/email for phishing.

### Test (all should be 403/404 and never show a name, slug or email)

```bash
curl -sI "SITE/?author=1"                 # BAD: 301 to /author/<username>/
curl -s  "SITE/wp-json/wp/v2/users"       # BAD: JSON list of users
curl -s  "SITE/wp-json/wp/v2/users/1"     # BAD: {"id":1,"name":"...","slug":"..."}
curl -s  "SITE/?rest_route=/wp/v2/users"  # same leak through a different URL
curl -s  "SITE/author-sitemap.xml"        # Yoast author sitemap
curl -s  "SITE/wp-sitemap-users-1.xml"    # core WordPress users sitemap
curl -s  "SITE/wp-json/oembed/1.0/embed?url=SITE/"   # BAD: "author_name":"..."
curl -s  "SITE/feed/" | grep -i "dc:creator"         # author name in RSS
```

Also try `/?author=2`, `/?author=3`, etc. Look in the page source for `comment-author-<username>` CSS classes on reviews or comments: they leak customers' usernames, which are often their emails.

### Fix

- Block `?author=` and `?author_name=` on the public site, and return 404 for author archives.
- Allow REST `/wp/v2/users` only for logged-in staff (keep `/users/me` for logged-in users).
- Remove `author_name` and `author_url` from oEmbed (`oembed_response_data` filter).
- Disable author sitemaps (Yoast: *Settings → Advanced → Author archives → off*; core: `wp_sitemaps_add_provider` filter).
- Make sure each admin's `user_nicename` (public slug) is not their login or email.
- Show the site name instead of the person's name on public pages (`the_author`, `get_the_author_display_name` filters).
- Strip `comment-author-*` classes (`comment_class` filter).

`.htaccess` layer (stops requests before PHP runs):

```apache
RewriteCond %{REQUEST_URI} !^/wp-admin [NC]
RewriteCond %{HTTP_COOKIE} !wordpress_logged_in_ [NC]
RewriteCond %{QUERY_STRING} (^|&)author(_name)?= [NC]
RewriteRule ^ - [F,L]

RewriteCond %{HTTP_COOKIE} !wordpress_logged_in_ [NC]
RewriteCond %{REQUEST_URI} ^/wp-json/wp/v2/users [NC,OR]
RewriteCond %{QUERY_STRING} rest_route=(/|%2F)wp(/|%2F)v2(/|%2F)users [NC]
RewriteRule ^ - [F,L]

RewriteRule ^(author-sitemap\.xml|wp-sitemap-users-[0-9]+\.xml)$ - [F,L]
```

> The cookie check can be faked, so also keep a PHP-level check that verifies the real login.

---

## 2. Public backups — Critical

Backup plugins often leave full copies of the site (database included) inside `public_html`. A blocked folder listing does **not** mean the file itself is protected.

### Test

Over FTP or the host's file manager, look in:
- `wp-content/ai1wm-backups/` (All-in-One WP Migration, `.wpress`)
- `wp-content/updraft/`, `wp-content/backups*/`, `wp-content/uploads/backup*`
- `public_html/*.zip`, `*.sql`, `*.sql.gz`, `*.tar.gz`, `*.bak`

Then test a file from the web without downloading all of it:

```bash
curl -s -o /dev/null -r 0-99 -w "%{http_code}\n" "SITE/wp-content/ai1wm-backups/FILE.wpress"
# 200 or 206 = downloadable (critical). 403/404 = OK.
```

### Fix

- Move backups **outside** `public_html`, or download them and delete them from the server.
- Block backup folders and extensions in `.htaccess`:

```apache
RewriteRule ^wp-content/ai1wm-backups/ - [F,L]
<FilesMatch "\.(?i:wpress|sql|bak|old|orig|swp|dist|env|ini|log)$">
Deny from all
</FilesMatch>
```

- If a backup was public for a long time, treat the database as leaked:
  - change all admin passwords
  - review the user list
  - consider notifying customers, depending on local law

---

## 3. Admin username — High

If the username is an email, `admin`, the site name, or the same as the public slug, it's easy to guess or find.

### Test
- `wp user list --role=administrator --fields=ID,user_login,user_email,user_nicename` (WP-CLI)
- Or *Users* in wp-admin: compare each username with the email and the public slug.

### Fix
- Create a new admin with a non-obvious username, log in with it, then delete the old account and give its content to the new one.
- Strong unique password plus **2FA** (e.g. Wordfence Login Security, WP 2FA).
- Hide the login URL (e.g. WPS Hide Login) and limit login attempts.
- Show the same error for "unknown user" and "wrong password" (`authenticate` filter), so usernames can't be probed.

---

## 4. Checkout / form spam and fake orders — High

This matters most for cash-on-delivery stores and custom checkout code.

### Test
- Find public form and order handlers: `grep -rn "wp_ajax_nopriv_" wp-content/plugins/<custom-plugin>`
- Check whether each handler has a rate limit, a bot trap and input validation. A nonce alone is not protection, because it's printed on public pages.
- In WooCommerce **Orders**: many orders from the same IP or phone number means spam. WooCommerce saves the customer IP on each order.

### Fix
- Rate limit: e.g. max **3 orders/hour and 8/day per IP**, **3/day per phone**. Count only orders actually created, not failed attempts.
- Validate the phone format for the store's country, and reject obvious fakes (`0611111111`, `0612345678`). Allow international numbers if the store serves customers abroad.
- Add a hidden honeypot field: bots fill it, humans never see it.
- Reject links (`http`, `www.`) in name, address and notes fields.
- Give the admin tools to block an IP or phone number from the order screen, and a table of the IPs and phones with the most orders.
- Auto-ban scanners that probe `/.env`, `/.git`, `wp-config.php.bak`, `?author=` or REST users, but **only for a short time (1–2 days)**. Mobile carriers share one IP between many customers (CGNAT), so long auto-bans can block real buyers. Manual bans can be permanent.
- Read the visitor IP the same way WooCommerce does (`X-Real-IP` → first `X-Forwarded-For` → `REMOTE_ADDR`) so blocks match the IP saved on orders. Check that orders show real customer IPs, not the CDN's.

---

## 5. Info leaks through public files — Medium

### Test
```bash
for p in readme.html license.txt wp-config-sample.php .htaccess.bk default.php \
         wp-content/debug.log wp-content/plugins/woocommerce/readme.txt .git/config .env; do
  echo "$p -> $(curl -s -o /dev/null -w '%{http_code}' "SITE/$p")"
done
```
Anything returning **200** should be blocked, except `wp-content/`, whose `index.php` is just "Silence is golden".

### Fix
```apache
<IfModule mod_autoindex.c>
Options -Indexes
</IfModule>
<FilesMatch "^(wp-config\.php|wp-config-sample\.php|readme\.html|license\.txt|default\.php|\.htaccess\.bk|error_log|php_errorlog|debug\.log|readme\.txt|README\.txt|README\.md|changelog\.txt|CHANGELOG\.md|changelog\.md)$">
Deny from all
</FilesMatch>
RewriteRule (^|/)\.(git|svn|hg|env|vscode|idea|DS_Store|private)(/|$|\.) - [F,L]
```
Also remove the WordPress version meta tag: `remove_action('wp_head','wp_generator')`.

---

## 6. Security headers — Medium

### Test
```bash
curl -sI SITE/ | grep -iE "x-frame|x-content-type|referrer-policy|strict-transport|x-powered-by"
```
A missing header, or `x-powered-by: PHP/x.y` being present, means it needs fixing.

### Fix (`.htaccess`)
```apache
<IfModule mod_headers.c>
Header always set X-Content-Type-Options "nosniff"
Header always set X-Frame-Options "SAMEORIGIN"
Header always set Referrer-Policy "strict-origin-when-cross-origin"
Header always set Strict-Transport-Security "max-age=31536000"
Header always unset X-Powered-By
Header unset X-Powered-By
</IfModule>
```

---

## 7. XML-RPC — Medium

### Test
```bash
curl -s -d '<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName></methodCall>' SITE/xmlrpc.php | head
```
A long list of methods means it's enabled.

### Fix
- `add_filter('xmlrpc_enabled','__return_false');` blocks all logins through XML-RPC, including `system.multicall` brute force.
- Remove `pingback.ping` and `pingback.extensions.getPingbacks` (DDoS reflection), and the `X-Pingback` header.
- Only block `xmlrpc.php` completely in `.htaccess` if Jetpack and the WooCommerce mobile app are **not** used.

---

## 8. File editor in wp-admin — Medium

**Test:** *Appearance → Theme File Editor* exists.
**Fix:** `define('DISALLOW_FILE_EDIT', true);` in `wp-config.php` or an mu-plugin.

---

## 9. PHP execution in uploads — Medium

### Test
- `find wp-content/uploads -iname "*.php*" -o -iname "*.phtml" -o -iname "*.phar"` should find nothing.
- Check whether `wp-content/uploads/.htaccess` exists.

### Fix (`wp-content/uploads/.htaccess`)
```apache
<FilesMatch "\.(?i:php[0-9]?|phtml|phar|pht|phps|cgi|pl|py|sh|asp|aspx|jsp|shtml)$">
Deny from all
</FilesMatch>
```
Afterwards, check that images still load.

---

## 10. Exposed REST / AI / MCP endpoints — Medium

AI and automation plugins add many REST routes, such as `mcp/v1`, `mwai/v1` (AI Engine), Elementor MCP, WooCommerce MCP and host AI assistants.

### Test
```bash
curl -s SITE/wp-json/ | python -c "import sys,json; print('\n'.join(json.load(sys.stdin)['namespaces']))"
```
- **AI Engine:** versions below **3.1.4** leaked an MCP bearer token in the REST index, which allowed a full admin takeover. Check the version, and look for routes that contain a long random token.
- Any custom namespace: sensitive routes must return 401/403 when you're not logged in.
- In the code: `grep -rn "register_rest_route" wp-content/plugins`, then review every `permission_callback` set to `__return_true` that returns personal data. Check `wp_ajax_nopriv_` handlers the same way.
- Pay special attention to plugins that store visitor data, such as cart abandonment, form builders, CRMs and wishlists.

### Fix
- Update AI and MCP plugins.
- Turn off MCP and "No-Auth URL" features you don't use.
- Remove AI plugins the site doesn't need.

---

## 11. Malware, backdoors, nulled plugins — Critical if found

Compare every file with the official copy.

### With WP-CLI (when SSH is available)
```bash
wp core verify-checksums
wp plugin verify-checksums --all
```

### Without SSH (FTP only)
1. Download all code over FTP (skip images and videos).
2. Core: `https://api.wordpress.org/core/checksums/1.0/?version=<ver>&locale=<locale>` gives an MD5 for every file. Look for **modified** files and **extra** files in `wp-admin/` and `wp-includes/`.
3. Plugins from wordpress.org: `https://downloads.wordpress.org/plugin-checksums/<slug>/<version>.json`. **Extra PHP files** inside a plugin are a red flag.
4. Themes: download `https://downloads.wordpress.org/theme/<slug>.<version>.zip` and compare.

### Premium plugins (no checksums available)
- Best option: delete them and reinstall fresh copies from the vendor account. That proves they are genuine and not nulled.
- Otherwise, search the code for:
  - `eval(`, `assert($`, `base64_decode`, `gzinflate`, `str_rot13`, `create_function`, `preg_replace(.../e`
  - `$_(GET|POST|COOKIE|REQUEST)` passed to a callable
  - `file_put_contents(` writing `.php` files
  - `wp_create_user` or `set_role('administrator')`
  - filters that hide users or plugins (`pre_user_query`, `all_plugins`)
  - remote code downloaded and then executed
- Also check:
  - `wp-content/mu-plugins/`
  - drop-ins (`object-cache.php`, `advanced-cache.php`, `db.php`)
  - stored code snippets (e.g. `wp-content/wpcode/`, Code Snippets)
  - `.htaccess` files in every folder

---

## 12. Unused / duplicate plugins and themes — Low

### Test
- Inactive themes, e.g. default Twenty-X themes nobody uses.
- Several plugins doing the same job (e.g. two variation-swatches plugins).
- Leftovers: migration plugins after a move, duplicate-page tools, page builders that are no longer used.

### Fix
Delete them. Deactivating is not enough: the files of an inactive plugin can still be attacked directly.

---

## 13. Known vulnerabilities — check at every audit

List each `plugin slug + installed version`, then search:
- Wordfence Intelligence — https://www.wordfence.com/threat-intel/vulnerabilities/
- Patchstack — https://patchstack.com/database/
- WPScan — https://wpscan.com/plugins

Only versions **at or below the last affected version** matter. Turn on auto-updates for minor and security releases.

---

## 14. Login and account hardening

- [ ] Hidden login URL: `/wp-login.php` and `/wp-admin` should return 404 for visitors.
- [ ] Login attempts limited (Limit Login Attempts Reloaded, Wordfence, etc.).
- [ ] 2FA for every administrator and shop manager.
- [ ] Admin list reviewed, with no unknown administrators (`wp user list --role=administrator`).
- [ ] `default_role` is `subscriber` or `customer`, **never** `administrator` or `editor`. Changing it is a classic takeover trick.
- [ ] `users_can_register` is off unless needed. WooCommerce has its own registration setting.
- [ ] Unused Application Passwords revoked (*Users → Profile*).

---

## 15. Hosting and credentials hygiene

- [ ] Never send FTP or hosting-panel passwords in chat or email. **Rotate them after every audit.**
- [ ] Use SFTP when the host supports it.
- [ ] `wp-config.php`: unique salts, `WP_DEBUG` false, no `debug.log` reachable from the web.
- [ ] Host folders such as `.private/`, `.api_token` and `.wp-cli` are outside `public_html`, or access to them is denied.
- [ ] Error logs and mail logs reviewed for odd outgoing emails (spam sent from the server) and repeated failed logins.
- [ ] Backups stored off-site: never on the same server, never inside `public_html`.

---

## Lessons learned (avoid these mistakes)

1. **Testing can ban your own IP.** Hitting enumeration URLs a few times from your PC can trigger a security plugin's auto-ban. Allowlist your IP **before** testing.
2. **Caches hide the truth.** Test with a cache-buster (`?x=random`), and purge the page cache (LiteSpeed, WP Rocket, etc.) and the CDN after changes.
3. **Host-specific plugins can crash on a local copy** (e.g. Hostinger plugins). Disable them only for local test requests.
4. **Test validation with real-looking data.** A rule rejecting "sequential" phone numbers can also reject the example shown in your own error message.
5. **Deploy one change at a time.** Check the homepage, a category, the cart, an image and `/wp-json/` before and after each change, and keep the original files for an instant rollback.
6. **Page-builder text lives in the database** (Elementor stores it in `_elementor_data` post meta), not in theme files. Edit it in the builder, or with a script that keeps a backup and clears the builder and page caches.

---

## Hardening kit to deploy

| File | Purpose |
|------|---------|
| `wp-content/mu-plugins/<site>-security.php` | Blocks enumeration and masks names; IP and phone blocklists; order rate limits; short auto-bans; admin page with block buttons; XML-RPC logins off; file editor off; generic login errors |
| `wp-content/<site>-security-allow.php` | Owner IP allowlist. Start it with `<?php exit; ?>` so it can't be read from the web |
| Root `.htaccess` block `# BEGIN/END <Site> Security` | File blocking, enumeration blocking, backup-folder blocking, security headers |
| `wp-content/uploads/.htaccess` | No script execution in uploads |

**Emergency off-switch:** rename the mu-plugin over FTP, or delete the `.htaccess` block.

---

## Quick 60-second scan

```bash
SITE="https://example.com"
for p in "/?author=1" "/wp-json/wp/v2/users" "/wp-json/wp/v2/users/1" "/?rest_route=/wp/v2/users" \
         "/author-sitemap.xml" "/wp-sitemap-users-1.xml" "/readme.html" "/license.txt" \
         "/wp-config-sample.php" "/.env" "/.git/config" "/wp-content/debug.log" \
         "/wp-content/ai1wm-backups/" "/wp-content/uploads/" "/xmlrpc.php" "/wp-login.php"; do
  printf "%-32s %s\n" "$p" "$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' "$SITE$p")"
done
curl -sI "$SITE/" | grep -iE "x-frame|x-content-type|referrer-policy|strict-transport|x-powered-by"
curl -s "$SITE/wp-json/oembed/1.0/embed?url=$SITE/" | grep -o '"author_name":"[^"]*"'
```

**Good result:**
- 403 or 404 everywhere, and no redirect to `/author/...`
- `xmlrpc.php` returns 405 (with logins disabled)
- `/wp-login.php` returns 404 when the login URL is hidden
- all 4 security headers present, and no `x-powered-by`
- no `author_name` in the oEmbed output
