# Access modes: local, FTP/FTPS/SFTP, SSH + WP-CLI, database

How to get the files and the database for each situation, and how to handle credentials.

## Contents
- [Credential rules](#credential-rules)
- [Local install (Laragon, XAMPP, LocalWP, Docker, wp-env)](#local-install)
- [Production over FTP / FTPS / SFTP](#production-over-ftp)
- [Production with SSH and WP-CLI](#production-with-ssh-and-wp-cli)
- [Database access options](#database-access-options)
- [Host-specific notes](#host-specific-notes)

---

## Credential rules
- Ask the user to put credentials in a file **outside the project** (e.g. `C:/Users/<them>/.wp-audit/<site>.ini`), not in the chat. If they paste a password anyway, use it, but say once that they should **rotate it after the audit** (checklist 15).
- Don't `cat`/`Read` the credentials file: scripts read it themselves. Never echo passwords into commands, reports, or memory.
- Prefer a **separate, temporary FTP account** limited to the site folder (most panels allow this) and delete it after the audit.
- Prefer SFTP, then explicit FTPS. Plain FTP sends the password in clear text: `ftp_pull.py` refuses it unless `--allow-plain`, and records a finding.

Credentials file format:
```ini
[server]
protocol = sftp            ; sftp | ftps | ftp
host = ftp.example.com
port = 22
user = audit@example.com
password = ...
remote_root = /public_html ; or /domains/example.com/public_html, /htdocs, /www
; key_file = C:/Users/me/.ssh/id_rsa   (SFTP with key)
```

## Local install
Typical paths: Laragon `C:/laragon/www/<site>`, XAMPP `C:/xampp/htdocs/<site>`, LocalWP `~/Local Sites/<site>/app/public`, wp-env/Docker: the mounted folder.
- Files: scan in place with `local_scan.py <path>`; no copy needed (it only reads).
- DB: `php scripts/wp_db_audit.php --path=<path>` (parses wp-config, connects with mysqli). The DB server must be running.
- HTTP: `remote_scan.py http://<site>.test --insecure --delay 0.05` works against the local vhost; production-only items (HTTPS, headers set by the host/CDN, backups that only exist on the server) must still be checked on production.
- A local copy can differ from production (different plugins, cached files, missing uploads). Say which environment each finding came from.
- Some local findings are expected and should be labeled "local only" rather than raised: `WP_DEBUG` on, empty DB password, `root` DB user, dynamic `WP_HOME` from `HTTP_HOST`. Flag them as "make sure this never reaches production".

## Production over FTP
1. Allowlist the auditor's IP in the security plugin first (checklist "Lessons learned" #1).
2. List + download code (read-only):
   ```bash
   python scripts/ftp_pull.py --creds C:/Users/me/.wp-audit/site.ini --dest audit/mirror --out audit/findings/ftp.json
   ```
   - Big sites: `--only wp-content/plugins --only wp-content/themes --only wp-content/mu-plugins` first, then core.
   - `--list-only` writes only `manifest.json` (every file with size, mtime, permissions): enough for backups, PHP-in-uploads and permissions checks.
   - Media and archives are never downloaded but are in the manifest.
3. Scan the mirror with the manifest:
   ```bash
   python scripts/local_scan.py audit/mirror --manifest audit/manifest.json --domain example.com --out audit/findings/local.json
   ```
   File mtimes in the mirror are download times; the real server mtimes are in the manifest (the scan uses those for "recent changes").
4. Treat the mirror as hostile code: don't run it, don't open it in a PHP server, keep it out of git repos, delete it when the audit ends (it contains `wp-config.php` with the DB password).

## Production with SSH and WP-CLI
If the host gives SSH (many do: SiteGround, Kinsta, WP Engine, Hostinger Business+, cPanel with shell), WP-CLI is the best source of truth:
```bash
wp core version --extra
wp core verify-checksums
wp plugin verify-checksums --all
wp plugin list --fields=name,status,version,update_version,auto_update
wp theme list --fields=name,status,version,update_version
wp user list --role=administrator --fields=ID,user_login,user_email,user_nicename,user_registered
wp option get default_role ; wp option get users_can_register
wp cron event list --fields=hook,next_run_relative,recurrence
wp db query "SELECT option_name FROM $(wp db prefix)options WHERE option_value LIKE '%<script%' LIMIT 30"
find . -path ./wp-content/cache -prune -o -name "*.php" -mtime -30 -print | head -100
find wp-content/uploads -iname "*.php*" -o -iname "*.phtml" -o -iname "*.phar"
```
You can also `rsync`/`scp` the code down and run `local_scan.py` on it. Ask before running anything that writes (`wp plugin update`, `wp core download --force`).

## Database access options
In order of preference:
1. **Local**: `php scripts/wp_db_audit.php --path=<wp root>`.
2. **SSH**: WP-CLI commands above, or run `wp_db_audit.php` on the server (upload outside public_html, run with `php`, delete after).
3. **Hosting panel phpMyAdmin**: run `scripts/db-audit.sql` (SELECT-only; replace `wp_` with the real prefix) and paste results back.
4. **Dump**: export the DB from the panel, import into local MySQL (Laragon) in a throwaway database, then `php scripts/wp_db_audit.php --path=audit/mirror --db-name=audit_copy --db-user=root --db-host=127.0.0.1`. Delete the copy afterwards: it holds customer data.
5. **Last resort, needs explicit consent**: upload a one-time audit script to the web root. Don't do this unless the user asks and understands it is a write to production; give it a random name, protect it with a secret key, delete it immediately after.

## Host-specific notes
- **Hostinger**: `public_html` under `/domains/<domain>/public_html` on some plans; host plugins (`hostinger`, `hostinger-ai-assistant`, `hostinger-easy-onboarding`, `hostinger-reach`) add REST routes; they can crash on local copies (Lessons learned #3). LiteSpeed server: `.htaccess` applies.
- **cPanel hosts**: `public_html`; `.user.ini` may set `auto_prepend_file` for Wordfence; error logs named `error_log` in each folder.
- **Plesk**: `httpdocs`. **DirectAdmin**: `domains/<domain>/public_html`.
- **nginx-only hosts** (Kinsta, WP Engine, some VPS): `.htaccess` is ignored; use `assets/nginx-wordpress-security.conf` via the host's support/config, and rely on the mu-plugin for PHP-level rules.
- **Cloudflare in front**: purge its cache after changes; set `SSEC_IP_SOURCE` to `cloudflare` so blocks and order IPs use the real visitor IP; make sure the origin isn't reachable directly (otherwise `CF-Connecting-IP` can be spoofed).
