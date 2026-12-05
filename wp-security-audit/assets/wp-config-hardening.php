<?php
/*
 * Lines to add to wp-config.php, ABOVE "That's all, stop editing!".
 * Review each line; don't paste blindly. Keep a copy of the original wp-config.php.
 */

/* Errors: never shown to visitors, logged outside the web root */
define('WP_DEBUG', false);
define('WP_DEBUG_DISPLAY', false);
@ini_set('display_errors', 0);
// If you need a log in production, put it OUTSIDE public_html:
// define('WP_DEBUG', true);
// define('WP_DEBUG_LOG', dirname(__DIR__) . '/logs/wp-debug.log');

/* No code editing from wp-admin (a stolen admin session can't drop a backdoor) */
define('DISALLOW_FILE_EDIT', true);
// Stricter: no plugin/theme installs or updates from wp-admin at all (only if you deploy by SFTP/CI):
// define('DISALLOW_FILE_MODS', true);

/* HTTPS for the dashboard and the canonical URL (hard-coded, never from $_SERVER['HTTP_HOST']) */
define('FORCE_SSL_ADMIN', true);
// define('WP_HOME', 'https://example.com');
// define('WP_SITEURL', 'https://example.com');

/* Security updates install automatically */
define('WP_AUTO_UPDATE_CORE', 'minor');

/* Hardening-kit switches (assets/mu-plugin/site-security.php) - examples */
// define('SSEC_IP_SOURCE', 'cloudflare');          // behind Cloudflare
// define('SSEC_WC_PHONE_REGEX', '/^(?:\+212|0)[5-7]\d{8}$/');  // Morocco mobile/landline
// define('SSEC_HSTS', true);

/* Salts: replace ALL EIGHT with fresh values from https://api.wordpress.org/secret-key/1.1/salt/
   (logs everybody out - do it after a suspected compromise or a leaked backup) */

/* Optional: real cron instead of visitor-triggered wp-cron.php (set a server cron hitting wp-cron.php every 5 min) */
// define('DISABLE_WP_CRON', true);

/* Optional: limit post revisions, empty trash sooner */
// define('WP_POST_REVISIONS', 10);
