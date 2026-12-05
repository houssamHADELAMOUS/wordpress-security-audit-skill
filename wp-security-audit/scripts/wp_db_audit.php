<?php
/**
 * Read-only WordPress database audit.
 *
 * It does NOT load WordPress and does NOT include wp-config.php: the config is
 * parsed as text, so code from a possibly compromised site never runs. Only
 * SELECT queries are sent.
 *
 * Usage (PHP CLI with mysqli):
 *   php wp_db_audit.php --path=C:/laragon/www/site --out=audit/findings/db.json
 *   php wp_db_audit.php --path=./mirror --db-host=127.0.0.1 --db-name=x --db-user=y --db-pass-env=WPA_DB_PASS
 *     (e.g. a production dump imported into a local MySQL)
 *
 * Options:
 *   --path=DIR         WordPress root (holds wp-config.php or its parent does)
 *   --out=FILE         findings JSON
 *   --db-host/--db-name/--db-user/--prefix   override values from wp-config
 *   --db-pass-env=VAR  read the DB password from this environment variable
 *   --days=N           "recent" window for new admins (default 60)
 */

if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
if (!function_exists('mysqli_connect')) { fwrite(STDERR, "mysqli extension missing\n"); exit(2); }
mysqli_report(MYSQLI_REPORT_OFF);

$opt = getopt('', ['path:', 'out:', 'db-host:', 'db-name:', 'db-user:', 'db-pass-env:', 'prefix:', 'days:']);
$path = isset($opt['path']) ? rtrim($opt['path'], '/\\') : '.';
$days = isset($opt['days']) ? (int) $opt['days'] : 60;

// --------------------------------------------------------------------------
// Parse wp-config.php as text
// --------------------------------------------------------------------------
$cfg_file = null;
foreach ([$path . '/wp-config.php', dirname($path) . '/wp-config.php'] as $c) {
    if (is_file($c)) { $cfg_file = $c; break; }
}
$cfg = ['DB_HOST' => 'localhost', 'DB_NAME' => '', 'DB_USER' => '', 'DB_PASSWORD' => '', 'prefix' => 'wp_'];
if ($cfg_file) {
    $src = file_get_contents($cfg_file);
    foreach (['DB_HOST', 'DB_NAME', 'DB_USER', 'DB_PASSWORD'] as $k) {
        if (preg_match('/define\s*\(\s*[\'"]' . $k . '[\'"]\s*,\s*([\'"])(.*?)\1\s*\)/s', $src, $m)) {
            $cfg[$k] = stripcslashes($m[2]);
        }
    }
    if (preg_match('/\$table_prefix\s*=\s*[\'"]([^\'"]*)[\'"]/', $src, $m)) { $cfg['prefix'] = $m[1]; }
}
if (isset($opt['db-host'])) $cfg['DB_HOST'] = $opt['db-host'];
if (isset($opt['db-name'])) $cfg['DB_NAME'] = $opt['db-name'];
if (isset($opt['db-user'])) $cfg['DB_USER'] = $opt['db-user'];
if (isset($opt['prefix']))  $cfg['prefix']  = $opt['prefix'];
if (isset($opt['db-pass-env'])) $cfg['DB_PASSWORD'] = (string) getenv($opt['db-pass-env']);
if ($cfg['DB_NAME'] === '') { fwrite(STDERR, "No DB_NAME (wp-config.php not found or unparseable). Use --db-name etc.\n"); exit(2); }

$host = $cfg['DB_HOST']; $port = null; $socket = null;
if (strpos($host, ':') !== false) {
    list($h, $p) = explode(':', $host, 2);
    if (is_numeric($p)) { $host = $h; $port = (int) $p; } else { $host = $h; $socket = $p; }
}
$db = @mysqli_connect($host, $cfg['DB_USER'], $cfg['DB_PASSWORD'], $cfg['DB_NAME'], $port ?: 3306, $socket);
if (!$db) { fwrite(STDERR, "DB connection failed: " . mysqli_connect_error() . "\n"); exit(3); }
mysqli_set_charset($db, 'utf8mb4');
$P = preg_replace('/[^A-Za-z0-9_]/', '', $cfg['prefix']);

// --------------------------------------------------------------------------
$findings = []; $passed = []; $inv = ['db_name' => $cfg['DB_NAME'], 'prefix' => $P]; $notes = [];
function add(&$f, $id, $check, $sev, $title, $evidence = '', $fix = '', $conf = 'high') {
    $f[] = ['id' => $id, 'check' => (string) $check, 'severity' => $sev, 'title' => $title, 'evidence' => mb_substr((string) $evidence, 0, 1500),
            'fix' => $fix, 'confidence' => $conf, 'tool' => 'wp_db_audit'];
}
function q($db, $sql) {
    $r = mysqli_query($db, $sql);
    if (!$r) return [];
    $rows = [];
    while ($row = mysqli_fetch_assoc($r)) $rows[] = $row;
    return $rows;
}
function opt($db, $P, $name) {
    $n = mysqli_real_escape_string($db, $name);
    $r = q($db, "SELECT option_value FROM {$P}options WHERE option_name='$n' LIMIT 1");
    return $r ? $r[0]['option_value'] : null;
}
function table_exists($db, $t) {
    $t = mysqli_real_escape_string($db, $t);
    return (bool) q($db, "SHOW TABLES LIKE '$t'");
}
function clip($s, $n = 160) { $s = preg_replace('/\s+/', ' ', (string) $s); return mb_strlen($s) > $n ? mb_substr($s, 0, $n) . '...' : $s; }

if (!table_exists($db, $P . 'options')) { fwrite(STDERR, "Table {$P}options not found: wrong prefix?\n"); exit(4); }

// --------------------------------------------------------------------------
// Site settings
// --------------------------------------------------------------------------
$siteurl = opt($db, $P, 'siteurl'); $home = opt($db, $P, 'home');
$inv['siteurl'] = $siteurl; $inv['home'] = $home;
if ($siteurl && stripos($siteurl, 'https://') !== 0 && !preg_match('/(localhost|\.test|\.local|127\.0\.0\.1)/', $siteurl)) {
    add($findings, 'db-siteurl-http', 'X3', 'medium', 'siteurl is not https', "siteurl=$siteurl", 'Switch siteurl/home to https after installing a certificate.');
}
foreach (['siteurl' => $siteurl, 'home' => $home] as $k => $v) {
    if ($v && preg_match('/<|script|%3c|javascript:/i', $v)) {
        add($findings, "db-$k-injected", '11', 'critical', "$k option contains script/HTML (site hijack)", "$k=" . clip($v), 'Restore the real URL; then investigate how it was changed (admin compromise, vulnerable plugin).');
    }
}
$reg = opt($db, $P, 'users_can_register'); $role = opt($db, $P, 'default_role');
$inv['users_can_register'] = $reg; $inv['default_role'] = $role;
if (in_array($role, ['administrator', 'editor', 'shop_manager', 'author'], true)) {
    add($findings, 'db-default-role', '14', 'critical', "default_role is '$role' (anyone who registers gets it)", "default_role=$role users_can_register=$reg",
        "Set Settings -> General -> New User Default Role to Subscriber/Customer. This is a classic takeover trick: check who changed it.");
} else {
    $passed[] = ['check' => '14', 'title' => "default_role is $role"];
}
if ($reg === '1') {
    add($findings, 'db-registration-open', '14', 'review', 'Anyone can register (users_can_register=1)', "default_role=$role", 'Turn it off unless the site needs open registration.');
}
$admin_email = opt($db, $P, 'admin_email');
$inv['admin_email_domain'] = $admin_email ? substr(strrchr($admin_email, '@'), 1) : null;

// --------------------------------------------------------------------------
// Administrators and privileged users
// --------------------------------------------------------------------------
$capkey = mysqli_real_escape_string($db, $P . 'capabilities');
$rows = q($db, "SELECT u.ID, u.user_login, u.user_email, u.user_nicename, u.display_name, u.user_registered, m.meta_value AS caps
                FROM {$P}users u JOIN {$P}usermeta m ON m.user_id=u.ID AND m.meta_key='$capkey'
                WHERE m.meta_value LIKE '%administrator%' OR m.meta_value LIKE '%shop_manager%' OR m.meta_value LIKE '%editor%'
                ORDER BY u.ID");
$admins = []; $privileged = [];
$blogname = strtolower((string) opt($db, $P, 'blogname'));
$host_word = $home ? strtolower(preg_replace('/^www\./', '', parse_url($home, PHP_URL_HOST) ?: '')) : '';
$host_word = explode('.', $host_word)[0];
foreach ($rows as $r) {
    $caps = @unserialize($r['caps'], ['allowed_classes' => false]);
    $roles = is_array($caps) ? array_keys(array_filter($caps)) : [];
    $r['roles'] = implode(',', $roles);
    unset($r['caps']);
    if (in_array('administrator', $roles, true)) $admins[] = $r; else $privileged[] = $r;
}
// users whose caps were edited to admin with a mismatched prefix (multi-prefix trick)
$odd = q($db, "SELECT user_id, meta_key FROM {$P}usermeta WHERE meta_key LIKE '%capabilities' AND meta_key<>'$capkey' AND meta_value LIKE '%administrator%' LIMIT 20");
if ($odd) {
    add($findings, 'db-odd-capability-keys', '11', 'review', 'Administrator capabilities stored under another table prefix', json_encode($odd),
        'Normal after a prefix change or on multisite; otherwise suspicious. Remove stale keys.', 'medium');
}
$inv['admins'] = array_map(function ($a) { return ['ID' => $a['ID'], 'login' => $a['user_login'], 'registered' => $a['user_registered']]; }, $admins);
$inv['admin_count'] = count($admins);
$weak_names = ['admin', 'administrator', 'root', 'test', 'demo', 'user', 'webmaster', 'support', 'wpadmin', 'manager'];
$recent_cut = date('Y-m-d H:i:s', time() - $days * 86400);
$admin_lines = [];
foreach ($admins as $a) {
    $login = strtolower($a['user_login']);
    $problems = [];
    if (filter_var($a['user_login'], FILTER_VALIDATE_EMAIL)) $problems[] = 'login is an email';
    if (in_array($login, $weak_names, true)) $problems[] = 'common login name';
    if ($blogname && ($login === $blogname || ($host_word && $login === $host_word))) $problems[] = 'login = site name';
    if (strtolower($a['user_nicename']) === $login || strtolower($a['user_nicename']) === sanitize_title_like($login)) $problems[] = 'public slug = login';
    if (strtolower($a['display_name']) === $login) $problems[] = 'display name = login';
    if ($a['user_registered'] > $recent_cut) $problems[] = "registered recently ({$a['user_registered']})";
    $admin_lines[] = "ID {$a['ID']} login={$a['user_login']} slug={$a['user_nicename']} email={$a['user_email']} registered={$a['user_registered']}" . ($problems ? '  <- ' . implode('; ', $problems) : '');
    if (array_intersect($problems, ['login is an email', 'common login name', 'login = site name', 'public slug = login'])) {
        add($findings, 'db-admin-weak-login-' . $a['ID'], '3', 'high', "Administrator login is easy to guess or public ({$a['user_login']})", implode('; ', $problems),
            'Create a new admin with a non-obvious login, move content to it, delete the old one. Set a nicename that differs from the login. Enable 2FA.');
    }
}
add($findings, 'db-admin-list', '14', count($admins) > 3 ? 'review' : 'info', count($admins) . ' administrator account(s): confirm every one is known',
    implode("\n", $admin_lines), 'Delete or downgrade unknown administrators; an unknown admin means the site is compromised.');
foreach ($admins as $a) {
    if ($a['user_registered'] > $recent_cut) {
        add($findings, 'db-admin-recent-' . $a['ID'], '11', 'high', "Administrator created in the last $days days: {$a['user_login']}", "registered {$a['user_registered']}, email {$a['user_email']}",
            'Confirm who created it. Unknown recent admins are the #1 sign of compromise.', 'medium');
    }
}
if ($privileged) {
    add($findings, 'db-privileged-users', '14', 'info', count($privileged) . ' editor/shop-manager account(s)', implode("\n", array_map(function ($p) {
        return "ID {$p['ID']} {$p['user_login']} roles={$p['roles']}"; }, array_slice($privileged, 0, 30))), 'Make sure each still needs that role and has 2FA.');
}
function sanitize_title_like($s) { return trim(preg_replace('/[^a-z0-9_\-]+/', '-', strtolower($s)), '-'); }

// application passwords
$ap = q($db, "SELECT m.user_id, u.user_login, m.meta_value FROM {$P}usermeta m JOIN {$P}users u ON u.ID=m.user_id WHERE m.meta_key='_application_passwords' AND m.meta_value<>'' AND m.meta_value<>'a:0:{}'");
if ($ap) {
    $lines = [];
    foreach ($ap as $row) {
        $list = @unserialize($row['meta_value'], ['allowed_classes' => false]);
        $n = is_array($list) ? count($list) : '?';
        $names = is_array($list) ? implode(', ', array_map(function ($x) { return ($x['name'] ?? '?') . ' (last used ' . (isset($x['last_used']) && $x['last_used'] ? date('Y-m-d', $x['last_used']) : 'never') . ')'; }, $list)) : '';
        $lines[] = "{$row['user_login']}: $n -> $names";
    }
    add($findings, 'db-application-passwords', '14', 'review', 'Application Passwords exist (they bypass 2FA and the login page)', implode("\n", $lines),
        'Revoke any not in active use (Users -> Profile -> Application Passwords). Disable the feature if unused (wp_is_application_passwords_available filter).');
}

// --------------------------------------------------------------------------
// Plugins / theme state
// --------------------------------------------------------------------------
$active = @unserialize((string) opt($db, $P, 'active_plugins'), ['allowed_classes' => false]);
$inv['active_plugins'] = is_array($active) ? array_values($active) : [];
$inv['template'] = opt($db, $P, 'template');
$inv['stylesheet'] = opt($db, $P, 'stylesheet');
$auto = @unserialize((string) opt($db, $P, 'auto_update_plugins'), ['allowed_classes' => false]);
$inv['auto_update_plugins'] = is_array($auto) ? array_values($auto) : [];
$sec = array_filter($inv['active_plugins'], function ($p) { return preg_match('#^(wordfence|better-wp-security|all-in-one-wp-security|sucuri-scanner|ninjafirewall|malcare|defender-security|solid-security|limit-login-attempts-reloaded|loginizer|wp-2fa|two-factor|wps-hide-login|wp-cerber)/#', $p); });
$inv['security_plugins_active'] = array_values($sec);
$tfa = array_filter($inv['active_plugins'], function ($p) { return preg_match('#^(wordfence|wp-2fa|two-factor|google-authenticator|miniorange-2-factor|better-wp-security|solid-security|wp-cerber|loginizer)/#', $p); });
if (!$tfa) {
    add($findings, 'db-no-2fa-plugin', '14', 'high', 'No 2FA-capable plugin is active', 'active plugins: ' . count($inv['active_plugins']),
        'Install Wordfence Login Security or WP 2FA and enforce 2FA for administrators and shop managers.', 'medium');
}
$ll = array_filter($inv['active_plugins'], function ($p) { return preg_match('#^(wordfence|limit-login-attempts-reloaded|loginizer|better-wp-security|solid-security|all-in-one-wp-security|wp-cerber|ninjafirewall)/#', $p); });
if (!$ll) {
    add($findings, 'db-no-login-limit', '14', 'medium', 'No login-attempt limiter is active', '', 'Install Limit Login Attempts Reloaded / Wordfence, or use assets/mu-plugin (simple limiter).', 'medium');
}
$recent_plugins = @unserialize((string) opt($db, $P, 'recently_activated'), ['allowed_classes' => false]);
if (is_array($recent_plugins) && $recent_plugins) {
    $inv['recently_deactivated'] = array_map(function ($k, $t) { return $k . ' @ ' . date('Y-m-d', (int) $t); }, array_keys($recent_plugins), $recent_plugins);
}

// --------------------------------------------------------------------------
// Injected content: options, posts, widgets
// --------------------------------------------------------------------------
$sus = "(option_value LIKE '%<script%' OR option_value LIKE '%eval(%' OR option_value LIKE '%base64_decode%' OR option_value LIKE '%String.fromCharCode%'
        OR option_value LIKE '%document.write(%' OR option_value LIKE '%atob(%' OR option_value LIKE '%<iframe%' OR option_value LIKE '%gzinflate%')";
$opts = q($db, "SELECT option_name, LENGTH(option_value) len, LEFT(option_value, 400) sample FROM {$P}options
                WHERE $sus AND option_name NOT LIKE '\_transient%' AND option_name NOT LIKE '\_site\_transient%' ORDER BY len DESC LIMIT 40");
if ($opts) {
    $known = '/^(widget_custom_html|widget_text|elementor|_elementor|wpcode|ihaf_|insert_headers|theme_mods_|astra|wp_rocket|litespeed|wpforms|rank_math|wpseo|ai1wm|jetpack|woocommerce_|siteground|hfe_|ast-|code_snippets|sbi_|cff_|mc4wp|google)/i';
    $lines = []; $unknown = 0;
    foreach ($opts as $o) {
        $isk = preg_match($known, $o['option_name']);
        if (!$isk) $unknown++;
        $lines[] = ($isk ? '' : '[?] ') . "{$o['option_name']} ({$o['len']} bytes): " . clip($o['sample'], 140);
    }
    add($findings, 'db-options-scripts', '11', $unknown ? 'high' : 'review', count($opts) . " option(s) contain script/eval code ($unknown from unknown sources)", implode("\n", $lines),
        'Header/footer script plugins and builders store scripts legitimately. For [?] rows, find the owner; injected scripts here are a common redirect/skimmer hack.', 'medium');
}
$posts = q($db, "SELECT ID, post_type, post_status, post_title, post_modified FROM {$P}posts
                 WHERE post_status IN ('publish','private','draft','future') AND post_type NOT IN ('revision','customize_changeset','oembed_cache','wp_global_styles')
                 AND (post_content LIKE '%<script%' OR post_content LIKE '%eval(%' OR post_content LIKE '%String.fromCharCode%' OR post_content LIKE '%document.write(unescape%'
                      OR post_content REGEXP 'display: *none[^>]*>[^<]*<a ' OR post_content LIKE '%atob(%')
                 ORDER BY post_modified DESC LIMIT 40");
if ($posts) {
    add($findings, 'db-posts-scripts', '11', 'review', count($posts) . ' post(s)/page(s) contain scripts or hidden links', implode("\n", array_map(function ($p) {
        return "#{$p['ID']} {$p['post_type']}/{$p['post_status']} \"" . clip($p['post_title'], 60) . "\" modified {$p['post_modified']}"; }, $posts)),
        'Open each; embeds (forms, maps, pixels) are normal. Unknown external scripts/hidden spam links mean injection.', 'medium');
}
$spam = q($db, "SELECT COUNT(*) c FROM {$P}posts WHERE post_status='publish' AND (post_content REGEXP '(viagra|cialis|casino|slot gacor|replica watches|payday loan|porn)')");
if ($spam && (int) $spam[0]['c'] > 0) {
    add($findings, 'db-spam-content', '11', 'high', "{$spam[0]['c']} published post(s) contain pharma/casino spam keywords", '', 'Typical SEO-spam injection. Review and clean; check Search Console.', 'medium');
}
$recentPosts = q($db, "SELECT post_type, COUNT(*) c FROM {$P}posts WHERE post_date > '" . date('Y-m-d', time() - 30 * 86400) . "' AND post_status='publish' GROUP BY post_type ORDER BY c DESC LIMIT 10");
$inv['posts_published_last_30d'] = $recentPosts;

// Code snippet plugins (stored PHP)
if (table_exists($db, $P . 'snippets')) {
    $sn = q($db, "SELECT id, name, active, scope, LENGTH(code) len FROM {$P}snippets WHERE active=1");
    $danger = q($db, "SELECT id, name FROM {$P}snippets WHERE active=1 AND (code LIKE '%eval(%' OR code LIKE '%base64_decode%' OR code LIKE '%wp_create_user%' OR code LIKE '%\$_POST%' OR code LIKE '%\$_GET%' OR code LIKE '%file_put_contents%')");
    add($findings, 'db-code-snippets', '11', $danger ? 'high' : 'review', count($sn) . ' active Code Snippets (stored PHP that runs on every request)' . ($danger ? ', ' . count($danger) . ' with risky functions' : ''),
        implode("\n", array_map(function ($s) { return "#{$s['id']} {$s['name']} scope={$s['scope']} {$s['len']} bytes"; }, $sn)), 'Review each snippet; delete unknown ones.', 'medium');
}
$wpc = q($db, "SELECT ID, post_title, post_status FROM {$P}posts WHERE post_type='wpcode' AND post_status='publish' LIMIT 50");
if ($wpc) {
    add($findings, 'db-wpcode-snippets', '11', 'review', count($wpc) . ' active WPCode snippet(s)', implode("\n", array_map(function ($s) { return "#{$s['ID']} {$s['post_title']}"; }, $wpc)),
        'WPCode runs stored PHP/JS: confirm each snippet is yours (also check wp-content/wpcode/ cache files).', 'medium');
}

// --------------------------------------------------------------------------
// Cron
// --------------------------------------------------------------------------
$cron = @unserialize((string) opt($db, $P, 'cron'), ['allowed_classes' => false]);
if (is_array($cron)) {
    $hooks = [];
    foreach ($cron as $ts => $events) {
        if (!is_array($events)) continue;
        foreach ($events as $hook => $_) $hooks[$hook] = true;
    }
    $hooks = array_keys($hooks);
    $inv['cron_hooks'] = $hooks;
    $weird = array_filter($hooks, function ($h) {
        return preg_match('/^[a-z0-9]{12,}$/i', $h) && !preg_match('/[_\-]/', $h) || preg_match('/(eval|base64|shell|backdoor|wp_vcd|update_core_files)/i', $h);
    });
    if ($weird) {
        add($findings, 'db-cron-suspicious', '11', 'high', 'Suspicious cron hook names', implode(', ', $weird), 'Random-looking hooks often re-infect files. Find the code that handles them.', 'low');
    }
}

// --------------------------------------------------------------------------
// WooCommerce: order spam per IP / phone (checklist #4)
// --------------------------------------------------------------------------
$hpos = table_exists($db, $P . 'wc_orders');
$inv['woocommerce'] = $hpos || q($db, "SELECT 1 FROM {$P}posts WHERE post_type='shop_order' LIMIT 1");
if ($inv['woocommerce']) {
    $since = date('Y-m-d', time() - 90 * 86400);
    if ($hpos) {
        $ips = q($db, "SELECT ip_address ip, COUNT(*) c, MIN(date_created_gmt) first, MAX(date_created_gmt) last FROM {$P}wc_orders
                       WHERE type='shop_order' AND date_created_gmt > '$since' AND ip_address<>'' GROUP BY ip_address HAVING c >= 5 ORDER BY c DESC LIMIT 15");
        $phones = table_exists($db, $P . 'wc_order_addresses') ? q($db, "SELECT a.phone, COUNT(*) c FROM {$P}wc_order_addresses a JOIN {$P}wc_orders o ON o.id=a.order_id
                       WHERE a.address_type='billing' AND o.date_created_gmt > '$since' AND a.phone<>'' GROUP BY a.phone HAVING c >= 4 ORDER BY c DESC LIMIT 15") : [];
        $total = q($db, "SELECT status, COUNT(*) c FROM {$P}wc_orders WHERE type='shop_order' AND date_created_gmt > '$since' GROUP BY status");
    } else {
        $ips = q($db, "SELECT m.meta_value ip, COUNT(*) c, MIN(p.post_date) first, MAX(p.post_date) last FROM {$P}postmeta m JOIN {$P}posts p ON p.ID=m.post_id
                       WHERE m.meta_key='_customer_ip_address' AND p.post_type='shop_order' AND p.post_date > '$since' GROUP BY m.meta_value HAVING c >= 5 ORDER BY c DESC LIMIT 15");
        $phones = q($db, "SELECT m.meta_value phone, COUNT(*) c FROM {$P}postmeta m JOIN {$P}posts p ON p.ID=m.post_id
                       WHERE m.meta_key='_billing_phone' AND p.post_type='shop_order' AND p.post_date > '$since' AND m.meta_value<>'' GROUP BY m.meta_value HAVING c >= 4 ORDER BY c DESC LIMIT 15");
        $total = q($db, "SELECT post_status status, COUNT(*) c FROM {$P}posts WHERE post_type='shop_order' AND post_date > '$since' GROUP BY post_status");
    }
    $inv['orders_90d_by_status'] = $total;
    if ($ips) {
        add($findings, 'db-woo-orders-per-ip', '4', 'review', 'IP addresses with 5+ orders in 90 days', implode("\n", array_map(function ($r) { return "{$r['ip']}: {$r['c']} orders ({$r['first']} -> {$r['last']})"; }, $ips)),
            'Mobile carriers share IPs (CGNAT), so check the orders before blocking. Many failed/cancelled orders from one IP = spam or card testing.', 'medium');
        $cdn = array_filter($ips, function ($r) { return preg_match('/^(172\.(6[4-9]|7[01])\.|104\.(1[6-9]|2[0-9]|3[01])\.|141\.101\.|162\.158\.|108\.162\.|173\.245\.|10\.|127\.|192\.168\.)/', $r['ip']); });
        if ($cdn) {
            add($findings, 'db-woo-ip-is-proxy', '4', 'medium', 'Orders record CDN/proxy/private IPs instead of customer IPs', implode(', ', array_map(function ($r) { return $r['ip']; }, $cdn)),
                'Configure the real client IP (CF-Connecting-IP / X-Real-IP from your proxy only) so rate limits and blocks work.', 'medium');
        }
    }
    if ($phones) {
        add($findings, 'db-woo-orders-per-phone', '4', 'review', 'Phone numbers with 4+ orders in 90 days', implode("\n", array_map(function ($r) { return "{$r['phone']}: {$r['c']}"; }, $phones)),
            'Check for fake numbers (0611111111, 0612345678) and repeat spammers; block in the hardening mu-plugin.', 'medium');
    }
    $guest = opt($db, $P, 'woocommerce_enable_guest_checkout');
    $inv['woo_guest_checkout'] = $guest;
    $wcreg = opt($db, $P, 'woocommerce_enable_myaccount_registration');
    $inv['woo_myaccount_registration'] = $wcreg;
}

// --------------------------------------------------------------------------
// DB hygiene
// --------------------------------------------------------------------------
$sz = q($db, "SELECT ROUND(SUM(LENGTH(option_value))/1024) kb, COUNT(*) n FROM {$P}options WHERE autoload IN ('yes','on','auto-on','auto')");
$inv['autoload_kb'] = $sz ? (int) $sz[0]['kb'] : null;
$cnt = q($db, "SELECT COUNT(*) c FROM {$P}users");
$inv['user_count'] = $cnt ? (int) $cnt[0]['c'] : null;
$grants = q($db, "SHOW GRANTS FOR CURRENT_USER()");
$g = implode(' | ', array_map(function ($r) { return reset($r); }, $grants));
$inv['db_grants'] = clip($g, 400);
if (preg_match('/GRANT ALL PRIVILEGES ON \*\.\*|GRANT (SUPER|FILE)/i', $g)) {
    add($findings, 'db-user-too-powerful', '15', 'medium', 'Database user has global privileges (ALL on *.* / FILE / SUPER)', clip($g, 300),
        'Give the WordPress DB user rights on its own database only. FILE privilege lets SQL injection read/write server files.');
}

mysqli_close($db);

$order = ['critical' => 0, 'high' => 1, 'medium' => 2, 'low' => 3, 'info' => 4, 'review' => 5];
usort($findings, function ($a, $b) use ($order) { return $order[$a['severity']] <=> $order[$b['severity']]; });
$counts = array_fill_keys(array_keys($order), 0);
foreach ($findings as $fd) $counts[$fd['severity']]++;
$out = ['tool' => 'wp_db_audit', 'target' => $cfg['DB_NAME'] . '@' . $cfg['DB_HOST'] . ' prefix ' . $P, 'generated' => date('c'),
        'counts' => $counts, 'findings' => $findings, 'passed' => $passed, 'inventory' => $inv, 'notes' => $notes];
$json = json_encode($out, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
if (isset($opt['out'])) {
    @mkdir(dirname($opt['out']), 0777, true);
    file_put_contents($opt['out'], $json);
    fwrite(STDOUT, "JSON written to {$opt['out']}\n");
}
fwrite(STDOUT, "\n[wp_db_audit] {$out['target']}\n");
foreach ($counts as $k => $v) fwrite(STDOUT, "  $k=$v");
fwrite(STDOUT, "\n");
foreach ($findings as $fd) {
    if ($fd['severity'] === 'info') continue;
    fwrite(STDOUT, sprintf("  [%-8s] #%-4s %s\n", strtoupper($fd['severity']), $fd['check'], $fd['title']));
}
