# Code review: WordPress vulnerability patterns

For custom plugins, child themes, code snippets and premium plugins: code no CVE database covers.
`local_scan.py` gives **leads** (file:line). A lead is not a finding until you have traced it.

## Contents
- [How to triage a lead](#how-to-triage-a-lead)
- [The four questions for every entry point](#the-four-questions)
- [1. SQL injection](#1-sql-injection)
- [2. XSS](#2-xss)
- [3. CSRF and missing capability checks](#3-csrf-and-authorization)
- [4. File inclusion, path traversal, arbitrary file read/delete](#4-files)
- [5. Privilege escalation and auth bypass](#5-privilege-escalation-and-auth-bypass)
- [6. File upload](#6-file-upload)
- [7. PHP object injection](#7-object-injection)
- [8. SSRF and open redirect](#8-ssrf-and-open-redirect)
- [9. REST API routes](#9-rest-api-routes)
- [10. Data exposure](#10-data-exposure)
- [Useful greps](#useful-greps)

---

## How to triage a lead
1. Open the file at the line. Read the whole function.
2. **Source**: where does the value come from? `$_GET/$_POST/$_REQUEST/$_COOKIE/$_FILES`, `$request->get_param()`, shortcode `$atts`, block attributes, post meta written by lower roles, `$_SERVER['HTTP_*']`, data from external APIs.
3. **Path**: who can reach this code? Find the hook: `wp_ajax_nopriv_*` (anyone), `wp_ajax_*` (**any logged-in user**, including WooCommerce customers and subscribers), `admin_post_nopriv_*`, `init`/`template_redirect` (anyone), REST `permission_callback`, shortcode (any author/contributor can place it), `admin_menu` page (whatever capability was set).
4. **Guards**: capability check (`current_user_can`), nonce (`check_ajax_referer`, `wp_verify_nonce`), sanitization/validation, escaping, `$wpdb->prepare`.
5. **Sink**: the dangerous call (`$wpdb->query`, `echo`, `include`, `unlink`, `update_option`, ...).
6. Verdict: **confirmed** (reachable by a lower-privileged actor, no adequate guard), **not exploitable** (say why), or **needs runtime check** (say what to test on a local copy).

Note: `is_admin()` only says "this is an admin-area request". It is **true for every admin-ajax.php call**, including from visitors. It is never an authorization check.

## The four questions
For every AJAX action, REST route, `admin_post` handler, form handler on `init`, and shortcode:
1. Who can call it? (nopriv/public, any logged-in user, a role)
2. Does it check a **capability** that matches what it does?
3. Does it check a **nonce** if it changes state? (a nonce is CSRF protection, **not** authorization: nonces are printed on public pages)
4. Is every input validated, every query prepared, every output escaped?

---

## 1. SQL injection
```php
// VULNERABLE
$wpdb->get_results("SELECT * FROM {$wpdb->prefix}orders WHERE email = '" . $_GET['email'] . "'");
$wpdb->query("DELETE FROM $table WHERE id = $id");                // $id from request
$wpdb->prepare("SELECT * FROM t WHERE id = $id AND x = %s", $x);  // variable inside prepare
$wpdb->get_results("... ORDER BY " . $_GET['orderby']);            // prepare can't bind identifiers

// FIXED
$wpdb->get_results($wpdb->prepare("SELECT * FROM {$wpdb->prefix}orders WHERE email = %s", sanitize_email(wp_unslash($_GET['email']))));
$orderby = in_array($_GET['orderby'] ?? '', ['date', 'total'], true) ? $_GET['orderby'] : 'date';   // allowlist identifiers
// WP 6.2+: %i placeholder for identifiers
```
`esc_sql()` alone is weak (no quoting of numbers, `LIKE` needs `$wpdb->esc_like()`). `sanitize_text_field()` is **not** SQL escaping.

## 2. XSS
```php
// VULNERABLE
echo $_GET['s'];
echo '<input value="' . $value . '">';                 // attribute context
echo '<a href="' . $url . '">';                          // javascript: URLs
add_shortcode('box', fn($a) => '<div class="' . $a['class'] . '">');  // contributors can inject (stored XSS)
echo get_post_meta($id, 'note', true);                   // stored, if lower roles can write it

// FIXED: escape late, for the context
echo esc_html($text); echo esc_attr($value); echo esc_url($url); echo wp_kses_post($html);
wp_add_inline_script('h', 'var cfg = ' . wp_json_encode($data) . ';');
```
Also: SVG uploads (JavaScript inside), `innerHTML` in JS fed from REST/AJAX, unsafe `dangerouslySetInnerHTML` in custom blocks.

## 3. CSRF and authorization
```php
// VULNERABLE: any logged-in customer can change site options, and any site can make an admin's browser do it
add_action('wp_ajax_save_settings', function () {
    update_option('myplugin_settings', $_POST['settings']);
});

// FIXED
add_action('wp_ajax_save_settings', function () {
    check_ajax_referer('myplugin_save', 'nonce');
    if (!current_user_can('manage_options')) { wp_send_json_error(null, 403); }
    $clean = myplugin_sanitize_settings(wp_unslash($_POST['settings'] ?? []));
    update_option('myplugin_settings', $clean);
    wp_send_json_success();
});
```
Admin menu pages: the capability in `add_menu_page()` protects the page view, **not** the form handler; check again in the handler.

## 4. Files
```php
// LFI / RFI
include plugin_dir_path(__FILE__) . 'templates/' . $_GET['tpl'] . '.php';     // ../../wp-config
// Arbitrary file read
readfile(WP_CONTENT_DIR . '/exports/' . $_GET['file']);                     // ../../wp-config.php
// Arbitrary file delete (deleting wp-config.php -> reinstall -> takeover)
unlink(wp_upload_dir()['basedir'] . '/' . $_POST['path']);

// FIXED
$allowed = ['list' => 'list.php', 'grid' => 'grid.php'];
include __DIR__ . '/templates/' . ($allowed[$_GET['tpl'] ?? ''] ?? 'list.php');
$base = realpath(WP_CONTENT_DIR . '/exports');
$path = realpath($base . '/' . basename(wp_unslash($_GET['file'] ?? '')));
if (!$path || strpos($path, $base . DIRECTORY_SEPARATOR) !== 0) { wp_die('Invalid'); }
```

## 5. Privilege escalation and auth bypass
The highest-impact class in WordPress; many 2023-2026 critical CVEs are this.
```php
// Registration that trusts the role
wp_insert_user(['user_login' => $_POST['u'], 'user_pass' => $_POST['p'], 'role' => $_POST['role']]);
// Profile update that lets the user pick meta keys (writes wp_capabilities)
foreach ($_POST['meta'] as $k => $v) { update_user_meta(get_current_user_id(), $k, $v); }
// Arbitrary option update (set users_can_register=1 + default_role=administrator)
update_option($_POST['key'], $_POST['value']);
// "Magic login" / social login that trusts an id or email from the request
wp_set_auth_cookie((int) $_GET['uid']);
// Password reset with a predictable or loosely compared token
if ($_GET['token'] == get_user_meta($id, 'reset', true)) { ... }   // '0' == '' type juggling, empty meta
```
Fixes: hard-code roles; allowlist meta/option keys; check `current_user_can('edit_user', $id)`; only set auth cookies after verifying a credential; tokens from `wp_generate_password(32, false)` compared with `hash_equals()` and expired.

## 6. File upload
Checks for any upload handler:
- capability check + nonce
- `wp_check_filetype_and_ext()` / `wp_handle_upload()` with an explicit `mimes` allowlist (never trust `$_FILES['type']`, never check only the extension string with `strpos`)
- block double extensions (`shell.php.jpg`), `.phar`, `.phtml`, `.svg` (unless sanitized)
- store with a random name; `uploads/.htaccess` blocks execution (checklist 9)

## 7. Object injection
`unserialize()` / `maybe_unserialize()` on anything a user controls (cookies, request params, imported files, data from external APIs). With a gadget chain from any active plugin it becomes RCE or file deletion.
Fix: `json_decode()`, or `unserialize($s, ['allowed_classes' => false])`.

## 8. SSRF and open redirect
```php
wp_remote_get($_GET['url']);              // reaches 127.0.0.1, cloud metadata 169.254.169.254, internal admin panels
wp_redirect($_GET['redirect_to']);        // phishing via your domain
// FIXED
wp_safe_remote_get($url);                 // blocks private IPs; still allowlist hosts if possible
wp_safe_redirect(wp_validate_redirect($to, home_url()));
```

## 9. REST API routes
```php
register_rest_route('shop/v1', '/customers', [
    'methods' => 'GET',
    'callback' => 'shop_list_customers',
    'permission_callback' => '__return_true',      // public: is that intended?
]);
```
- No `permission_callback` → WordPress logs a `_doing_it_wrong` notice and the route is public.
- `__return_true` is fine for genuinely public data only. Anything returning emails, phones, addresses, orders, carts, form entries → `current_user_can(...)`.
- Validate args with `'args' => ['id' => ['validate_callback' => ..., 'sanitize_callback' => 'absint']]`.
- Test anonymously: `curl -s SITE/wp-json/shop/v1/customers` should be 401/403 (or run `remote_scan.py --probe-rest`).

## 10. Data exposure
- AJAX/REST handlers that return `get_users()`, orders, cart-abandonment records, form entries without a capability check.
- Debug output (`var_dump`, `print_r($_SERVER)`) left in templates.
- Export files written to `uploads/` with guessable names (`export.csv`).
- Logs with personal data in web-reachable folders (`wc-logs`, plugin `logs/`).

---

## Useful greps
Run from the plugin/theme folder (Git Bash). Each hit is a lead to trace, not a verdict.
```bash
grep -rnE "add_action\(\s*['\"](wp_ajax_nopriv_|admin_post_nopriv_)" .          # public entry points
grep -rnE "add_action\(\s*['\"]wp_ajax_[a-z]" . | grep -v nopriv                 # any-logged-in-user entry points
grep -rn "register_rest_route" . ; grep -rn "__return_true" .
grep -rnE "\\\$wpdb->(query|get_results|get_row|get_var|get_col)\(" . | grep -v prepare
grep -rnE "(echo|print)[^;]*\\\$_(GET|POST|REQUEST)" .
grep -rnE "(include|require)(_once)?[^;]*\\\$_(GET|POST|REQUEST)" .
grep -rnE "(unlink|file_get_contents|readfile|fopen|file_put_contents)\([^;]*\\\$_(GET|POST|REQUEST)" .
grep -rnE "(maybe_)?unserialize\(" .
grep -rnE "update_option\(|update_user_meta\(|wp_insert_user\(|wp_update_user\(|set_role\(|wp_set_auth_cookie\(" .
grep -rnE "move_uploaded_file|wp_handle_upload|\\\$_FILES" .
grep -rnE "wp_remote_(get|post|request)\(|wp_redirect\(" .
grep -rn "is_admin()" .                                                           # misuse as auth check
```
