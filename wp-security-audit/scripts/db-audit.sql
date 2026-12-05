-- Read-only WordPress database audit for phpMyAdmin / Adminer / mysql CLI.
-- Use it when you can't run scripts/wp_db_audit.php (production with only a
-- hosting panel). Replace wp_ with the real table prefix ($table_prefix in
-- wp-config.php) before running. Every statement is a SELECT.
-- Paste the result grids back to the assistant (remove customer data first
-- if the conversation will be shared).

-- 1. Site URLs, registration, default role (checklist 14)
SELECT option_name, option_value FROM wp_options
WHERE option_name IN ('siteurl','home','users_can_register','default_role','admin_email','blogname',
                      'template','stylesheet','woocommerce_enable_guest_checkout','woocommerce_enable_myaccount_registration');

-- 2. Every administrator / editor / shop manager (checklists 3, 14, 11)
SELECT u.ID, u.user_login, u.user_email, u.user_nicename, u.display_name, u.user_registered, m.meta_value AS roles
FROM wp_users u JOIN wp_usermeta m ON m.user_id = u.ID AND m.meta_key = 'wp_capabilities'
WHERE m.meta_value LIKE '%administrator%' OR m.meta_value LIKE '%editor%' OR m.meta_value LIKE '%shop_manager%'
ORDER BY u.user_registered DESC;

-- 3. Admin capabilities under other prefixes (hidden-admin trick)
SELECT user_id, meta_key FROM wp_usermeta
WHERE meta_key LIKE '%capabilities' AND meta_key <> 'wp_capabilities' AND meta_value LIKE '%administrator%';

-- 4. Application passwords (bypass 2FA)
SELECT u.user_login, LENGTH(m.meta_value) AS bytes FROM wp_usermeta m JOIN wp_users u ON u.ID = m.user_id
WHERE m.meta_key = '_application_passwords' AND m.meta_value NOT IN ('', 'a:0:{}');

-- 5. Active plugins and auto-updates
SELECT option_name, option_value FROM wp_options WHERE option_name IN ('active_plugins','auto_update_plugins','auto_update_themes','recently_activated');

-- 6. Options containing scripts / eval (injections)
SELECT option_name, LENGTH(option_value) AS len, LEFT(option_value, 300) AS sample FROM wp_options
WHERE (option_value LIKE '%<script%' OR option_value LIKE '%eval(%' OR option_value LIKE '%base64_decode%'
       OR option_value LIKE '%String.fromCharCode%' OR option_value LIKE '%atob(%' OR option_value LIKE '%<iframe%')
  AND option_name NOT LIKE '\_transient%' AND option_name NOT LIKE '\_site\_transient%'
ORDER BY len DESC LIMIT 50;

-- 7. Posts/pages with scripts or hidden links
SELECT ID, post_type, post_status, post_title, post_modified FROM wp_posts
WHERE post_status IN ('publish','private','draft','future') AND post_type NOT IN ('revision','customize_changeset','oembed_cache')
  AND (post_content LIKE '%<script%' OR post_content LIKE '%eval(%' OR post_content LIKE '%String.fromCharCode%'
       OR post_content LIKE '%display:none%<a %' OR post_content LIKE '%atob(%')
ORDER BY post_modified DESC LIMIT 50;

-- 8. Cron hooks (look for random names)
SELECT LENGTH(option_value) AS bytes, option_value FROM wp_options WHERE option_name = 'cron';

-- 9. Stored code: Code Snippets plugin and WPCode
SELECT id, name, active, scope FROM wp_snippets WHERE active = 1;            -- ignore the error if the table doesn't exist
SELECT ID, post_title, post_status FROM wp_posts WHERE post_type = 'wpcode' AND post_status = 'publish';

-- 10. WooCommerce: orders per IP and per phone, last 90 days (checklist 4)
--     HPOS stores (wp_wc_orders exists):
SELECT ip_address, COUNT(*) AS orders, MIN(date_created_gmt) AS first, MAX(date_created_gmt) AS last
FROM wp_wc_orders WHERE type = 'shop_order' AND date_created_gmt > NOW() - INTERVAL 90 DAY
GROUP BY ip_address HAVING orders >= 5 ORDER BY orders DESC LIMIT 20;
SELECT a.phone, COUNT(*) AS orders FROM wp_wc_order_addresses a JOIN wp_wc_orders o ON o.id = a.order_id
WHERE a.address_type = 'billing' AND o.date_created_gmt > NOW() - INTERVAL 90 DAY AND a.phone <> ''
GROUP BY a.phone HAVING orders >= 4 ORDER BY orders DESC LIMIT 20;
--     Legacy (posts) stores:
SELECT m.meta_value AS ip, COUNT(*) AS orders FROM wp_postmeta m JOIN wp_posts p ON p.ID = m.post_id
WHERE m.meta_key = '_customer_ip_address' AND p.post_type = 'shop_order' AND p.post_date > NOW() - INTERVAL 90 DAY
GROUP BY m.meta_value HAVING orders >= 5 ORDER BY orders DESC LIMIT 20;

-- 11. Database user privileges (FILE / SUPER / ALL ON *.* are too much)
SHOW GRANTS FOR CURRENT_USER();
