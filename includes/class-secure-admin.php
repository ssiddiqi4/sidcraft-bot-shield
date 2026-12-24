<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

/** Admin screens for the Firewall and Scan tabs. */
class Botvanguard_SecureAdmin {
	public static function init() {
		add_action( 'admin_init', array( __CLASS__, 'register' ) );
		add_action( 'wp_ajax_sidcraft_botshield_scan', array( __CLASS__, 'ajax' ) );
		add_action( 'admin_post_sidcraft_botshield_finding', array( __CLASS__, 'finding_action' ) );
		add_action( 'admin_post_sidcraft_botshield_ext', array( __CLASS__, 'ext_action' ) );
		add_action( 'admin_post_sidcraft_botshield_unban', array( __CLASS__, 'unban' ) );
		add_action( 'admin_post_sidcraft_botshield_unban_mail', array( __CLASS__, 'unban_mail' ) );
		add_action( 'update_option_' . Botvanguard_LoginSettings::OPTION, array( __CLASS__, 'login_saved' ), 10, 2 );
		add_action( 'add_option_' . Botvanguard_LoginSettings::OPTION, function ( $o, $v ) { Botvanguard_SecureAdmin::login_saved( Botvanguard_LoginSettings::defaults(), $v ); }, 10, 2 );
		add_action( 'update_option_' . Botvanguard_FwSettings::OPTION, array( 'Botvanguard_Firewall', 'ext_sync' ) );
		add_action( 'update_option_' . Botvanguard_ScanSettings::OPTION, function () { Botvanguard_Scanner::schedule( true ); } );
		add_action( 'add_option_' . Botvanguard_ScanSettings::OPTION, function () { Botvanguard_Scanner::schedule( true ); } );
	}

	public static function register() {
		register_setting( 'sidcraft_botshield_fw_group', Botvanguard_FwSettings::OPTION, array( 'type' => 'array', 'sanitize_callback' => array( 'Botvanguard_FwSettings', 'sanitize' ), 'default' => Botvanguard_FwSettings::defaults() ) );
		register_setting( 'sidcraft_botshield_login_group', Botvanguard_LoginSettings::OPTION, array( 'type' => 'array', 'sanitize_callback' => array( 'Botvanguard_LoginSettings', 'sanitize' ), 'default' => Botvanguard_LoginSettings::defaults() ) );
		register_setting( 'sidcraft_botshield_scan_group', Botvanguard_ScanSettings::OPTION, array( 'type' => 'array', 'sanitize_callback' => array( 'Botvanguard_ScanSettings', 'sanitize' ), 'default' => Botvanguard_ScanSettings::defaults() ) );
	}

	private static function cap() { if ( ! current_user_can( 'manage_options' ) ) { wp_die( esc_html__( 'Not allowed.', 'sidcraft-botvanguard' ), 403 ); } }
	private static function back( $tab, $args = array() ) { wp_safe_redirect( add_query_arg( array_merge( array( 'page' => 'botvanguard', 'tab' => $tab ), $args ), admin_url( 'admin.php' ) ) ); exit; }
	private static function box( $title, $body_cb ) { echo '<div style="background:#fff;border:1px solid #c3c4c7;border-radius:6px;padding:14px 18px;margin:14px 0"><h2 style="margin-top:0">' . esc_html( $title ) . '</h2>'; call_user_func( $body_cb ); echo '</div>'; }

	// =========================================================== Firewall tab
	public static function firewall_tab( $base ) {
		self::notice();
		$s = Botvanguard_FwSettings::all(); $O = Botvanguard_FwSettings::OPTION; $mode = Botvanguard_FwSettings::effective_mode();
		$labels = array( 'disabled' => __( 'Disabled', 'sidcraft-botvanguard' ), 'learning' => __( 'Learning mode', 'sidcraft-botvanguard' ), 'enabled' => __( 'Enabled and protecting', 'sidcraft-botvanguard' ) );
		$col = array( 'disabled' => '#b32d2e', 'learning' => '#996800', 'enabled' => '#007a5a' );
		echo '<p>' . esc_html__( 'The firewall looks at every request before WordPress answers it, and stops SQL injection, cross-site scripting, file inclusion, code execution and malicious uploads. It also protects logins and limits fast crawlers.', 'sidcraft-botvanguard' ) . '</p>';
		echo '<p><strong>' . esc_html__( 'Firewall status:', 'sidcraft-botvanguard' ) . '</strong> <span style="color:' . esc_attr( $col[ $mode ] ) . ';font-weight:600">' . esc_html( $labels[ $mode ] ) . '</span>';
		if ( 'learning' === $mode && $s['waf_since'] ) { $left = max( 0, (int) $s['waf_since'] + 7 * DAY_IN_SECONDS - time() ); echo ' — ' . esc_html( sprintf( /* translators: %s: time */ __( 'turns on by itself in %s. Until then it only records what it would block and learns from what administrators do.', 'sidcraft-botvanguard' ), human_time_diff( time(), time() + $left ) ) ); }
		echo '</p>';
		self::box( __( 'Never block these addresses', 'sidcraft-botvanguard' ), function () {
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">'; wp_nonce_field( 'sidcraft_botshield_allow' ); echo '<input type="hidden" name="action" value="sidcraft_botshield_allow">';
			echo Botvanguard_Admin::allow_fields( Botvanguard_Settings::get( 'ip_allow' ), 'ip_allow', 'sbs-ipallow-fw' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped inside.
			echo '<p><button class="button button-primary">' . esc_html__( 'Save list', 'sidcraft-botvanguard' ) . '</button></p></form>';
		} );
		echo '<form method="post" action="options.php">'; settings_fields( 'sidcraft_botshield_fw_group' );
		echo '<input type="hidden" name="' . esc_attr( $O ) . '[waf_rules_present]" value="1">';
		self::box( __( 'Web application firewall', 'sidcraft-botvanguard' ), function () use ( $s, $O ) {
			foreach ( array( 'enabled' => __( 'Enabled and protecting: attacks are blocked', 'sidcraft-botvanguard' ), 'learning' => __( 'Learning mode: only record for 7 days, then switch on (recommended for a new install)', 'sidcraft-botvanguard' ), 'disabled' => __( 'Disabled', 'sidcraft-botvanguard' ) ) as $v => $l ) { echo '<p style="margin:4px 0"><label><input type="radio" name="' . esc_attr( $O ) . '[waf_mode]" value="' . esc_attr( $v ) . '" ' . checked( $s['waf_mode'], $v, false ) . '> ' . esc_html( $l ) . '</label></p>'; }
			echo '<h4>' . esc_html__( 'Rules', 'sidcraft-botvanguard' ) . '</h4>';
			$cats = Botvanguard_Waf::categories();
			foreach ( $cats as $ck => $cl ) {
				echo '<p style="margin:10px 0 2px"><strong>' . esc_html( $cl ) . '</strong></p>';
				foreach ( Botvanguard_Waf::rules() as $id => $r ) { if ( $r[0] !== $ck ) { continue; } echo '<label style="display:block;margin-left:12px"><input type="checkbox" name="' . esc_attr( $O ) . '[waf_rules][' . esc_attr( $id ) . ']" value="1" ' . checked( ! in_array( $id, $s['waf_disabled'], true ), true, false ) . '> ' . esc_html( $r[1] ) . '</label>'; }
			}
			echo '<h4>' . esc_html__( 'Allowed parameters', 'sidcraft-botvanguard' ) . '</h4><textarea name="' . esc_attr( $O ) . '[waf_allow]" rows="5" cols="60" placeholder="/contact/ message&#10;/shop/ note xss_script">' . esc_textarea( $s['waf_allow'] ) . '</textarea><br><span class="description">' . esc_html__( 'One per line: page address, field name, and optionally a rule id. Use * for any page. These requests are not checked. Learning mode adds lines here by itself when an administrator sends something the firewall would have blocked. Administrators are never blocked.', 'sidcraft-botvanguard' ) . '</span>';
			echo '<p><label><input type="checkbox" name="' . esc_attr( $O ) . '[waf_ban]" value="1" ' . checked( ! empty( $s['waf_ban'] ), true, false ) . '> ' . esc_html__( 'Ban an address that is blocked 5 times in 10 minutes', 'sidcraft-botvanguard' ) . '</label></p>';
		} );
		self::box( __( 'Login security (brute force protection)', 'sidcraft-botvanguard' ), function () use ( $s, $O ) {
			echo '<p><label><input type="checkbox" name="' . esc_attr( $O ) . '[bf_on]" value="1" ' . checked( ! empty( $s['bf_on'] ), true, false ) . '> ' . esc_html__( 'Lock out addresses that guess passwords', 'sidcraft-botvanguard' ) . '</label></p>';
			echo '<p>' . esc_html__( 'Lock out after', 'sidcraft-botvanguard' ) . ' <input type="number" class="small-text" min="2" max="500" name="' . esc_attr( $O ) . '[bf_max_login]" value="' . (int) $s['bf_max_login'] . '"> ' . esc_html__( 'failed logins, or after', 'sidcraft-botvanguard' ) . ' <input type="number" class="small-text" min="2" max="500" name="' . esc_attr( $O ) . '[bf_max_reset]" value="' . (int) $s['bf_max_reset'] . '"> ' . esc_html__( 'password reset requests, counted over', 'sidcraft-botvanguard' ) . ' <input type="number" class="small-text" min="5" max="1440" name="' . esc_attr( $O ) . '[bf_window_min]" value="' . (int) $s['bf_window_min'] . '"> ' . esc_html__( 'minutes. Lock out for', 'sidcraft-botvanguard' ) . ' <input type="number" class="small-text" min="1" max="720" name="' . esc_attr( $O ) . '[bf_lock_hours]" value="' . (int) $s['bf_lock_hours'] . '"> ' . esc_html__( 'hours.', 'sidcraft-botvanguard' ) . '</p>';
			self::limit_row( $O, 'user', $s, __( 'Block an address that logs in with user names that do not exist', 'sidcraft-botvanguard' ), __( 'user names that do not exist', 'sidcraft-botvanguard' ), __( 'Bots guess names such as admin, test or your site name. A real user who mistypes once or twice is fine; set the number to suit you.', 'sidcraft-botvanguard' ) );
			self::limit_row( $O, 'probe', $s, __( 'Block an address that keeps opening the login, dashboard or register pages without logging in', 'sidcraft-botvanguard' ), __( 'page visits (/wp-login.php, /wp-admin, /wp-register.php, /register)', 'sidcraft-botvanguard' ), __( 'A normal login does not count, only repeated visits to these pages. /register counts only if your site has no such page. If you use a custom login address, the option in the Login tab already counts /wp-login.php, /wp-admin and /wp-register.php, so only /register is counted here. Addresses on your never-block list are never blocked.', 'sidcraft-botvanguard' ) );
			echo '<label><input type="checkbox" name="' . esc_attr( $O ) . '[bf_generic]" value="1" ' . checked( ! empty( $s['bf_generic'] ), true, false ) . '> ' . esc_html__( 'Do not reveal whether the user name or the password was wrong', 'sidcraft-botvanguard' ) . '</label></p>';
			echo '<p>' . esc_html__( 'Strong passwords:', 'sidcraft-botvanguard' ) . ' <select name="' . esc_attr( $O ) . '[strong_pw]"><option value="off" ' . selected( $s['strong_pw'], 'off', false ) . '>' . esc_html__( 'not required', 'sidcraft-botvanguard' ) . '</option><option value="admins" ' . selected( $s['strong_pw'], 'admins', false ) . '>' . esc_html__( 'required for administrators and editors', 'sidcraft-botvanguard' ) . '</option><option value="all" ' . selected( $s['strong_pw'], 'all', false ) . '>' . esc_html__( 'required for everyone', 'sidcraft-botvanguard' ) . '</option></select> <span class="description">' . esc_html__( '12+ characters, mixed, not common, not your user name.', 'sidcraft-botvanguard' ) . '</span></p>';
			echo '<p><label><input type="checkbox" name="' . esc_attr( $O ) . '[breached_pw]" value="1" ' . checked( ! empty( $s['breached_pw'] ), true, false ) . '> ' . esc_html__( 'Block passwords that appeared in data breaches (administrators cannot log in with one until they reset it)', 'sidcraft-botvanguard' ) . '</label><br><span class="description">' . esc_html__( 'Uses the Pwned Passwords service. Only the first 5 characters of a hashed password are sent, never the password. Off by default.', 'sidcraft-botvanguard' ) . '</span></p>';
		} );
		self::box( __( 'AbuseIPDB: deny addresses reported as abusive', 'sidcraft-botvanguard' ), function () use ( $s, $O ) {
			echo '<p class="description">' . esc_html__( 'AbuseIPDB (abuseipdb.com) collects reports about addresses that attack websites and gives each a score from 0 to 100. A visitor whose score is above your limit is denied. Real search engine crawlers (Google, Bing and the others on your allowed list) are always let through, because people sometimes report them by mistake. You need a free API key from abuseipdb.com; the free plan allows 1,000 lookups a day, and each address is looked up once and remembered.', 'sidcraft-botvanguard' ) . '</p>';
			echo '<p><label><input type="checkbox" name="' . esc_attr( $O ) . '[ab_on]" value="1" ' . checked( ! empty( $s['ab_on'] ), true, false ) . '> <strong>' . esc_html__( 'Turn this on', 'sidcraft-botvanguard' ) . '</strong></label></p>';
			echo '<p>' . esc_html__( 'API key', 'sidcraft-botvanguard' ) . ' <input type="password" autocomplete="off" class="regular-text" name="' . esc_attr( $O ) . '[ab_key]" value="" placeholder="' . esc_attr( '' !== $s['ab_key'] ? __( 'A key is saved. Type a new one to replace it.', 'sidcraft-botvanguard' ) : __( 'Paste your AbuseIPDB API key', 'sidcraft-botvanguard' ) ) . '">';
			if ( '' !== $s['ab_key'] ) { echo ' <label><input type="checkbox" name="' . esc_attr( $O ) . '[ab_key_clear]" value="1"> ' . esc_html__( 'Remove the saved key', 'sidcraft-botvanguard' ) . '</label>'; }
			echo '</p>';
			echo '<p>' . esc_html__( 'Deny when the score is above', 'sidcraft-botvanguard' ) . ' <input type="number" class="small-text" min="1" max="100" name="' . esc_attr( $O ) . '[ab_min]" value="' . esc_attr( (int) $s['ab_min'] ) . '"> % ' . esc_html__( '(40 is a good start; lower is stricter)', 'sidcraft-botvanguard' ) . '</p>';
			echo '<p>' . esc_html__( 'Remember a looked-up score for', 'sidcraft-botvanguard' ) . ' <input type="number" class="small-text" min="1" max="720" name="' . esc_attr( $O ) . '[ab_hours]" value="' . esc_attr( (int) $s['ab_hours'] ) . '"> ' . esc_html__( 'hours', 'sidcraft-botvanguard' ) . '</p>';
			$err = get_option( 'sidcraft_botshield_ab_err', '' );
			if ( is_string( $err ) && '' !== $err ) { echo '<div class="notice notice-warning inline"><p>' . esc_html__( 'Last problem talking to AbuseIPDB:', 'sidcraft-botvanguard' ) . ' ' . esc_html( $err ) . ' ' . esc_html__( 'While this lasts, visitors are let through.', 'sidcraft-botvanguard' ) . '</p></div>'; }
		} );
		self::box( __( 'Forbidden files and words', 'sidcraft-botvanguard' ), function () use ( $s, $O ) {
			echo '<p class="description">' . esc_html__( 'Bots look for forgotten backups and secrets such as backup.tar.gz or db.sql. Type the names or words you want to forbid. An address that asks for one is refused and blocked right away.', 'sidcraft-botvanguard' ) . '</p>';
			echo '<p><label><input type="checkbox" name="' . esc_attr( $O ) . '[fb_on]" value="1" ' . checked( ! empty( $s['fb_on'] ), true, false ) . '> <strong>' . esc_html__( 'Turn this on', 'sidcraft-botvanguard' ) . '</strong></label></p>';
			echo '<p><textarea name="' . esc_attr( $O ) . '[fb_list]" rows="7" cols="50" class="code" placeholder="back.tar&#10;backup.tar.gz&#10;*.sql&#10;*.tar&#10;*gz&#10;.env">' . esc_textarea( $s['fb_list'] ) . '</textarea><br><span class="description">' . esc_html__( 'One per line, at least 3 characters, case does not matter. A request is refused when its address (path or search words) contains a line, so back.tar also catches /back.tar.gz. A line with * (any characters) or ? (one character) must match a whole file or folder name: *.tar blocks any file ending in .tar, *gz anything ending in gz, backup*.zip any zip starting with backup. Choose names carefully: a short word such as backup would also block a page called /backup-your-site/. Search engines, logged-in users and addresses on your never-block list are never blocked.', 'sidcraft-botvanguard' ) . '</span></p>';
			echo '<p>' . esc_html__( 'Block the address for', 'sidcraft-botvanguard' ) . ' <input type="number" class="small-text" min="0" max="3650" name="' . esc_attr( $O ) . '[fb_days]" value="' . (int) $s['fb_days'] . '"> ' . esc_html__( 'days (0 = block for good)', 'sidcraft-botvanguard' ) . '</p>';
		} );
		self::box( __( 'Block bots that search for missing pages (404)', 'sidcraft-botvanguard' ), function () use ( $s, $O ) {
			echo '<p class="description">' . esc_html__( 'Bots look for hidden pages and weak spots by asking for hundreds of addresses that do not exist. This blocks them. Search engines and logged-in users are never counted.', 'sidcraft-botvanguard' ) . '</p>';
			echo '<p><label><input type="checkbox" name="' . esc_attr( $O ) . '[nf_on]" value="1" ' . checked( ! empty( $s['nf_on'] ), true, false ) . '> ' . esc_html__( 'Turn this on', 'sidcraft-botvanguard' ) . '</label></p>';
			echo '<p>' . esc_html__( 'Block an address that asks for', 'sidcraft-botvanguard' ) . ' <input type="number" class="small-text" min="3" max="1000" name="' . esc_attr( $O ) . '[nf_count]" value="' . (int) $s['nf_count'] . '"> ' . esc_html__( 'missing pages within', 'sidcraft-botvanguard' ) . ' <input type="number" class="small-text" min="1" max="1440" name="' . esc_attr( $O ) . '[nf_minutes]" value="' . (int) $s['nf_minutes'] . '"> ' . esc_html__( 'minutes, for', 'sidcraft-botvanguard' ) . ' <input type="number" class="small-text" min="0" max="3650" name="' . esc_attr( $O ) . '[nf_days]" value="' . (int) $s['nf_days'] . '"> ' . esc_html__( 'days (0 = block for good).', 'sidcraft-botvanguard' ) . '</p>';
			echo '<p><strong>' . esc_html__( 'Do not count addresses containing', 'sidcraft-botvanguard' ) . '</strong><br><textarea name="' . esc_attr( $O ) . '[nf_exempt]" rows="4" cols="40">' . esc_textarea( $s['nf_exempt'] ) . '</textarea><br><span class="description">' . esc_html__( 'One per line. Browsers ask for icons and similar files that many sites do not have.', 'sidcraft-botvanguard' ) . '</span></p>';
		} );
		self::box( __( 'Email when someone is blocked', 'sidcraft-botvanguard' ), function () use ( $s, $O ) {
			echo '<p><select name="' . esc_attr( $O ) . '[notify_mode]"><option value="nf" ' . selected( $s['notify_mode'], 'nf', false ) . '>' . esc_html__( 'when the missing-pages rule blocks an address', 'sidcraft-botvanguard' ) . '</option><option value="all" ' . selected( $s['notify_mode'], 'all', false ) . '>' . esc_html__( 'when any automatic rule bans an address (missing pages, logins, firewall, attack probes)', 'sidcraft-botvanguard' ) . '</option><option value="off" ' . selected( $s['notify_mode'], 'off', false ) . '>' . esc_html__( 'never', 'sidcraft-botvanguard' ) . '</option></select></p>';
			echo '<p>' . esc_html__( 'Send to', 'sidcraft-botvanguard' ) . ' <input type="email" name="' . esc_attr( $O ) . '[notify_email]" value="' . esc_attr( $s['notify_email'] ) . '" placeholder="' . esc_attr( get_option( 'admin_email' ) ) . '"> &nbsp; ' . esc_html__( 'at most', 'sidcraft-botvanguard' ) . ' <input type="number" class="small-text" min="0" max="500" name="' . esc_attr( $O ) . '[notify_cap]" value="' . (int) $s['notify_cap'] . '"> ' . esc_html__( 'emails an hour (0 = no limit)', 'sidcraft-botvanguard' ) . '</p>';
			echo '<p class="description">' . esc_html__( 'The email shows the IP address, its host name (for example badperson.example.com), the reason and how long it is blocked, and has a link to unblock it.', 'sidcraft-botvanguard' ) . '</p>';
		} );
		self::box( __( 'Rate limiting', 'sidcraft-botvanguard' ), function () use ( $s, $O ) {
			echo '<p class="description">' . esc_html__( '0 means off. Search engines such as Google and Bing are never limited. The “speed limit” for all visitors is on the Settings tab.', 'sidcraft-botvanguard' ) . '</p>';
			echo '<p>' . esc_html__( 'Crawlers and scripts: no more than', 'sidcraft-botvanguard' ) . ' <input type="number" class="small-text" min="0" max="5000" name="' . esc_attr( $O ) . '[crawler_per_min]" value="' . (int) $s['crawler_per_min'] . '"> ' . esc_html__( 'page requests a minute', 'sidcraft-botvanguard' ) . '</p>';
			echo '<p>' . esc_html__( 'When the limit is passed:', 'sidcraft-botvanguard' ) . ' <select name="' . esc_attr( $O ) . '[rate_action]"><option value="throttle" ' . selected( $s['rate_action'], 'throttle', false ) . '>' . esc_html__( 'slow them down (answer “too many requests” for a minute)', 'sidcraft-botvanguard' ) . '</option><option value="block" ' . selected( $s['rate_action'], 'block', false ) . '>' . esc_html__( 'block the address (ban length from the Settings tab)', 'sidcraft-botvanguard' ) . '</option></select></p>';
		} );
		self::box( __( 'REST API (/wp-json/)', 'sidcraft-botvanguard' ), function () use ( $s, $O ) {
			echo '<p class="description">' . esc_html__( 'The REST API is how themes, apps and plugins talk to your site. Bots use it to list your users, posts and plugins, and to guess passwords. Logged-in users are never affected, and neither are addresses on your trusted list.', 'sidcraft-botvanguard' ) . '</p>';
			$modes = array( 'allow' => __( 'Open: anyone may use it (WordPress default)', 'sidcraft-botvanguard' ), 'monitor' => __( 'Watch only: log what would be closed, block nothing (start here)', 'sidcraft-botvanguard' ), 'login' => __( 'Closed to visitors: only logged-in users and the allow list below may use it', 'sidcraft-botvanguard' ) );
			foreach ( $modes as $k => $l ) { echo '<p><label><input type="radio" name="' . esc_attr( $O ) . '[rest_mode]" value="' . esc_attr( $k ) . '" ' . checked( $s['rest_mode'], $k, false ) . '> ' . esc_html( $l ) . '</label></p>'; }
			echo '<p><label for="sbs-rest-allow"><strong>' . esc_html__( 'Allow list: routes visitors may always use', 'sidcraft-botvanguard' ) . '</strong></label><br><textarea id="sbs-rest-allow" name="' . esc_attr( $O ) . '[rest_allow]" rows="6" class="large-text code">' . esc_textarea( $s['rest_allow'] ) . '</textarea><br><span class="description">' . esc_html__( 'One per line; a line also covers everything below it (oembed/1.0 covers oembed/1.0/embed). The defaults keep oEmbed, form sending, visitor counting, Contact Form 7, WooCommerce Store API and Jetpack working. Add the routes of any other plugin that your visitors use, such as a booking or search form.', 'sidcraft-botvanguard' ) . '</span></p>';
			echo '<p><label for="sbs-rest-block"><strong>' . esc_html__( 'Always closed to visitors (even when the REST API is open)', 'sidcraft-botvanguard' ) . '</strong></label><br><textarea id="sbs-rest-block" name="' . esc_attr( $O ) . '[rest_block]" rows="3" class="large-text code" placeholder="wp/v2/users&#10;wp/v2/comments">' . esc_textarea( $s['rest_block'] ) . '</textarea></p>';
			echo '<p>' . esc_html__( 'Visitors who are not logged in: no more than', 'sidcraft-botvanguard' ) . ' <input type="number" class="small-text" min="0" max="5000" name="' . esc_attr( $O ) . '[rest_rate]" value="' . (int) $s['rest_rate'] . '"> ' . esc_html__( 'REST requests a minute from one address (0 = no limit)', 'sidcraft-botvanguard' ) . '</p>';
			echo '<p><label><input type="checkbox" name="' . esc_attr( $O ) . '[rest_auth]" value="1" ' . checked( ! empty( $s['rest_auth'] ), true, false ) . '> ' . esc_html__( 'Count failed REST logins (application passwords) like failed logins, so password guessing through the REST API gets the address locked out', 'sidcraft-botvanguard' ) . '</label></p>';
			echo '<p class="description">' . esc_html__( 'Tip: use “Watch only” for a few days and look at the REST API entries in the Blocked log. Add every route you recognise to the allow list, then switch to “Closed to visitors”.', 'sidcraft-botvanguard' ) . '</p>';
		} );
		self::box( __( 'Hardening', 'sidcraft-botvanguard' ), function () use ( $s, $O ) {
			foreach ( array( 'hide_version' => __( 'Hide the WordPress version', 'sidcraft-botvanguard' ), 'enum_block' => __( 'Block user name guessing through ?author=1 (not for logged-in users)', 'sidcraft-botvanguard' ), 'rest_users' => __( 'Hide the list of users in the REST API from visitors', 'sidcraft-botvanguard' ), 'blank_post' => __( 'Block POST requests that send no browser name and no referrer (can affect some webhooks)', 'sidcraft-botvanguard' ) ) as $k => $l ) { echo '<p style="margin:4px 0"><label><input type="checkbox" name="' . esc_attr( $O ) . '[' . esc_attr( $k ) . ']" value="1" ' . checked( ! empty( $s[ $k ] ), true, false ) . '> ' . esc_html( $l ) . '</label></p>'; }
			echo '<p>XML-RPC: <select name="' . esc_attr( $O ) . '[xmlrpc]"><option value="allow" ' . selected( $s['xmlrpc'], 'allow', false ) . '>' . esc_html__( 'allowed', 'sidcraft-botvanguard' ) . '</option><option value="multicall" ' . selected( $s['xmlrpc'], 'multicall', false ) . '>' . esc_html__( 'allowed, but block the multicall trick used for password guessing', 'sidcraft-botvanguard' ) . '</option><option value="all" ' . selected( $s['xmlrpc'], 'all', false ) . '>' . esc_html__( 'switched off completely', 'sidcraft-botvanguard' ) . '</option></select></p>';
		} );
		self::box( __( 'Block direct access to core and server files', 'sidcraft-botvanguard' ), function () use ( $s, $O ) {
			echo '<p class="description">' . esc_html__( 'Visitors never need to open these files. Bots probe them all day, which fills your error log and uses PHP time. Blocked requests get a plain “Forbidden”.', 'sidcraft-botvanguard' ) . '</p>';
			$rows = array(
				'core_xmlrpc'   => array( 'xmlrpc.php', __( 'Switch on only if you do not use Jetpack, the WordPress mobile app, or any tool that connects through XML-RPC. Addresses on your trusted list are still let through.', 'sidcraft-botvanguard' ) ),
				'core_settings' => array( 'wp-settings.php', __( 'Needs the server rule below. WordPress stops before any plugin loads when this file is opened directly, so a plugin alone cannot block it.', 'sidcraft-botvanguard' ) ),
				'core_logs'     => array( 'error_log, php_errorlog, debug.log, php.ini, .user.ini', __( 'Stops anyone downloading your PHP error logs and PHP settings files through the web address. They hold server paths, plugin names and sometimes passwords, which helps an attacker. Applies to these file names in every folder of your site. Needs the server rule below (Apache, LiteSpeed; on nginx your host adds the lines).', 'sidcraft-botvanguard' ) ),
				'core_config'   => array( 'wp-config.php', __( 'It never shows your passwords, but opening it directly makes WordPress start for nothing.', 'sidcraft-botvanguard' ) ),
			);
			foreach ( $rows as $k => $r ) {
				echo '<p><label><input type="checkbox" name="' . esc_attr( $O ) . '[' . esc_attr( $k ) . ']" value="1" ' . checked( ! empty( $s[ $k ] ), true, false ) . '> <code>' . esc_html( $r[0] ) . '</code></label><br><span class="description">' . esc_html( $r[1] ) . '</span>';
				if ( 'core_logs' === $k ) { echo '<br><span class="description">' . esc_html__( 'nginx does not read .htaccess. On nginx, ask your host to add this to the site configuration:', 'sidcraft-botvanguard' ) . ' <code style="user-select:all">' . esc_html( preg_replace( '/\s+/', ' ', Botvanguard_Firewall::core_nginx( array( Botvanguard_Firewall::LOGS ) ) ) ) . '</code></span>'; }
				echo '</p>';
			}
			$files = Botvanguard_Firewall::core_files(); $err = get_option( Botvanguard_Firewall::CORE_ERR, '' );
			if ( $files && 'nginx' === $err ) {
				echo '<div class="notice notice-info inline"><p>' . esc_html__( 'This server runs nginx, which does not read .htaccess. Ask your host to add this to the site configuration (xmlrpc.php and wp-config.php are also blocked by the plugin itself; wp-settings.php only by this rule):', 'sidcraft-botvanguard' ) . '</p><pre style="user-select:all">' . esc_html( Botvanguard_Firewall::core_nginx( $files ) ) . '</pre></div>';
			} elseif ( $files && is_string( $err ) && '' !== $err ) {
				echo '<div class="notice notice-warning inline"><p>' . esc_html( $err ) . ' ' . esc_html__( 'The server rule could not be written to .htaccess. Add these lines to the top of .htaccess by hand:', 'sidcraft-botvanguard' ) . '</p><pre style="user-select:all">' . esc_html( Botvanguard_Firewall::core_htaccess( $files ) ) . '</pre></div>';
			} elseif ( $files ) {
				echo '<p class="description">' . esc_html__( 'The rule is in your .htaccess (between the Sidcraft Bot Shield Core Files lines). It is removed when you switch these off or deactivate the plugin.', 'sidcraft-botvanguard' ) . '</p>';
			}
		} );
		submit_button( __( 'Save firewall options', 'sidcraft-botvanguard' ) ); echo '</form>';
		self::extended_box();
		self::bans_box();
	}

	private static function extended_box() {
		list( $on, $seen ) = Botvanguard_Firewall::ext_status(); $err = Botvanguard_Firewall::ext_error();
		self::box( __( 'Extended protection', 'sidcraft-botvanguard' ), function () use ( $on, $seen, $err ) {
			echo '<p>' . esc_html__( 'Normally the firewall starts together with WordPress, so a request is checked after other plugins have loaded. Extended protection runs it first, before WordPress and every plugin, which also covers attacks on other plugins’ files.', 'sidcraft-botvanguard' ) . '</p>';
			$active = $seen && time() - $seen < 15 * MINUTE_IN_SECONDS;
			if ( $active ) { $status = __( 'active', 'sidcraft-botvanguard' ); }
			elseif ( $err ) { $status = __( 'not active', 'sidcraft-botvanguard' ); }
			elseif ( $on ) { $status = __( 'set up, waiting for the first visit (some hosts need up to 5 minutes to notice)', 'sidcraft-botvanguard' ); }
			else { $status = __( 'not set up', 'sidcraft-botvanguard' ); }
			echo '<p><strong>' . esc_html__( 'Status:', 'sidcraft-botvanguard' ) . '</strong> ' . esc_html( $status ) . '</p>';
			if ( $err ) {
				echo '<div class="notice notice-error inline" style="margin:8px 0"><p><strong>' . esc_html__( 'The last attempt did not work:', 'sidcraft-botvanguard' ) . '</strong> ' . esc_html( $err['msg'] ) . '</p></div>';
				if ( ! empty( $err['manual'] ) ) {
					$m = Botvanguard_Firewall::manual_lines();
					echo '<p>' . esc_html__( 'You can add the lines yourself. Use the first block in .user.ini (PHP-FPM, CGI, most cPanel hosts; in cPanel: MultiPHP INI Editor, or File Manager) or the second in .htaccess (Apache with mod_php, LiteSpeed). One of them is enough. The firewall start file is already prepared.', 'sidcraft-botvanguard' ) . '</p>';
					echo '<p><strong>.user.ini</strong><br><textarea readonly rows="2" style="width:100%;font-family:monospace" onclick="this.select()">' . esc_textarea( $m[0] ) . '</textarea></p>';
					echo '<p><strong>.htaccess</strong><br><textarea readonly rows="8" style="width:100%;font-family:monospace" onclick="this.select()">' . esc_textarea( $m[1] ) . '</textarea></p>';
				}
			}
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">'; wp_nonce_field( 'sidcraft_botshield_ext' ); echo '<input type="hidden" name="action" value="sidcraft_botshield_ext">';
			echo '<button class="button button-primary" name="do" value="enable">' . esc_html( $on || $err ? __( 'Try again', 'sidcraft-botvanguard' ) : __( 'Turn on extended protection', 'sidcraft-botvanguard' ) ) . '</button> ';
			if ( $on || $err ) { echo '<button class="button" name="do" value="disable">' . esc_html__( 'Turn off', 'sidcraft-botvanguard' ) . '</button>'; }
			echo '</form><p class="description">' . esc_html__( 'This adds a marked block to .htaccess and .user.ini in your WordPress folder. It works on Apache (mod_php), LiteSpeed, and PHP-FPM / FastCGI hosts, including Nginx with PHP-FPM. It is removed when you turn it off or deactivate the plugin. Take a backup of those two files first. If the site shows an error afterwards, delete the block between the “BEGIN/END Sidcraft Bot Shield Firewall” lines in both files.', 'sidcraft-botvanguard' ) . '</p>';
		} );
	}

	private static function bans_box() {
		$bans = Botvanguard_Bans::all();
		self::box( sprintf( /* translators: %d: number */ __( 'Blocked addresses right now (%d)', 'sidcraft-botvanguard' ), count( $bans ) ), function () use ( $bans ) {
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" style="margin-bottom:12px">'; wp_nonce_field( 'sidcraft_botshield_unban' ); echo '<input type="hidden" name="action" value="sidcraft_botshield_unban"><label>' . esc_html__( 'Unblock an address:', 'sidcraft-botvanguard' ) . ' <input type="text" name="ip" placeholder="203.0.113.7" style="width:180px"></label> <button class="button">' . esc_html__( 'Unblock', 'sidcraft-botvanguard' ) . '</button> <span class="description">' . esc_html__( 'Use this if a real visitor, or you, got blocked by mistake.', 'sidcraft-botvanguard' ) . '</span></form>';
			if ( ! $bans ) { echo '<p>' . esc_html__( 'No address is blocked.', 'sidcraft-botvanguard' ) . '</p>'; return; }
			echo '<table class="widefat striped"><thead><tr><th>' . esc_html__( 'Address', 'sidcraft-botvanguard' ) . '</th><th>' . esc_html__( 'Host name', 'sidcraft-botvanguard' ) . '</th><th>' . esc_html__( 'Why', 'sidcraft-botvanguard' ) . '</th><th>' . esc_html__( 'Since', 'sidcraft-botvanguard' ) . '</th><th>' . esc_html__( 'Until', 'sidcraft-botvanguard' ) . '</th><th></th></tr></thead><tbody>';
			foreach ( $bans as $ip => $b ) { $u = wp_nonce_url( admin_url( 'admin-post.php?action=sidcraft_botshield_unban&ip=' . rawurlencode( $ip ) ), 'sidcraft_botshield_unban' ); echo '<tr><td><code>' . esc_html( $ip ) . '</code></td><td>' . esc_html( $b['host'] ?? '' ) . '</td><td>' . esc_html( $b['reason'] ) . '</td><td>' . esc_html( human_time_diff( $b['since'] ) ) . ' ' . esc_html__( 'ago', 'sidcraft-botvanguard' ) . '</td><td>' . esc_html( empty( $b['until'] ) ? __( 'for good', 'sidcraft-botvanguard' ) : human_time_diff( time(), $b['until'] ) ) . '</td><td><a href="' . esc_url( $u ) . '">' . esc_html__( 'Unblock', 'sidcraft-botvanguard' ) . '</a></td></tr>'; }
			echo '</tbody></table>';
		} );
	}

	public static function ext_action() {
		self::cap(); check_admin_referer( 'sidcraft_botshield_ext' );
		$do = isset( $_POST['do'] ) ? sanitize_key( wp_unslash( $_POST['do'] ) ) : '';
		if ( 'enable' === $do ) { $err = Botvanguard_Firewall::ext_enable(); if ( '' !== $err ) { set_transient( 'sidcraft_botshield_notice', $err, 60 ); } }
		elseif ( 'disable' === $do ) { Botvanguard_Firewall::ext_disable(); }
		self::back( 'firewall' );
	}

	public static function unban() {
		self::cap(); check_admin_referer( 'sidcraft_botshield_unban' );
		$ip = isset( $_REQUEST['ip'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['ip'] ) ) : '';
		if ( '' !== Botvanguard_Ranges::pack( $ip ) ) { self::lift( $ip ); set_transient( 'sidcraft_botshield_notice_ok', sprintf( /* translators: %s: IP */ __( '%s is unblocked.', 'sidcraft-botvanguard' ), $ip ), 60 ); }
		else { set_transient( 'sidcraft_botshield_notice', __( 'That is not a valid IP address.', 'sidcraft-botvanguard' ), 60 ); }
		self::back( 'firewall' );
	}

	/** Remove every kind of block for one address. */
	public static function lift( $ip ) {
		Botvanguard_Bans::remove( $ip );
		foreach ( array( 'sbs_lf_', 'sbs_fp_', 'sbs_wafn_', 'sbs_rc_', 'sbs_nf_', 'sbs_rate_' ) as $p ) { delete_transient( $p . md5( $ip ) ); }
	}

	/** The unblock link in the email: only works for a logged-in administrator and a valid signature. */
	public static function unban_mail() {
		if ( ! is_user_logged_in() ) { auth_redirect(); }
		self::cap();
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- an emailed link: it carries an HMAC signature instead of a nonce, and an administrator must be logged in
		$ip = isset( $_GET['ip'] ) ? rawurldecode( sanitize_text_field( wp_unslash( $_GET['ip'] ) ) ) : ''; $sig = isset( $_GET['sig'] ) ? sanitize_text_field( wp_unslash( $_GET['sig'] ) ) : '';
		// phpcs:enable WordPress.Security.NonceVerification.Recommended
		if ( '' !== Botvanguard_Ranges::pack( $ip ) && hash_equals( Botvanguard_Notify::sign( 'unban|' . $ip ), $sig ) ) { self::lift( $ip ); set_transient( 'sidcraft_botshield_notice_ok', sprintf( /* translators: %s: IP */ __( '%s is unblocked.', 'sidcraft-botvanguard' ), $ip ), 60 ); }
		else { set_transient( 'sidcraft_botshield_notice', __( 'This unblock link is not valid.', 'sidcraft-botvanguard' ), 60 ); }
		self::back( 'firewall' );
	}


	// =========================================================== Login tab
	/** After saving: email the new login address to the admin so that it is not lost. */
	public static function login_saved( $old, $new ) {
		$old = is_array( $old ) ? $old : array(); $new = is_array( $new ) ? $new : array();
		if ( ! empty( $new['url_on'] ) && ! empty( $new['url_slug'] ) && ( empty( $old['url_on'] ) || ( $old['url_slug'] ?? '' ) !== $new['url_slug'] ) ) {
			$url = home_url( '/' . $new['url_slug'] . '/' );
			Botvanguard_Mailer::send( get_option( 'admin_email' ), sprintf( /* translators: %s: site */ __( '[%s] Your new login address', 'sidcraft-botvanguard' ), wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ) ), sprintf( /* translators: %s: URL */ __( "Your WordPress login address is now:\n%s\n\nKeep this email. The old addresses (/wp-login.php and /wp-admin) no longer work for visitors.\n\nIf you ever forget it, add this line to wp-config.php to switch the custom address off:\ndefine( 'SIDCRAFT_BOTSHIELD_LOGIN_URL_OFF', true );", 'sidcraft-botvanguard' ), $url ) );
			set_transient( 'sidcraft_botshield_notice_ok', sprintf( /* translators: %s: URL */ __( 'Your login address is now %s. Bookmark it. It was also emailed to the site administrator.', 'sidcraft-botvanguard' ), $url ), 120 );
		}
	}

	public static function login_tab( $base ) {
		self::notice();
		$s = Botvanguard_LoginSettings::all(); $O = Botvanguard_LoginSettings::OPTION;
		echo '<form method="post" action="options.php">'; settings_fields( 'sidcraft_botshield_login_group' );
		self::box( __( 'Two-factor login', 'sidcraft-botvanguard' ), function () use ( $s, $O ) {
			echo '<p>' . esc_html__( 'After the password, users must also prove it is them: with a code by email, a code from an authenticator app, a text message, or a passkey (fingerprint, face or security key).', 'sidcraft-botvanguard' ) . '</p>';
			echo '<p><label><input type="checkbox" name="' . esc_attr( $O ) . '[tfa_on]" value="1" ' . checked( ! empty( $s['tfa_on'] ), true, false ) . '> <strong>' . esc_html__( 'Turn on two-factor login', 'sidcraft-botvanguard' ) . '</strong></label></p>';
			echo '<p><strong>' . esc_html__( 'Allowed methods', 'sidcraft-botvanguard' ) . '</strong></p>';
			foreach ( array( 'tfa_email' => __( 'Email code', 'sidcraft-botvanguard' ), 'tfa_totp' => __( 'Authenticator app (Google Authenticator, Microsoft Authenticator, Authy, 1Password…)', 'sidcraft-botvanguard' ), 'tfa_sms' => __( 'Text message (needs a Twilio account, below)', 'sidcraft-botvanguard' ), 'tfa_passkey' => __( 'Passkey or security key', 'sidcraft-botvanguard' ) ) as $k => $l ) { echo '<label style="display:block;margin:3px 0"><input type="checkbox" name="' . esc_attr( $O ) . '[' . esc_attr( $k ) . ']" value="1" ' . checked( ! empty( $s[ $k ] ), true, false ) . '> ' . esc_html( $l ) . '</label>'; }
			echo '<p style="margin-top:12px"><strong>' . esc_html__( 'These roles must set it up', 'sidcraft-botvanguard' ) . '</strong></p>';
			foreach ( wp_roles()->get_names() as $rk => $rn ) { echo '<label style="display:inline-block;margin:0 14px 4px 0"><input type="checkbox" name="' . esc_attr( $O ) . '[tfa_roles][]" value="' . esc_attr( $rk ) . '" ' . checked( in_array( $rk, (array) $s['tfa_roles'], true ), true, false ) . '> ' . esc_html( translate_user_role( $rn ) ) . '</label>'; }
			echo '<p>' . esc_html__( 'Grace period:', 'sidcraft-botvanguard' ) . ' <input type="number" class="small-text" min="0" max="90" name="' . esc_attr( $O ) . '[tfa_grace]" value="' . (int) $s['tfa_grace'] . '"> ' . esc_html__( 'days to set it up before they are made to. Anyone can also turn it on for themselves under Users → Profile.', 'sidcraft-botvanguard' ) . '</p>';
			echo '<p class="description">' . esc_html__( 'Passkeys need a secure (https) address. Recovery codes are made on each profile. If an administrator loses every second step, another administrator can reset them on the user’s profile; or add define( \'SIDCRAFT_BOTSHIELD_DISABLE_2FA\', true ); to wp-config.php to switch two-factor login off.', 'sidcraft-botvanguard' ) . '</p>';
			echo '<h4>' . esc_html__( 'Text messages (Twilio)', 'sidcraft-botvanguard' ) . '</h4><p class="description">' . esc_html__( 'Text messages are sent through your own Twilio account, which costs a little per message. Fill in all three fields to switch them on.', 'sidcraft-botvanguard' ) . '</p>';
			echo '<p><label>' . esc_html__( 'Account SID', 'sidcraft-botvanguard' ) . ' <input type="text" name="' . esc_attr( $O ) . '[twilio_sid]" value="' . esc_attr( $s['twilio_sid'] ) . '" class="regular-text" autocomplete="off"></label></p>';
			echo '<p><label>' . esc_html__( 'Auth token', 'sidcraft-botvanguard' ) . ' <input type="password" name="' . esc_attr( $O ) . '[twilio_token]" value="" class="regular-text" autocomplete="new-password" placeholder="' . esc_attr( '' !== $s['twilio_token'] ? __( '(saved; leave empty to keep)', 'sidcraft-botvanguard' ) : '' ) . '"></label></p>';
			echo '<p><label>' . esc_html__( 'Send from number', 'sidcraft-botvanguard' ) . ' <input type="text" name="' . esc_attr( $O ) . '[twilio_from]" value="' . esc_attr( $s['twilio_from'] ) . '" placeholder="+15551234567" autocomplete="off"></label></p>';
		} );
		self::box( __( 'Email delivery for login codes and alerts', 'sidcraft-botvanguard' ), function () use ( $s, $O ) {
			echo '<span id="sbs-mail"></span>';
			$t = Botvanguard_Mailer::last_test();
			if ( $t ) {
				echo '<div class="notice notice-' . ( $t['ok'] ? 'success' : 'error' ) . ' inline" style="margin:0 0 12px"><p><strong>' . esc_html( $t['ok'] ? sprintf( /* translators: %s: email address */ __( 'Test email handed over to the mail system for %s. Check the inbox (and spam folder).', 'sidcraft-botvanguard' ), $t['to'] ) . ( 'php' === $t['mode'] ? ' ' . __( 'With the PHP mailer this only means the web server accepted the message, not that it was delivered. Gmail and other providers often drop or hide mail that comes straight from a web server. If it does not arrive, choose “Configure an SMTP server”.', 'sidcraft-botvanguard' ) : '' ) : __( 'The test email could not be sent.', 'sidcraft-botvanguard' ) ) . '</strong>' . ( $t['error'] ? '<br>' . esc_html( $t['error'] ) : '' ) . '</p>' . ( $t['log'] ? '<details><summary>' . esc_html__( 'Server conversation', 'sidcraft-botvanguard' ) . '</summary><pre style="white-space:pre-wrap;max-height:220px;overflow:auto">' . esc_html( $t['log'] ) . '</pre></details>' : '' ) . '</div>';
			}
			$last = get_option( 'sidcraft_botshield_mail_last' );
			if ( is_array( $last ) ) { echo '<p style="background:#f6f7f7;border-left:4px solid ' . ( $last['ok'] ? '#00a32a' : '#d63638' ) . ';padding:8px 12px">' . esc_html( sprintf( /* translators: 1: time ago 2: recipient 3: subject 4: result 5: sent through */ __( 'Last email Sidcraft BotVanguard sent: %1$s ago, to %2$s (“%3$s”), %4$s, through %5$s.', 'sidcraft-botvanguard' ), human_time_diff( (int) $last['time'] ), $last['to'], $last['subject'], $last['ok'] ? __( 'accepted by the mail system', 'sidcraft-botvanguard' ) : __( 'FAILED', 'sidcraft-botvanguard' ) . ( $last['error'] ? ': ' . $last['error'] : '' ), $last['via'] ) ) . '</p>'; }
			echo '<p>' . esc_html__( 'Login codes are sent by email. Choose how this site sends mail. If codes never arrive, your hosting probably blocks PHP mail: use an SMTP server instead (your host’s, Gmail, Brevo, Mailgun, Amazon SES…).', 'sidcraft-botvanguard' ) . '</p>';
			echo '<p><label><strong>' . esc_html__( 'Send login codes to', 'sidcraft-botvanguard' ) . '</strong> <input type="email" name="' . esc_attr( $O ) . '[tfa_email_to]" value="' . esc_attr( $s['tfa_email_to'] ) . '" class="regular-text" placeholder="' . esc_attr( wp_get_current_user()->user_email ) . '"></label><br><span class="description">' . esc_html__( 'Leave empty to send each user’s code to the email address on their own profile. Fill it in to send every email code to this one address instead (handy when several people share one login, or a profile address is wrong).', 'sidcraft-botvanguard' ) . '</span></p>';
			echo '<p><label><input type="radio" name="' . esc_attr( $O ) . '[mail_mode]" value="php" ' . checked( 'php', $s['mail_mode'], false ) . '> <strong>' . esc_html__( 'Use PHP mailer (WordPress default)', 'sidcraft-botvanguard' ) . '</strong></label><br><label><input type="radio" name="' . esc_attr( $O ) . '[mail_mode]" value="smtp" ' . checked( 'smtp', $s['mail_mode'], false ) . '> <strong>' . esc_html__( 'Configure an SMTP server', 'sidcraft-botvanguard' ) . '</strong></label></p>';
			echo '<table class="form-table" role="presentation" style="margin-top:0">';
			$row = function ( $label, $html ) { echo '<tr><th scope="row" style="width:190px">' . esc_html( $label ) . '</th><td>' . wp_kses( $html, array( 'input' => array( 'type' => array(), 'name' => array(), 'value' => array(), 'class' => array(), 'checked' => array(), 'autocomplete' => array(), 'placeholder' => array(), 'min' => array(), 'max' => array(), 'readonly' => array(), 'disabled' => array(), 'id' => array() ), 'button' => array( 'type' => array(), 'class' => array(), 'id' => array() ), 'span' => array( 'id' => array(), 'class' => array(), 'hidden' => array() ), 'select' => array( 'name' => array() ), 'option' => array( 'value' => array(), 'selected' => array() ), 'label' => array(), 'p' => array( 'class' => array() ), 'br' => array(), 'code' => array() ) ) . '</td></tr>'; };
			$row( __( 'SMTP server', 'sidcraft-botvanguard' ), '<input type="text" name="' . esc_attr( $O ) . '[smtp_host]" value="' . esc_attr( $s['smtp_host'] ) . '" class="regular-text" placeholder="smtp.example.com" autocomplete="off">' );
			$sec = ''; foreach ( array( 'tls' => __( 'TLS / STARTTLS (port 587)', 'sidcraft-botvanguard' ), 'ssl' => __( 'SSL (port 465)', 'sidcraft-botvanguard' ), 'none' => __( 'None (port 25, not recommended)', 'sidcraft-botvanguard' ) ) as $k => $l ) { $sec .= '<option value="' . esc_attr( $k ) . '"' . selected( $s['smtp_secure'], $k, false ) . '>' . esc_html( $l ) . '</option>'; }
			$row( __( 'Encryption and port', 'sidcraft-botvanguard' ), '<select name="' . esc_attr( $O ) . '[smtp_secure]">' . $sec . '</select> <input type="number" min="1" max="65535" name="' . esc_attr( $O ) . '[smtp_port]" value="' . (int) $s['smtp_port'] . '" class="small-text">' );
			$row( __( 'Authentication', 'sidcraft-botvanguard' ), '<label><input type="checkbox" name="' . esc_attr( $O ) . '[smtp_auth]" value="1" ' . checked( ! empty( $s['smtp_auth'] ), true, false ) . '> ' . esc_html__( 'The server needs a user name and password', 'sidcraft-botvanguard' ) . '</label>' );
			$row( __( 'User name', 'sidcraft-botvanguard' ), '<input type="text" name="' . esc_attr( $O ) . '[smtp_user]" value="' . esc_attr( $s['smtp_user'] ) . '" class="regular-text" autocomplete="off">' );
			$const = defined( 'SIDCRAFT_BOTSHIELD_SMTP_PASS' ) && '' !== SIDCRAFT_BOTSHIELD_SMTP_PASS;
			if ( $const ) { $pwh = '<input type="text" value="' . esc_attr( '••••••••' ) . '" class="regular-text" readonly disabled> <span class="description">' . esc_html__( 'Set in wp-config.php (SIDCRAFT_BOTSHIELD_SMTP_PASS).', 'sidcraft-botvanguard' ) . '</span>'; }
			elseif ( '' !== $s['smtp_pass'] ) {
				$pwh = '<span id="sbs-pw-saved"><input type="text" value="' . esc_attr( '••••••••••' ) . '" class="regular-text" readonly disabled> <button type="button" class="button" id="sbs-pw-change">' . esc_html__( 'Change password', 'sidcraft-botvanguard' ) . '</button> <label><input type="checkbox" name="' . esc_attr( $O ) . '[smtp_forget]" value="1"> ' . esc_html__( 'Forget it', 'sidcraft-botvanguard' ) . '</label><br><span class="description">' . esc_html__( 'A password is saved (encrypted). It stays until you change it.', 'sidcraft-botvanguard' ) . '</span></span>'
					. '<span id="sbs-pw-new" hidden><input type="password" name="' . esc_attr( $O ) . '[smtp_pass]" value="" class="regular-text" autocomplete="new-password" disabled> <input type="hidden" name="' . esc_attr( $O ) . '[smtp_pass_change]" value="1" disabled></span>';
			} else { $pwh = '<input type="password" name="' . esc_attr( $O ) . '[smtp_pass]" value="" class="regular-text" autocomplete="new-password" readonly id="sbs-pw-first">'; }
			wp_register_script( 'sidcraft-botshield-mailpw', false, array(), BOTVANGUARD_VERSION, true ); wp_enqueue_script( 'sidcraft-botshield-mailpw' );
			wp_add_inline_script( 'sidcraft-botshield-mailpw', "(function(){var b=document.getElementById('sbs-pw-change'),f=document.getElementById('sbs-pw-first');if(b){b.addEventListener('click',function(){document.getElementById('sbs-pw-saved').hidden=true;var n=document.getElementById('sbs-pw-new');n.hidden=false;n.querySelectorAll('input').forEach(function(i){i.disabled=false;});n.querySelector('input[type=password]').focus();});}if(f){f.addEventListener('focus',function(){f.removeAttribute('readonly');});}})();" );
			$row( __( 'Password', 'sidcraft-botvanguard' ), $pwh . '<p class="description">' . esc_html__( 'Or put define( \'SIDCRAFT_BOTSHIELD_SMTP_PASS\', \'your-password\' ); in wp-config.php and keep it out of the database.', 'sidcraft-botvanguard' ) . '</p>' );
			$row( __( 'From address and name', 'sidcraft-botvanguard' ), '<input type="text" name="' . esc_attr( $O ) . '[mail_from]" value="' . esc_attr( $s['mail_from'] ) . '" class="regular-text" placeholder="no-reply@yoursite.com"> <input type="text" name="' . esc_attr( $O ) . '[mail_from_name]" value="' . esc_attr( $s['mail_from_name'] ) . '" class="regular-text" placeholder="' . esc_attr( get_bloginfo( 'name' ) ) . '"><p class="description">' . esc_html__( 'Many SMTP servers only accept a From address on their own domain. Leave empty to keep WordPress’s default.', 'sidcraft-botvanguard' ) . '</p>' );
			$row( __( 'Used for', 'sidcraft-botvanguard' ), '<label><input type="radio" name="' . esc_attr( $O ) . '[mail_scope]" value="botshield" ' . checked( 'botshield', $s['mail_scope'], false ) . '> ' . esc_html__( 'Sidcraft BotVanguard emails only (login codes, alerts)', 'sidcraft-botvanguard' ) . '</label><br><label><input type="radio" name="' . esc_attr( $O ) . '[mail_scope]" value="all" ' . checked( 'all', $s['mail_scope'], false ) . '> ' . esc_html__( 'Every email this site sends', 'sidcraft-botvanguard' ) . '</label>' );
			echo '</table>';
			wp_nonce_field( 'sidcraft_botshield_mail_test', 'sbs_mail_nonce' );
			echo '<p><button type="submit" class="button" name="action" value="sidcraft_botshield_mail_test" formaction="' . esc_url( admin_url( 'admin-post.php' ) ) . '" formnovalidate>' . esc_html__( 'Send a test email to me', 'sidcraft-botvanguard' ) . '</button> <span class="description">' . esc_html( sprintf( /* translators: %s: email address */ __( 'Saves the values above, then sends a test to %s.', 'sidcraft-botvanguard' ), wp_get_current_user()->user_email ) ) . '</span></p>';
		} );
		self::box( __( 'Custom login address', 'sidcraft-botvanguard' ), function () use ( $s, $O ) {
			echo '<p>' . esc_html__( 'Move the login page from /wp-admin to an address only you know. Most password-guessing bots go straight to /wp-login.php and /wp-admin, and will get a “not found” page instead.', 'sidcraft-botvanguard' ) . '</p>';
			if ( is_multisite() ) { echo '<p><strong>' . esc_html__( 'Not available on multisite.', 'sidcraft-botvanguard' ) . '</strong></p>'; return; }
			echo '<p><label><input type="checkbox" name="' . esc_attr( $O ) . '[url_on]" value="1" ' . checked( ! empty( $s['url_on'] ), true, false ) . '> <strong>' . esc_html__( 'Use a custom login address', 'sidcraft-botvanguard' ) . '</strong></label></p>';
			echo '<p>' . esc_html( trailingslashit( home_url() ) ) . ' <input type="text" name="' . esc_attr( $O ) . '[url_slug]" value="' . esc_attr( $s['url_slug'] ) . '" placeholder="mysecret" pattern="[a-zA-Z0-9][a-zA-Z0-9_\-]{2,39}" style="width:200px"> <span class="description">' . esc_html__( 'Letters, numbers, - and _. At least 3 characters.', 'sidcraft-botvanguard' ) . '</span></p>';
			echo '<p>' . esc_html__( 'Visitors who open /wp-login.php or /wp-admin:', 'sidcraft-botvanguard' ) . ' <select name="' . esc_attr( $O ) . '[url_redirect]"><option value="404" ' . selected( $s['url_redirect'], '404', false ) . '>' . esc_html__( 'see a “page not found”', 'sidcraft-botvanguard' ) . '</option><option value="home" ' . selected( $s['url_redirect'], 'home', false ) . '>' . esc_html__( 'go to the home page', 'sidcraft-botvanguard' ) . '</option><option value="custom" ' . selected( $s['url_redirect'], 'custom', false ) . '>' . esc_html__( 'go to this address:', 'sidcraft-botvanguard' ) . '</option></select> <input type="url" name="' . esc_attr( $O ) . '[url_custom]" value="' . esc_attr( $s['url_custom'] ) . '" placeholder="https://example.com/oops" style="width:260px"></p>';
			echo '<p><label><input type="checkbox" name="' . esc_attr( $O ) . '[url_block]" value="1" ' . checked( ! empty( $s['url_block'] ), true, false ) . '> ' . esc_html__( 'Block an address that opens the old login addresses', 'sidcraft-botvanguard' ) . '</label><br>' . esc_html__( 'Block after', 'sidcraft-botvanguard' ) . ' <input type="number" class="small-text" min="1" max="100" name="' . esc_attr( $O ) . '[url_attempts]" value="' . (int) $s['url_attempts'] . '"> ' . esc_html__( 'tries within', 'sidcraft-botvanguard' ) . ' <input type="number" class="small-text" min="1" max="1440" name="' . esc_attr( $O ) . '[url_minutes]" value="' . (int) $s['url_minutes'] . '"> ' . esc_html__( 'minutes, for', 'sidcraft-botvanguard' ) . ' <input type="number" class="small-text" min="0" max="3650" name="' . esc_attr( $O ) . '[url_days]" value="' . (int) $s['url_days'] . '"> ' . esc_html__( 'days (0 = block for good). Counts /wp-login.php and /wp-admin tries by visitors who are not logged in; your own addresses are never blocked.', 'sidcraft-botvanguard' ) . '</p>';
			if ( $s['url_on'] && '' !== $s['url_slug'] ) { echo '<p style="background:#edfaef;border-left:4px solid #00a32a;padding:8px 12px"><strong>' . esc_html__( 'Your login address:', 'sidcraft-botvanguard' ) . '</strong> <a href="' . esc_url( home_url( '/' . $s['url_slug'] . '/' ) ) . '">' . esc_html( home_url( '/' . $s['url_slug'] . '/' ) ) . '</a></p>'; }
			echo '<p class="description">' . esc_html__( 'Write the address down: after saving, it is also emailed to the site administrator. Logged-in users are not affected, and admin-ajax.php keeps working for the front end. If you forget the address, add define( \'SIDCRAFT_BOTSHIELD_LOGIN_URL_OFF\', true ); to wp-config.php, or rename this plugin’s folder over FTP.', 'sidcraft-botvanguard' ) . '</p>';
		} );
		submit_button( __( 'Save login options', 'sidcraft-botvanguard' ) ); echo '</form>';
	}

	// =========================================================== Scan tab
	private static function sev_style( $s ) { $c = array( 'critical' => '#b32d2e', 'high' => '#d63638', 'medium' => '#bd5b00', 'low' => '#646970' ); return 'display:inline-block;min-width:62px;text-align:center;padding:2px 8px;border-radius:10px;color:#fff;font-size:12px;background:' . ( $c[ $s ] ?? '#646970' ); }

	public static function scan_tab( $base ) {
		$st = Botvanguard_Scanner::state(); $running = 'running' === $st['status'];
		$f = Botvanguard_Scanner::findings();
		$view = isset( $_GET['view'] ) ? sanitize_key( wp_unslash( $_GET['view'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only.
		if ( '' !== $view && isset( $f[ $view ] ) ) { self::file_view( $f[ $view ], $base ); return; }
		self::notice();
		echo '<p>' . esc_html__( 'Looks for hacked or changed WordPress files, malware and backdoors, injected content, exposed backup files, out-of-date software and weak passwords. The scan works in short steps and keeps going in the background if you close this page.', 'sidcraft-botvanguard' ) . '</p>';
		echo '<p><a href="#sbs-quarantine">' . esc_html( sprintf( /* translators: %d: number of files */ __( 'Quarantined files (%d): restore or delete', 'sidcraft-botvanguard' ), count( Botvanguard_Scanner::quarantined() ) ) ) . '</a></p>';
		echo '<div style="background:#fff;border:1px solid #c3c4c7;border-radius:6px;padding:14px 18px;margin:14px 0">';
		echo '<p style="margin-top:0"><button id="sbs-scan-btn" class="button button-primary button-hero" data-running="' . ( $running ? '1' : '0' ) . '">' . esc_html( $running ? __( 'Stop scan', 'sidcraft-botvanguard' ) : __( 'Start scan', 'sidcraft-botvanguard' ) ) . '</button> <span id="sbs-scan-label" style="margin-left:10px">';
		if ( $running ) { echo esc_html__( 'Scanning…', 'sidcraft-botvanguard' ); } elseif ( $st['finished'] ) { echo esc_html( sprintf( /* translators: %s: time */ __( 'Last scan finished %s ago.', 'sidcraft-botvanguard' ), human_time_diff( $st['finished'] ) ) ); } else { echo esc_html__( 'No scan yet.', 'sidcraft-botvanguard' ); }
		echo '</span></p><div style="background:#f0f0f1;border-radius:4px;height:14px;overflow:hidden;' . ( $running ? '' : 'display:none' ) . '" id="sbs-bar-wrap"><div id="sbs-bar" style="height:14px;background:#2271b1;width:' . (int) Botvanguard_Scanner::progress( $st ) . '%;transition:width .4s"></div></div>';
		echo '<ul id="sbs-scan-log" style="margin:10px 0 0;color:#50575e;font-size:12px">'; foreach ( array_slice( $st['log'], -6 ) as $l ) { echo '<li>' . esc_html( $l[1] ) . '</li>'; } echo '</ul></div>';
		self::scan_script();
		// Summary + results.
		$counts = array( 'critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0 ); foreach ( $f as $x ) { $counts[ $x['sev'] ]++; }
		echo '<h2>' . esc_html__( 'Results', 'sidcraft-botvanguard' ) . '</h2><p>';
		foreach ( $counts as $k => $n ) { echo '<span style="' . esc_attr( self::sev_style( $k ) ) . '">' . esc_html( ucfirst( $k ) . ' ' . $n ) . '</span> '; }
		echo '</p>';
		if ( ! $f ) { echo '<p>' . esc_html( $st['finished'] ? __( 'Nothing found. Your site looks clean.', 'sidcraft-botvanguard' ) : __( 'Run a scan to see results.', 'sidcraft-botvanguard' ) ) . '</p>'; }
		else {
			uasort( $f, function ( $a, $b ) { return Botvanguard_Scanner::SEV[ $b['sev'] ] <=> Botvanguard_Scanner::SEV[ $a['sev'] ]; } );
			$qa = count( Botvanguard_Scanner::quarantinable() );
			if ( $qa ) { echo '<p><a class="button" onclick="return confirm(\'' . esc_js( sprintf( /* translators: %d: number of files */ __( 'Move all %d flagged files into quarantine? You can restore any of them from the Quarantine list. Files that belong to your theme or a plugin may stop the site working until you restore them.', 'sidcraft-botvanguard' ), $qa ) ) . '\')" href="' . esc_url( wp_nonce_url( admin_url( 'admin-post.php?action=sidcraft_botshield_finding&act=quarantine_all' ), 'sidcraft_botshield_finding' ) ) . '">' . esc_html( sprintf( /* translators: %d: number of files */ __( 'Quarantine all (%d)', 'sidcraft-botvanguard' ), $qa ) ) . '</a> <span class="description">' . esc_html__( 'Moves every flagged file that can be removed from here. Core files with bad code are skipped: use Repair for those.', 'sidcraft-botvanguard' ) . '</span></p>'; }
			echo '<table class="widefat striped"><thead><tr><th style="width:80px">' . esc_html__( 'Severity', 'sidcraft-botvanguard' ) . '</th><th>' . esc_html__( 'Result', 'sidcraft-botvanguard' ) . '</th><th style="width:300px">' . esc_html__( 'What you can do', 'sidcraft-botvanguard' ) . '</th></tr></thead><tbody>';
			foreach ( $f as $id => $x ) {
				echo '<tr><td><span style="' . esc_attr( self::sev_style( $x['sev'] ) ) . '">' . esc_html( $x['sev'] ) . '</span></td><td><strong>' . esc_html( $x['title'] ) . '</strong>';
				if ( '' !== $x['detail'] ) { echo '<br><span class="description">' . esc_html( $x['detail'] ) . '</span>'; }
				if ( '' !== $x['rel'] && false === strpos( (string) $x['detail'], $x['rel'] ) ) { echo '<br><code style="font-size:12px;word-break:break-all">' . esc_html( $x['rel'] ) . '</code>'; }
				if ( ! empty( $x['extra']['snippet'] ) ) { echo '<br><code style="font-size:11px;word-break:break-all">' . esc_html( $x['extra']['snippet'] ) . '</code>'; }
				echo '</td><td>' . wp_kses( self::finding_links( $id, $x, $base ), array( 'a' => array( 'href' => array(), 'onclick' => array() ), 'em' => array() ) ) . '</td></tr>';
			}
			echo '</tbody></table>';
		}
		self::quarantine_box( $base );
		// Options.
		self::scan_options();
	}

	public static function notice() { $ok = get_transient( 'sidcraft_botshield_notice_ok' ); if ( $ok ) { echo '<div class="notice notice-success is-dismissible"><p>' . esc_html( $ok ) . '</p></div>'; delete_transient( 'sidcraft_botshield_notice_ok' ); } $n = get_transient( 'sidcraft_botshield_notice' ); if ( $n ) { echo '<div class="notice notice-error"><p>' . esc_html( $n ) . '</p></div>'; delete_transient( 'sidcraft_botshield_notice' ); } if ( isset( $_GET['sbs_ok'] ) ) { echo '<div class="notice notice-success is-dismissible"><p>' . esc_html__( 'Done.', 'sidcraft-botvanguard' ) . '</p></div>'; } } // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display only.

	private static function finding_links( $id, $x, $base ) {
		$act = function ( $a, $label, $confirm = '' ) use ( $id ) { $u = wp_nonce_url( admin_url( 'admin-post.php?action=sidcraft_botshield_finding&act=' . $a . '&id=' . rawurlencode( $id ) ), 'sidcraft_botshield_finding' ); return '<a href="' . esc_url( $u ) . '"' . ( '' !== $confirm ? ' onclick="return confirm(\'' . esc_js( $confirm ) . '\')"' : '' ) . '>' . esc_html( $label ) . '</a>'; };
		$out = array();
		if ( '' !== $x['rel'] && '' !== Botvanguard_Scanner::safe_path( $x['rel'] ) ) { $out[] = '<a href="' . esc_url( add_query_arg( array( 'tab' => 'scan', 'view' => $id ), $base ) ) . '">' . esc_html__( 'View file', 'sidcraft-botvanguard' ) . '</a>'; }
		if ( '' !== $x['rel'] && in_array( $x['type'], array( 'malware', 'plugin_modified', 'plugin_unknown', 'core_modified', 'core_missing', 'plugin_missing' ), true ) && ( Botvanguard_Baseline::eligible( $x['rel'] ) || Botvanguard_Scanner::is_core_path( $x['rel'] ) ) ) { $out[] = '<a href="' . esc_url( add_query_arg( 'bv_diff', rawurlencode( $x['rel'] ), admin_url( 'admin.php?page=botvanguard-response' ) ) ) . '">' . esc_html__( 'Show changes', 'sidcraft-botvanguard' ) . '</a>'; }
		if ( ! empty( $x['extra']['repair'] ) ) { $out[] = $act( 'repair', __( 'Repair (restore the official file)', 'sidcraft-botvanguard' ), __( 'Replace this file with the official copy from WordPress.org?', 'sidcraft-botvanguard' ) ); }
		if ( in_array( $x['type'], array( 'malware', 'upload_php', 'image_php', 'config_file', 'core_unknown', 'plugin_unknown' ), true ) && '' !== $x['rel'] ) {
			if ( '' === Botvanguard_Scanner::removal_block( $x ) ) { $out[] = $act( 'quarantine', __( 'Quarantine (can be undone)', 'sidcraft-botvanguard' ), __( 'Move this file out of the site into quarantine? You can put it back from the Quarantine list. If it is part of your theme or a plugin the site may stop working until you restore it.', 'sidcraft-botvanguard' ) ); }
			elseif ( 'malware' === $x['type'] && Botvanguard_Scanner::is_core_path( $x['rel'] ) ) { $out[] = '<em>' . esc_html__( 'Core file: use Repair on the matching “core file was modified” result', 'sidcraft-botvanguard' ) . '</em>'; }
		}
		if ( ! empty( $x['extra']['post'] ) ) { $out[] = '<a href="' . esc_url( get_edit_post_link( (int) $x['extra']['post'], 'raw' ) ) . '">' . esc_html__( 'Edit post', 'sidcraft-botvanguard' ) . '</a>'; }
		if ( ! empty( $x['extra']['comment'] ) ) { $out[] = '<a href="' . esc_url( admin_url( 'comment.php?action=editcomment&c=' . (int) $x['extra']['comment'] ) ) . '">' . esc_html__( 'Edit comment', 'sidcraft-botvanguard' ) . '</a>'; }
		if ( ! empty( $x['extra']['link'] ) ) { $out[] = '<a href="' . esc_url( $x['extra']['link'] ) . '">' . esc_html__( 'Open', 'sidcraft-botvanguard' ) . '</a>'; }
		$out[] = $act( 'ignore', __( 'Ignore', 'sidcraft-botvanguard' ), __( 'Never show this result again?', 'sidcraft-botvanguard' ) );
		$out[] = $act( 'dismiss', __( 'Mark as fixed', 'sidcraft-botvanguard' ) );
		return implode( ' · ', $out );
	}

	private static function file_view( $x, $base ) {
		echo '<p><a href="' . esc_url( add_query_arg( 'tab', 'scan', $base ) ) . '">&larr; ' . esc_html__( 'Back to results', 'sidcraft-botvanguard' ) . '</a></p>';
		$abs = Botvanguard_Scanner::safe_path( $x['rel'] );
		echo '<h2>' . esc_html( $x['rel'] ) . '</h2><p><strong>' . esc_html( $x['title'] ) . '</strong><br><span class="description">' . esc_html( $x['detail'] ) . '</span></p>';
		if ( '' === $abs ) { echo '<p>' . esc_html__( 'The file is not there any more.', 'sidcraft-botvanguard' ) . '</p>'; return; }
		$size = filesize( $abs ); $txt = (string) file_get_contents( $abs, false, null, 0, 400000 ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		$lines = preg_split( '/\R/', $txt ); $hl = (int) ( $x['extra']['line'] ?? 0 ); $from = 0; $to = count( $lines );
		if ( $to > 600 ) { $from = max( 0, $hl - 150 ); $to = min( $to, $from + 300 ); }
		echo '<p class="description">' . esc_html( sprintf( /* translators: 1: size 2: first line 3: last line */ __( 'Size %1$s. Showing lines %2$d to %3$d.', 'sidcraft-botvanguard' ), size_format( $size ), $from + 1, $to ) ) . '</p>';
		echo '<div style="background:#fff;border:1px solid #c3c4c7;overflow:auto;max-height:640px"><table style="border-collapse:collapse;font:12px/1.5 monospace;width:100%">';
		for ( $i = $from; $i < $to; $i++ ) { $on = ( $i + 1 === $hl ); echo '<tr style="' . ( $on ? 'background:#fcf0f1' : '' ) . '"><td style="text-align:right;padding:0 8px;color:#8c8f94;user-select:none;vertical-align:top;border-right:1px solid #dcdcde">' . (int) ( $i + 1 ) . '</td><td style="padding:0 8px;white-space:pre-wrap;word-break:break-all">' . esc_html( $lines[ $i ] ) . '</td></tr>'; }
		echo '</table></div>';
	}

	/** One "block after N things in M minutes for D days" row. */
	private static function limit_row( $O, $p, $s, $label, $what, $help ) {
		echo '<p><label><input type="checkbox" name="' . esc_attr( $O ) . '[' . esc_attr( $p ) . '_on]" value="1" ' . checked( ! empty( $s[ $p . '_on' ] ), true, false ) . '> <strong>' . esc_html( $label ) . '</strong></label><br>';
		$name = function ( $suffix ) use ( $O, $p ) { return sprintf( '%1$s[%2$s_%3$s]', $O, $p, $suffix ); };
		$attempts = (int) $s[ $p . '_attempts' ]; $minutes = (int) $s[ $p . '_minutes' ]; $days = (int) $s[ $p . '_days' ];
		echo esc_html__( 'Block after', 'sidcraft-botvanguard' ) . ' <input type="number" class="small-text" min="1" max="100" name="' . esc_attr( $name( 'attempts' ) ) . '" value="' . esc_attr( $attempts ) . '"> ' . esc_html( $what ) . ' ' . esc_html__( 'within', 'sidcraft-botvanguard' ) . ' <input type="number" class="small-text" min="1" max="1440" name="' . esc_attr( $name( 'minutes' ) ) . '" value="' . esc_attr( $minutes ) . '"> ' . esc_html__( 'minutes, for', 'sidcraft-botvanguard' ) . ' <input type="number" class="small-text" min="0" max="3650" name="' . esc_attr( $name( 'days' ) ) . '" value="' . esc_attr( $days ) . '"> ' . esc_html__( 'days (0 = for good).', 'sidcraft-botvanguard' ) . '<br><span class="description">' . esc_html( $help ) . '</span></p>';
	}

	private static function quarantine_box( $base ) {
		$q = Botvanguard_Scanner::quarantined();
		echo '<h2 id="sbs-quarantine" style="margin-top:30px">' . esc_html( sprintf( /* translators: %d: number of files */ __( 'Quarantine (%d)', 'sidcraft-botvanguard' ), count( $q ) ) ) . '</h2>';
		if ( ! $q ) { echo '<p class="description">' . esc_html__( 'No files are in quarantine. When you quarantine a flagged file it appears here, and you can restore or delete it.', 'sidcraft-botvanguard' ) . '</p>'; return; }
		echo '<p class="description">' . esc_html__( 'Files moved out of the site. They cannot run here. If the site broke after you quarantined one, restore it.', 'sidcraft-botvanguard' ) . '</p>';
		echo '<p><a class="button" style="color:#b32d2e;border-color:#b32d2e" onclick="return confirm(\'' . esc_js( sprintf( /* translators: %d: number of files */ __( 'Delete all %d quarantined files for good? This cannot be undone.', 'sidcraft-botvanguard' ), count( $q ) ) ) . '\')" href="' . esc_url( wp_nonce_url( admin_url( 'admin-post.php?action=sidcraft_botshield_finding&act=purge_all' ), 'sidcraft_botshield_finding' ) ) . '">' . esc_html( sprintf( /* translators: %d: number of files */ __( 'Delete all quarantined files (%d)', 'sidcraft-botvanguard' ), count( $q ) ) ) . '</a></p>';
		echo '<table class="widefat striped"><thead><tr><th>' . esc_html__( 'File', 'sidcraft-botvanguard' ) . '</th><th>' . esc_html__( 'When', 'sidcraft-botvanguard' ) . '</th><th>' . esc_html__( 'Why', 'sidcraft-botvanguard' ) . '</th><th></th></tr></thead><tbody>';
		foreach ( $q as $qid => $x ) {
			$u = function ( $a ) use ( $qid ) { return wp_nonce_url( admin_url( 'admin-post.php?action=sidcraft_botshield_finding&act=' . $a . '&id=' . rawurlencode( $qid ) ), 'sidcraft_botshield_finding' ); };
			echo '<tr><td><code>' . esc_html( $x['rel'] ) . '</code></td><td>' . esc_html( human_time_diff( $x['time'] ) ) . ' ' . esc_html__( 'ago', 'sidcraft-botvanguard' ) . '</td><td>' . esc_html( $x['title'] ) . '</td><td><a href="' . esc_url( $u( 'restore' ) ) . '">' . esc_html__( 'Restore', 'sidcraft-botvanguard' ) . '</a> · <a href="' . esc_url( $u( 'purge' ) ) . '" onclick="return confirm(\'' . esc_js( __( 'Delete this file for good? It cannot be undone.', 'sidcraft-botvanguard' ) ) . '\')">' . esc_html__( 'Delete for good', 'sidcraft-botvanguard' ) . '</a></td></tr>';
		}
		echo '</tbody></table>';
	}

	private static function scan_options() {
		$o = Botvanguard_ScanSettings::all(); $N = Botvanguard_ScanSettings::OPTION;
		echo '<h2 id="scan-options" style="margin-top:30px">' . esc_html__( 'Scan options', 'sidcraft-botvanguard' ) . '</h2><form method="post" action="options.php">'; settings_fields( 'sidcraft_botshield_scan_group' );
		echo '<div style="background:#fff;border:1px solid #c3c4c7;border-radius:6px;padding:14px 18px">';
		echo '<p><strong>' . esc_html__( 'Scan type', 'sidcraft-botvanguard' ) . '</strong></p>';
		foreach ( Botvanguard_ScanSettings::presets() as $k => $p ) { echo '<p style="margin:3px 0"><label><input type="radio" name="' . esc_attr( $N ) . '[preset]" value="' . esc_attr( $k ) . '" ' . checked( $o['preset'], $k, false ) . '> <strong>' . esc_html( $p['label'] ) . '</strong> — ' . esc_html( $p['desc'] ) . '</label></p>'; }
		echo '<p style="margin:3px 0"><label><input type="radio" name="' . esc_attr( $N ) . '[preset]" value="custom" ' . checked( $o['preset'], 'custom', false ) . '> <strong>' . esc_html__( 'Custom: choose the checks below', 'sidcraft-botvanguard' ) . '</strong></label></p>';
		echo '<p style="margin-top:12px"><strong>' . esc_html__( 'Checks', 'sidcraft-botvanguard' ) . '</strong></p>';
		foreach ( Botvanguard_ScanSettings::check_labels() as $k => $l ) { echo '<label style="display:block;margin:3px 0"><input type="checkbox" name="' . esc_attr( $N ) . '[checks][' . esc_attr( $k ) . ']" value="1" ' . checked( ! empty( $o['checks'][ $k ] ), true, false ) . '> ' . esc_html( $l ) . '</label>'; }
		echo '<p class="description">' . esc_html__( 'The checks are only used with “Custom”. The other types set them for you.', 'sidcraft-botvanguard' ) . '</p>';
		echo '<p style="margin-top:12px"><strong>' . esc_html__( 'Known-malware lookup (abuse.ch MalwareBazaar)', 'sidcraft-botvanguard' ) . '</strong></p>';
		echo '<p><label><input type="checkbox" name="' . esc_attr( $N ) . '[mb_on]" value="1" ' . checked( ! empty( $o['mb_on'] ), true, false ) . '> ' . esc_html__( 'Check files the scan flags against the MalwareBazaar list of known malware', 'sidcraft-botvanguard' ) . '</label></p>';
		echo '<p>' . esc_html__( 'Auth-Key', 'sidcraft-botvanguard' ) . ' <input type="password" autocomplete="off" class="regular-text" name="' . esc_attr( $N ) . '[mb_key]" value="" placeholder="' . esc_attr( '' !== $o['mb_key'] ? __( 'A key is saved. Type a new one to replace it.', 'sidcraft-botvanguard' ) : __( 'Paste your abuse.ch Auth-Key', 'sidcraft-botvanguard' ) ) . '">';
		if ( '' !== $o['mb_key'] ) { echo ' <label><input type="checkbox" name="' . esc_attr( $N ) . '[mb_key_clear]" value="1"> ' . esc_html__( 'Remove the saved key', 'sidcraft-botvanguard' ) . '</label>'; }
		echo '</p><p class="description" style="max-width:760px"><strong>' . esc_html__( 'Licence:', 'sidcraft-botvanguard' ) . '</strong> ' . esc_html__( 'abuse.ch is free for personal and non-commercial use. If you use it for a business or for client sites, abuse.ch says you may need a paid abuse.ch licence: you must get that from abuse.ch yourself (see abuse.ch/terms-of-use). Get a free key at auth.abuse.ch. Only the SHA-256 fingerprint of a file the scan already flagged is sent, never the file, at most 30 files per scan.', 'sidcraft-botvanguard' ) . '</p>';
		$mbe = get_option( 'sidcraft_botshield_mb_err', '' ); if ( is_string( $mbe ) && '' !== $mbe ) { echo '<div class="notice notice-warning inline"><p>' . esc_html__( 'Last problem talking to MalwareBazaar:', 'sidcraft-botvanguard' ) . ' ' . esc_html( $mbe ) . '</p></div>'; }
		echo '<p style="margin-top:12px"><strong>' . esc_html__( 'Resource use', 'sidcraft-botvanguard' ) . '</strong></p>';
		echo '<p>' . esc_html__( 'Skip files larger than', 'sidcraft-botvanguard' ) . ' <input type="number" class="small-text" min="1" max="20" name="' . esc_attr( $N ) . '[max_mb]" value="' . (int) $o['max_mb'] . '"> MB. ' . esc_html__( 'Work in steps of', 'sidcraft-botvanguard' ) . ' <input type="number" class="small-text" min="4" max="30" name="' . esc_attr( $N ) . '[tick_sec]" value="' . (int) $o['tick_sec'] . '"> ' . esc_html__( 'seconds (lower it on slow, shared hosting).', 'sidcraft-botvanguard' ) . '</p>';
		echo '<p><strong>' . esc_html__( 'Do not scan these paths', 'sidcraft-botvanguard' ) . '</strong><br><textarea name="' . esc_attr( $N ) . '[skip_paths]" rows="3" cols="60" placeholder="wp-content/cache/*&#10;wp-content/plugins/my-big-plugin/*">' . esc_textarea( $o['skip_paths'] ) . '</textarea><br><span class="description">' . esc_html__( 'One pattern per line, relative to the WordPress folder; * matches anything.', 'sidcraft-botvanguard' ) . '</span></p>';
		echo '<p style="margin-top:12px"><strong>' . esc_html__( 'Schedule', 'sidcraft-botvanguard' ) . '</strong></p><p><select name="' . esc_attr( $N ) . '[schedule]"><option value="off" ' . selected( $o['schedule'], 'off', false ) . '>' . esc_html__( 'Only when I start it', 'sidcraft-botvanguard' ) . '</option><option value="daily" ' . selected( $o['schedule'], 'daily', false ) . '>' . esc_html__( 'Every day', 'sidcraft-botvanguard' ) . '</option><option value="weekly" ' . selected( $o['schedule'], 'weekly', false ) . '>' . esc_html__( 'Every week on', 'sidcraft-botvanguard' ) . '</option></select> <select name="' . esc_attr( $N ) . '[weekday]">';
		global $wp_locale;
		foreach ( array( 1, 2, 3, 4, 5, 6, 0 ) as $d ) { $dl = $wp_locale->get_weekday( $d ); echo '<option value="' . (int) $d . '" ' . selected( (int) $o['weekday'], $d, false ) . '>' . esc_html( $dl ) . '</option>'; }
		echo '</select> ' . esc_html__( 'at', 'sidcraft-botvanguard' ) . ' <select name="' . esc_attr( $N ) . '[hour]">'; for ( $h = 0; $h < 24; $h++ ) { echo '<option value="' . (int) $h . '" ' . selected( (int) $o['hour'], $h, false ) . '>' . esc_html( sprintf( '%02d:00', $h ) ) . '</option>'; } echo '</select> <span class="description">' . esc_html__( '(site time; uses WP-Cron, so it needs some visits to the site)', 'sidcraft-botvanguard' ) . '</span></p>';
		echo '<p style="margin-top:12px"><strong>' . esc_html__( 'Email alerts', 'sidcraft-botvanguard' ) . '</strong></p><p><label><input type="checkbox" name="' . esc_attr( $N ) . '[email_on]" value="1" ' . checked( ! empty( $o['email_on'] ), true, false ) . '> ' . esc_html__( 'Email me when a scan finds new problems of level', 'sidcraft-botvanguard' ) . '</label> <select name="' . esc_attr( $N ) . '[email_level]">';
		foreach ( array( 'critical' => __( 'critical', 'sidcraft-botvanguard' ), 'high' => __( 'high or worse', 'sidcraft-botvanguard' ), 'medium' => __( 'medium or worse', 'sidcraft-botvanguard' ), 'low' => __( 'any', 'sidcraft-botvanguard' ) ) as $k => $l ) { echo '<option value="' . esc_attr( $k ) . '" ' . selected( $o['email_level'], $k, false ) . '>' . esc_html( $l ) . '</option>'; }
		echo '</select> ' . esc_html__( 'to', 'sidcraft-botvanguard' ) . ' <input type="email" name="' . esc_attr( $N ) . '[email_to]" value="' . esc_attr( $o['email_to'] ) . '" placeholder="' . esc_attr( get_option( 'admin_email' ) ) . '"></p>';
		echo '</div>'; submit_button( __( 'Save scan options', 'sidcraft-botvanguard' ) ); echo '</form>';
	}

	private static function scan_script() {
		wp_register_script( 'sidcraft-botshield-scan', false, array(), BOTVANGUARD_VERSION, true ); wp_enqueue_script( 'sidcraft-botshield-scan' );
		$cfg = wp_json_encode( array( 'ajax' => admin_url( 'admin-ajax.php' ), 'nonce' => wp_create_nonce( 'sidcraft_botshield_scan' ), 'running' => 'running' === Botvanguard_Scanner::state()['status'], 'stop' => __( 'Stop scan', 'sidcraft-botvanguard' ), 'start' => __( 'Start scan', 'sidcraft-botvanguard' ) ) );
		wp_add_inline_script( 'sidcraft-botshield-scan', '(function(){var C=' . $cfg . ',b=document.getElementById("sbs-scan-btn");if(!b)return;var l=document.getElementById("sbs-scan-label"),bar=document.getElementById("sbs-bar"),wrap=document.getElementById("sbs-bar-wrap"),log=document.getElementById("sbs-scan-log"),busy=false,stopped=false;' .
			'function post(op){var d=new URLSearchParams();d.set("action","sidcraft_botshield_scan");d.set("op",op);d.set("_ajax_nonce",C.nonce);return fetch(C.ajax,{method:"POST",credentials:"same-origin",body:d}).then(function(r){return r.json()});}' .
			'function show(s){if(!s||!s.data)return s;s=s.data;wrap.style.display="block";bar.style.width=s.progress+"%";l.textContent=s.label;log.innerHTML="";(s.log||[]).forEach(function(x){var li=document.createElement("li");li.textContent=x;log.appendChild(li);});return s;}' .
			'function loop(){if(stopped)return;post("tick").then(show).then(function(s){if(!s)return;if(s.status==="running"){setTimeout(loop,300);}else{location.reload();}}).catch(function(){setTimeout(loop,3000);});}' .
			'b.addEventListener("click",function(e){e.preventDefault();if(b.dataset.running==="1"){stopped=true;post("stop").then(function(){location.reload();});return;}b.disabled=true;post("start").then(show).then(function(){b.disabled=false;b.dataset.running="1";b.textContent=C.stop;stopped=false;loop();});});' .
			'if(C.running){b.dataset.running="1";loop();}})();' );
	}

	public static function ajax() {
		self::cap(); check_ajax_referer( 'sidcraft_botshield_scan' );
		$op = isset( $_POST['op'] ) ? sanitize_key( wp_unslash( $_POST['op'] ) ) : '';
		if ( 'start' === $op ) { $st = Botvanguard_Scanner::start(); }
		elseif ( 'stop' === $op ) { $st = Botvanguard_Scanner::stop(); }
		elseif ( 'tick' === $op ) { $st = Botvanguard_Scanner::tick(); }
		else { $st = Botvanguard_Scanner::state(); }
		$stage = $st['stages'][ $st['si'] ] ?? '';
		wp_send_json_success( array( 'status' => $st['status'], 'progress' => Botvanguard_Scanner::progress( $st ), 'label' => 'running' === $st['status'] ? Botvanguard_Scanner::stage_label( $stage ) . '…' : ( 'done' === $st['status'] ? __( 'Scan finished.', 'sidcraft-botvanguard' ) : __( 'Not running.', 'sidcraft-botvanguard' ) ), 'log' => array_map( function ( $x ) { return $x[1]; }, array_slice( $st['log'], -6 ) ) ) );
	}

	public static function finding_action() {
		self::cap(); check_admin_referer( 'sidcraft_botshield_finding' );
		$act = isset( $_GET['act'] ) ? sanitize_key( wp_unslash( $_GET['act'] ) ) : ''; $id = isset( $_GET['id'] ) ? sanitize_key( wp_unslash( $_GET['id'] ) ) : '';
		$err = '';
		if ( 'ignore' === $act ) { Botvanguard_Scanner::ignore( $id ); }
		elseif ( 'dismiss' === $act ) { Botvanguard_Scanner::remove_finding( $id ); }
		elseif ( 'quarantine' === $act ) { $err = Botvanguard_Scanner::quarantine_file( $id ); }
		elseif ( 'restore' === $act ) { $err = Botvanguard_Scanner::restore_file( $id ); }
		elseif ( 'purge' === $act ) { $err = Botvanguard_Scanner::purge_file( $id ); }
		elseif ( 'quarantine_all' === $act ) { list( $m, $x ) = Botvanguard_Scanner::quarantine_all(); set_transient( 'sidcraft_botshield_notice_ok', sprintf( /* translators: 1: files moved 2: files that could not be moved */ __( '%1$d files were moved to quarantine. %2$d could not be moved.', 'sidcraft-botvanguard' ), $m, $x ), 60 ); }
		elseif ( 'purge_all' === $act ) { $n = Botvanguard_Scanner::purge_all(); set_transient( 'sidcraft_botshield_notice_ok', sprintf( /* translators: %d: number of files */ _n( '%d quarantined file was deleted.', '%d quarantined files were deleted.', $n, 'sidcraft-botvanguard' ), $n ), 60 ); }
		elseif ( 'repair' === $act ) { $err = Botvanguard_Scanner::repair_file( $id ); }
		if ( '' !== $err ) { set_transient( 'sidcraft_botshield_notice', $err, 60 ); self::back( 'scan' ); }
		self::back( 'scan', array( 'sbs_ok' => 1 ) );
	}
}
