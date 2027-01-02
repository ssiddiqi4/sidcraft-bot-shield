<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

/**
 * Settings and features of the Hardening tab: trusted proxies, response headers, file editor, admin address limit,
 * session limits, REST rules by role, firewall learning, CAPTCHA and the options of the new login / activity / file features.
 */
class Botvanguard_Hardening {
	const OPTION = 'sidcraft_botshield_hard';

	public static function defaults() {
		return array(
			'proxy_trusted'  => '',          // proxies whose X-Forwarded-For / CF-Connecting-IP header is believed (empty = Cloudflare ranges and private addresses).
			'learn_days'     => 7,           // days the firewall only learns (0 = enforce at once).
			'learn_critical' => 1,           // block the most specific attack patterns even while learning.
			'hdr_nosniff'    => 1,
			'hdr_xfo'        => 'off',       // off | SAMEORIGIN | DENY
			'hdr_referrer'   => 'strict-origin-when-cross-origin', // off or a Referrer-Policy value.
			'hdr_hsts'       => 0,
			'hdr_hsts_days'  => 180,
			'hdr_hsts_sub'   => 0,
			'hdr_perms'      => '',          // Permissions-Policy, for example: camera=(), microphone=(), geolocation=()
			'hdr_csp'        => '',
			'hdr_csp_report' => 1,           // send the CSP as Report-Only (never blocks anything).
			'no_file_edit'   => 0,           // switch off the theme and plugin file editors.
			'admin_ips'      => '',          // only these addresses may open wp-login.php and /wp-admin/ (empty = everyone).
			'max_sessions'   => 0,           // concurrent logins per user (0 = no limit).
			'rest_roles'     => '',          // lines: /wp/v2/users administrator,editor
			'tfa_api'        => 'allow',     // allow | block: application passwords and REST for users who use two-factor login.
			'pk_login'       => 0,           // sign in with a passkey, without a password.
			'pk_roles'       => array(),     // roles that must register a passkey.
			'captcha'        => 'off',       // off | turnstile | hcaptcha | recaptcha
			'captcha_site'   => '',
			'captcha_secret' => '',
			'captcha_where'  => array( 'login' => 1, 'register' => 1, 'lost' => 1, 'comment' => 1 ),
			'captcha_open'   => 1,           // let people through when the CAPTCHA service cannot be reached.
			'activity_on'    => 1,
			'activity_days'  => 90,
			'alert_admin'    => 1,           // email when an administrator is created or a user becomes one.
			'alert_country'  => 1,           // email when an administrator signs in from a country not seen before.
			'alert_email'    => '',
			'alert_email2'   => '',          // a second address that gets every alert.
			'alert_webhook'  => '',          // https address that receives every alert as a JSON post (Slack, Discord, Teams ...).
			'cloak_on'       => 0,           // fetch pages as a browser, Googlebot, a phone and a visitor from Google, and compare them (daily).
			'cloak_alert'    => 1,
			'base_on'        => 1,           // keep a compressed clean copy of watched plugin and theme code files.
			'int_on'         => 0,           // watch plugin, theme and core files for changes.
			'int_alert'      => 1,
			'vuln_on'        => 0,           // look up known vulnerabilities (WPScan).
			'vuln_key'       => '',
		);
	}

	public static function all() {
		$o = get_option( self::OPTION, array() ); $d = self::defaults(); $o = is_array( $o ) ? $o : array();
		$out = array_merge( $d, array_intersect_key( $o, $d ) );
		$out['captcha_where'] = array_merge( $d['captcha_where'], is_array( $o['captcha_where'] ?? null ) ? $o['captcha_where'] : array() );
		return $out;
	}

	public static function get( $k ) { $a = self::all(); return $a[ $k ] ?? null; }

	private static function lines( $v, $cb ) {
		$out = array(); foreach ( preg_split( '/\R/', (string) $v ) as $l ) { $l = trim( sanitize_text_field( $l ) ); if ( '' !== $l && call_user_func( $cb, $l ) && count( $out ) < 100 ) { $out[] = $l; } }
		return implode( "\n", array_unique( $out ) );
	}

	public static function sanitize( $in ) {
		$in = is_array( $in ) ? $in : array(); $old = self::all(); $o = array(); $d = self::defaults();
		$ip_ok = function ( $l ) { return (bool) Botvanguard_Ranges::parse( $l ); };
		$o['proxy_trusted'] = self::lines( $in['proxy_trusted'] ?? '', $ip_ok );
		$o['learn_days']    = max( 0, min( 30, (int) ( $in['learn_days'] ?? 7 ) ) );
		foreach ( array( 'learn_critical', 'hdr_nosniff', 'hdr_hsts', 'hdr_hsts_sub', 'hdr_csp_report', 'no_file_edit', 'pk_login', 'captcha_open', 'activity_on', 'alert_admin', 'alert_country', 'int_on', 'int_alert', 'vuln_on', 'cloak_on', 'cloak_alert', 'base_on' ) as $k ) { $o[ $k ] = empty( $in[ $k ] ) ? 0 : 1; }
		$xf = $in['hdr_xfo'] ?? 'off'; $o['hdr_xfo'] = in_array( $xf, array( 'off', 'SAMEORIGIN', 'DENY' ), true ) ? $xf : 'off';
		$rp = (string) ( $in['hdr_referrer'] ?? '' ); $o['hdr_referrer'] = in_array( $rp, array( 'off', 'no-referrer', 'same-origin', 'strict-origin', 'strict-origin-when-cross-origin', 'origin-when-cross-origin' ), true ) ? $rp : 'strict-origin-when-cross-origin';
		$o['hdr_hsts_days'] = max( 1, min( 730, (int) ( $in['hdr_hsts_days'] ?? 180 ) ) );
		$o['hdr_perms']     = substr( preg_replace( '/[^A-Za-z0-9=(),\s*"\'\-:.\/]/', '', (string) ( $in['hdr_perms'] ?? '' ) ), 0, 400 );
		$o['hdr_csp']       = substr( trim( preg_replace( '/[\r\n]+/', ' ', wp_strip_all_tags( (string) ( $in['hdr_csp'] ?? '' ) ) ) ), 0, 2000 );
		// Address limit: refuse a list that would lock out the person saving it.
		$ips = self::lines( $in['admin_ips'] ?? '', $ip_ok ); $o['admin_ips'] = $ips;
		if ( '' !== $ips ) {
			$me = Botvanguard_Guard::client_ip();
			if ( '' === $me || ! Botvanguard_Ranges::in_list( $me, preg_split( '/\R/', $ips ) ) ) {
				$o['admin_ips'] = $old['admin_ips'];
				add_settings_error( 'botvanguard_hard', 'admin_ips', sprintf( /* translators: %s: IP address */ __( 'The admin address list was not saved because it does not include your own address (%s). You would have locked yourself out.', 'sidcraft-botvanguard' ), '' === $me ? '?' : $me ), 'error' );
			}
		}
		$o['max_sessions'] = max( 0, min( 20, (int) ( $in['max_sessions'] ?? 0 ) ) );
		$o['rest_roles']   = self::lines( $in['rest_roles'] ?? '', function ( $l ) { return (bool) preg_match( '#^/?[A-Za-z0-9_\-./]+\s+[a-z0-9_,\-]+$#', $l ); } );
		$o['tfa_api']      = 'block' === ( $in['tfa_api'] ?? 'allow' ) ? 'block' : 'allow';
		$roles = array_keys( wp_roles()->get_names() ); $o['pk_roles'] = array_values( array_intersect( $roles, array_map( 'sanitize_key', (array) ( $in['pk_roles'] ?? array() ) ) ) );
		$cp = $in['captcha'] ?? 'off'; $o['captcha'] = in_array( $cp, array( 'off', 'turnstile', 'hcaptcha', 'recaptcha' ), true ) ? $cp : 'off';
		$o['captcha_site'] = preg_replace( '/[^A-Za-z0-9_\-]/', '', (string) ( $in['captcha_site'] ?? '' ) );
		$sec = preg_replace( '/[^A-Za-z0-9_\-]/', '', (string) ( $in['captcha_secret'] ?? '' ) );
		$o['captcha_secret'] = ! empty( $in['captcha_secret_clear'] ) ? '' : ( '' !== $sec ? $sec : (string) $old['captcha_secret'] ); // a blank box keeps the saved key.
		if ( 'off' !== $o['captcha'] ) {
			if ( '' === $o['captcha_site'] || '' === $o['captcha_secret'] ) { $o['captcha'] = 'off'; add_settings_error( 'botvanguard_hard', 'captcha', __( 'CAPTCHA was left off: it needs both the site key and the secret key.', 'sidcraft-botvanguard' ), 'error' ); }
			elseif ( false === Botvanguard_Captcha::secret_ok( $o['captcha'], $o['captcha_secret'] ) ) { $o['captcha'] = 'off'; add_settings_error( 'botvanguard_hard', 'captcha', __( 'CAPTCHA was left off: the provider says the secret key is not valid. Check that you copied the secret key (not the site key) from the right account.', 'sidcraft-botvanguard' ), 'error' ); }
			else { add_settings_error( 'botvanguard_hard', 'captcha_test', __( 'CAPTCHA is on. Before you log out, open the login page in a private window and check that the box appears and that you can log in. Addresses in “Never block these addresses” and addresses you logged in from are never asked.', 'sidcraft-botvanguard' ), 'warning' ); }
		}
		$o['captcha_where'] = array(); foreach ( $d['captcha_where'] as $k => $v ) { $o['captcha_where'][ $k ] = empty( $in['captcha_where'][ $k ] ) ? 0 : 1; }
		$o['activity_days'] = max( 7, min( 730, (int) ( $in['activity_days'] ?? 90 ) ) );
		$o['alert_email']   = ( isset( $in['alert_email'] ) && is_email( $in['alert_email'] ) ) ? sanitize_email( $in['alert_email'] ) : '';
		$o['alert_email2']  = ( isset( $in['alert_email2'] ) && is_email( $in['alert_email2'] ) ) ? sanitize_email( $in['alert_email2'] ) : '';
		$wh = isset( $in['alert_webhook'] ) ? esc_url_raw( trim( (string) $in['alert_webhook'] ), array( 'https' ) ) : '';
		$o['alert_webhook'] = ( '' !== $wh && wp_http_validate_url( $wh ) ) ? substr( $wh, 0, 500 ) : '';
		$vk = preg_replace( '/[^A-Za-z0-9]/', '', (string) ( $in['vuln_key'] ?? '' ) );
		$o['vuln_key'] = ! empty( $in['vuln_key_clear'] ) ? '' : ( '' !== $vk ? substr( $vk, 0, 128 ) : (string) $old['vuln_key'] );
		return $o;
	}

	public static function init() {
		if ( self::get( 'no_file_edit' ) && ! defined( 'DISALLOW_FILE_EDIT' ) ) { define( 'DISALLOW_FILE_EDIT', true ); }
		add_action( 'send_headers', array( __CLASS__, 'headers' ) );
		add_action( 'login_init', array( __CLASS__, 'login_headers' ) );
		add_action( 'init', array( __CLASS__, 'admin_ip_gate' ), 0 );
		add_action( 'set_logged_in_cookie', array( __CLASS__, 'limit_sessions' ), 10, 6 );
		add_filter( 'rest_pre_dispatch', array( __CLASS__, 'rest_roles' ), 10, 3 );
		add_filter( 'wp_is_application_passwords_available_for_user', array( __CLASS__, 'app_passwords' ), 10, 2 );
	}

	// ---- response headers ----
	public static function header_list( $admin_screen = false ) {
		$s = self::all(); $h = array();
		if ( $s['hdr_nosniff'] ) { $h['X-Content-Type-Options'] = 'nosniff'; }
		if ( 'off' !== $s['hdr_xfo'] ) { $h['X-Frame-Options'] = $s['hdr_xfo']; }
		if ( 'off' !== $s['hdr_referrer'] && '' !== $s['hdr_referrer'] ) { $h['Referrer-Policy'] = $s['hdr_referrer']; }
		if ( '' !== trim( $s['hdr_perms'] ) ) { $h['Permissions-Policy'] = trim( $s['hdr_perms'] ); }
		if ( $s['hdr_hsts'] && is_ssl() ) { $h['Strict-Transport-Security'] = 'max-age=' . ( (int) $s['hdr_hsts_days'] * DAY_IN_SECONDS ) . ( $s['hdr_hsts_sub'] ? '; includeSubDomains' : '' ); }
		if ( '' !== trim( $s['hdr_csp'] ) && ! $admin_screen ) { $h[ $s['hdr_csp_report'] ? 'Content-Security-Policy-Report-Only' : 'Content-Security-Policy' ] = trim( $s['hdr_csp'] ); }
		return $h;
	}

	public static function headers() {
		if ( headers_sent() || wp_doing_cron() || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) ) { return; }
		foreach ( self::header_list( is_admin() ) as $k => $v ) { header( $k . ': ' . $v, true ); }
	}

	public static function login_headers() {
		if ( headers_sent() ) { return; }
		foreach ( self::header_list( true ) as $k => $v ) { header( $k . ': ' . $v, true ); }
	}

	// ---- only these addresses may open the login page and the dashboard ----
	public static function admin_ip_gate() {
		$list = preg_split( '/\R/', (string) self::get( 'admin_ips' ), -1, PREG_SPLIT_NO_EMPTY );
		if ( ! $list || wp_doing_cron() || ( defined( 'WP_CLI' ) && WP_CLI ) || 'cli' === PHP_SAPI ) { return; }
		$path = isset( $_SERVER['REQUEST_URI'] ) ? (string) wp_parse_url( esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ), PHP_URL_PATH ) : '';
		$home = rtrim( (string) wp_parse_url( home_url( '/' ), PHP_URL_PATH ), '/' ); $rel = substr( $path, strlen( $home ) );
		$is_login = (bool) preg_match( '#^/wp-login\.php$#', $rel ); $is_admin = 0 === strpos( $rel, '/wp-admin/' ) && ! preg_match( '#^/wp-admin/(admin-ajax|admin-post)\.php$#', $rel );
		if ( ! $is_login && ! $is_admin ) { return; }
		if ( isset( $_GET['action'] ) && in_array( sanitize_key( wp_unslash( $_GET['action'] ) ), array( 'postpass' ), true ) ) { return; } // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only.
		$ip = Botvanguard_Guard::client_ip();
		if ( '' !== $ip && Botvanguard_Ranges::in_list( $ip, $list ) ) { return; }
		Botvanguard_Log::add( 'block', 'ip_blocked', $ip, isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '', $rel );
		status_header( 403 ); header( 'Content-Type: text/plain; charset=UTF-8' ); header( 'X-Robots-Tag: noindex' );
		echo esc_html__( 'The dashboard and login page are limited to approved addresses.', 'sidcraft-botvanguard' );
		exit;
	}

	// ---- limit the number of logins a user can hold at once ----
	public static function limit_sessions( $cookie, $expire, $expiration, $user_id, $scheme, $token ) {
		$max = (int) self::get( 'max_sessions' ); if ( $max < 1 || ! $user_id ) { return; }
		$all = get_user_meta( $user_id, 'session_tokens', true );
		if ( ! is_array( $all ) || count( $all ) <= $max ) { return; }
		uasort( $all, function ( $a, $b ) { return (int) ( $b['login'] ?? 0 ) <=> (int) ( $a['login'] ?? 0 ); } ); // newest first.
		update_user_meta( $user_id, 'session_tokens', array_slice( $all, 0, $max, true ) );
	}

	/** Log everyone else out (keeps the person pressing the button). Returns the number of users affected. */
	public static function logout_everyone_else() {
		$n = 0; $keep = get_current_user_id(); $tok = wp_get_session_token();
		$ids = array(); $page = 1; // every user with a session, read in pages (nothing is changed while reading, so no page is skipped).
		do {
			$b = get_users( array( 'meta_key' => 'session_tokens', 'meta_compare' => 'EXISTS', 'fields' => 'ID', 'number' => 500, 'paged' => $page, 'orderby' => 'ID' ) ); // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- rare admin action.
			foreach ( $b as $i ) { $ids[] = (int) $i; }
			$page++;
		} while ( count( $b ) === 500 );
		foreach ( $ids as $id ) {
			$m = WP_Session_Tokens::get_instance( (int) $id );
			if ( (int) $id === $keep && $tok ) { $m->destroy_others( $tok ); } else { $m->destroy_all(); }
			$n++;
		}
		return $n;
	}

	// ---- REST routes by role ----
	public static function rest_roles( $result, $server, $request ) {
		$rules = preg_split( '/\R/', (string) self::get( 'rest_roles' ), -1, PREG_SPLIT_NO_EMPTY );
		if ( ! $rules ) { return $result; }
		$route = '/' . ltrim( (string) $request->get_route(), '/' ); $user = wp_get_current_user();
		foreach ( $rules as $r ) {
			$p = preg_split( '/\s+/', trim( $r ), 2 ); if ( 2 !== count( $p ) ) { continue; }
			if ( 0 !== strpos( $route, '/' . ltrim( $p[0], '/' ) ) ) { continue; }
			if ( $user->exists() && array_intersect( (array) $user->roles, explode( ',', $p[1] ) ) ) { continue; }
			Botvanguard_Log::add( 'block', 'rest_role', Botvanguard_Guard::client_ip(), isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '', $route );
			return new WP_Error( 'rest_forbidden_role', __( 'This part of the REST API is limited to certain roles.', 'sidcraft-botvanguard' ), array( 'status' => $user->exists() ? 403 : 401 ) );
		}
		return $result;
	}

	/** Application passwords skip the second step, so the owner can switch them off for users who use two-factor login. */
	public static function app_passwords( $available, $user ) {
		if ( 'block' === self::get( 'tfa_api' ) && $user instanceof WP_User && Botvanguard_LoginSettings::get( 'tfa_on' ) && Botvanguard_TwoFa::user_methods( $user->ID ) ) { return false; }
		return $available;
	}
}
