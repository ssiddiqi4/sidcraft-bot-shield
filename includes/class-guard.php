<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

class Botvanguard_Guard {
	const TRAP = 'sidcraft-trap';

	public static function init() {
		add_action( 'init', array( __CLASS__, 'run' ), 0 );
		add_action( 'wp_login', array( __CLASS__, 'remember_admin_login' ), 5, 2 );
		add_action( 'admin_init', array( __CLASS__, 'remember_admin_visit' ) );
		add_filter( 'robots_txt', array( __CLASS__, 'robots' ), 50 );
		add_action( 'wp_footer', array( __CLASS__, 'trap_link' ), 99 );
	}

	/** An administrator's address is remembered for a week so that a rule can never lock the owner out. */
	public static function remember_admin( $ip ) {
		if ( '' !== $ip && Botvanguard_Settings::get( 'remember_admin' ) ) { set_transient( 'botvanguard_adm_' . md5( $ip ), 1, 7 * DAY_IN_SECONDS ); }
	}
	/** An address an administrator used recently, an administrator's signed cookie (works from any address), or an address unlocked with the recovery link. */
	public static function is_admin_ip( $ip ) {
		if ( '' !== $ip && get_transient( 'botvanguard_rec_' . md5( $ip ) ) ) { return true; }
		if ( ! Botvanguard_Settings::get( 'remember_admin' ) ) { return false; }
		return self::has_admin_cookie() || ( '' !== $ip && (bool) get_transient( 'botvanguard_adm_' . md5( $ip ) ) );
	}

	const COOKIE = 'botvanguard_adm';

	private static function cookie_sign( $data ) { return hash_hmac( 'sha256', 'admcookie|' . $data, wp_salt( 'auth' ) ); }

	/** Signed, HttpOnly cookie that says "an administrator was logged in here": a changed IP address (dynamic ISP) cannot lock them out. */
	public static function set_admin_cookie( $user_id ) {
		if ( headers_sent() ) { return; }
		$exp = time() + 30 * DAY_IN_SECONDS; $user_id = (int) $user_id;
		$val = $user_id . '|' . $exp . '|' . self::cookie_sign( $user_id . '|' . $exp );
		$opts = array( 'expires' => $exp, 'path' => '/', 'secure' => is_ssl(), 'httponly' => true, 'samesite' => 'Lax' );
		if ( defined( 'COOKIE_DOMAIN' ) && COOKIE_DOMAIN ) { $opts['domain'] = COOKIE_DOMAIN; }
		if ( PHP_VERSION_ID >= 70300 ) { setcookie( self::COOKIE, $val, $opts ); }
		else { setcookie( self::COOKIE, $val, $exp, '/', isset( $opts['domain'] ) ? $opts['domain'] : '', is_ssl(), true ); }
		$_COOKIE[ self::COOKIE ] = $val;
	}

	public static function has_admin_cookie() {
		if ( empty( $_COOKIE[ self::COOKIE ] ) || ! is_string( $_COOKIE[ self::COOKIE ] ) ) { return false; }
		$p = explode( '|', sanitize_text_field( wp_unslash( $_COOKIE[ self::COOKIE ] ) ) );
		if ( 3 !== count( $p ) || (int) $p[1] < time() || ! hash_equals( self::cookie_sign( (int) $p[0] . '|' . (int) $p[1] ), (string) $p[2] ) ) { return false; }
		$u = get_userdata( (int) $p[0] ); // a user who is no longer an administrator loses the exemption.
		return $u instanceof WP_User && user_can( $u, 'manage_options' );
	}
	public static function remember_admin_login( $login, $user ) { if ( $user instanceof WP_User && user_can( $user, 'manage_options' ) ) { self::remember_admin( self::client_ip() ); if ( Botvanguard_Settings::get( 'remember_admin' ) ) { self::set_admin_cookie( $user->ID ); } } }
	public static function remember_admin_visit() { if ( ! wp_doing_ajax() && current_user_can( 'manage_options' ) ) { $ip = self::client_ip(); if ( '' !== $ip && ! get_transient( 'botvanguard_adm_' . md5( $ip ) ) ) { self::remember_admin( $ip ); } if ( Botvanguard_Settings::get( 'remember_admin' ) && ! self::has_admin_cookie() ) { self::set_admin_cookie( get_current_user_id() ); } } }

	/** The visitor's IP address. Proxy headers are only trusted when the owner chose so. */
	public static function client_ip() {
		static $cache = null; if ( null !== $cache ) { return $cache; }
		$remote = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
		$mode   = Botvanguard_Settings::get( 'proxy' );
		$h      = array( 'cf' => isset( $_SERVER['HTTP_CF_CONNECTING_IP'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_CF_CONNECTING_IP'] ) ) : '', 'xff' => isset( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ) : '' );
		$cache  = Botvanguard_Ranges::resolve_ip( $remote, (string) $mode, $h, self::trusted_proxies() );
		return $cache;
	}

	/** Proxy addresses the owner trusts to tell the truth about the visitor (Hardening tab). Empty = Cloudflare ranges and private addresses. */
	public static function trusted_proxies() {
		$l = preg_split( '/\R/', (string) Botvanguard_Hardening::get( 'proxy_trusted' ), -1, PREG_SPLIT_NO_EMPTY );
		return array_values( array_filter( array_map( 'trim', (array) apply_filters( 'sidcraft_botshield_trusted_proxies', $l ) ) ) );
	}

	public static function ip_in_list( $ip, $list ) { return Botvanguard_Ranges::in_list( $ip, (array) $list ); }

	/** Visitor-side proxy hints: the request carries headers that only proxies add. */
	public static function has_proxy_headers() {
		foreach ( array( 'HTTP_VIA', 'HTTP_FORWARDED', 'HTTP_X_FORWARDED_FOR', 'HTTP_X_FORWARDED', 'HTTP_FORWARDED_FOR', 'HTTP_X_PROXY_ID', 'HTTP_PROXY_CONNECTION', 'HTTP_X_FORWARDED_HOST' ) as $h ) { if ( ! empty( $_SERVER[ $h ] ) ) { return true; } }
		return false;
	}

	/**
	 * Country, address-list and VPN / proxy / Tor rules. Returns a reason code or ''.
	 *
	 * @param array<string,mixed> $r Request (ip, optional country, tor, proxy_headers, page).
	 */
	private static function network_rules( array $r, array $s ) {
		$ip = (string) $r['ip'];
		if ( '' === $ip ) { return ''; }
		if ( 'off' !== $s['geo_mode'] && $s['geo_countries'] ) {
			$c = array_key_exists( 'country', $r ) ? strtoupper( (string) $r['country'] ) : Botvanguard_Geo::country( $ip );
			$listed = in_array( $c, $s['geo_countries'], true );
			if ( '' === $c ) { if ( 'block' === $s['geo_unknown'] ) { return 'geo_unknown'; } }
			elseif ( 'block' === $s['geo_mode'] && $listed ) { return 'geo_blocked'; }
			elseif ( 'allow_only' === $s['geo_mode'] && ! $listed ) { return 'geo_not_allowed'; }
		}
		if ( ! empty( $s['block_tor'] ) && ( ! empty( $r['tor'] ) || Botvanguard_Lists::listed( 'tor', $ip ) || Botvanguard_Geo::cloudflare_tor() ) ) { return 'tor'; }
		if ( ! empty( $s['block_vpn'] ) && Botvanguard_Lists::listed( 'vpn', $ip ) ) { return 'vpn'; }
		if ( ! empty( $s['block_datacenter'] ) && Botvanguard_Lists::listed( 'datacenter', $ip ) ) { return 'datacenter'; }
		if ( ! empty( $s['block_proxy_headers'] ) && 'none' === $s['proxy'] && ( array_key_exists( 'proxy_headers', $r ) ? $r['proxy_headers'] : self::has_proxy_headers() ) ) { return 'proxy_header'; }
		if ( 'proxycheck' === $s['vpn_api'] && '' !== $s['vpn_api_key'] && ! empty( $r['page'] ) && Botvanguard_Api::is_proxy( $ip, $s['vpn_api_key'] ) ) { return 'vpn_api'; }
		return '';
	}

	/**
	 * Decide what to do with one request. Pure function of its input so it can be tested.
	 *
	 * @param array<string,mixed> $r ip, ua, path, method, logged_in, special (admin, ajax, cron, REST).
	 * @return array{action:string,reason:string,ban:bool}
	 */
	public static function decide( array $r ) {
		$s    = Botvanguard_Settings::all();
		$ip   = (string) $r['ip']; $ua = (string) $r['ua']; $ual = strtolower( $ua ); $path = (string) $r['path'];
		$ok   = array( 'action' => 'allow', 'reason' => '', 'ban' => false );
		$deny = function ( $reason, $ban = false ) { return array( 'action' => 'block', 'reason' => $reason, 'ban' => $ban ); };
		// 1. The owner's own addresses and this server itself.
		$trusted = Botvanguard_Settings::lines( 'ip_allow' );
		if ( apply_filters( 'sidcraft_botshield_trust_loopback', true ) ) { $trusted = array_merge( $trusted, array( '127.0.0.1', '::1' ) ); if ( ! empty( $_SERVER['SERVER_ADDR'] ) ) { $trusted[] = sanitize_text_field( wp_unslash( $_SERVER['SERVER_ADDR'] ) ); } }
		if ( '' !== $ip && self::ip_in_list( $ip, $trusted ) ) { return $ok; }
		if ( class_exists( 'Botvanguard_Cloak', false ) && Botvanguard_Cloak::is_self() ) { return $ok; } // the cloaking check of this plugin.
		// 1b. An address an administrator logged in from recently.
		if ( self::is_admin_ip( $ip ) ) { return $ok; }
		// 2. People who are logged in.
		if ( ! empty( $r['logged_in'] ) ) { return $ok; }
		// 3. Addresses that already misbehaved.
		if ( '' !== $ip && Botvanguard_Bans::is_banned( $ip ) ) { return $deny( 'banned' ); }
		// 3b. Addresses the owner blocked (IPv4, IPv6, ranges).
		if ( '' !== $ip && self::ip_in_list( $ip, Botvanguard_Settings::lines( 'ip_block' ) ) ) { return $deny( 'ip_blocked' ); }
		// 4. Paths only attackers and traps use.
		if ( ! empty( $s['honeypot'] ) && false !== strpos( strtolower( $path ), self::TRAP ) ) { return $deny( 'trap', true ); }
		if ( ! empty( $s['block_scanners'] ) && preg_match( Botvanguard_Catalog::scanner_regex(), $path ) ) { return $deny( 'scanner_path', true ); }
		// 5. Bots that are welcome.
		$welcome = array(); $group = array();
		foreach ( Botvanguard_Catalog::allowed() as $gk => $g ) { if ( ! empty( $s['allow'][ $gk ] ) ) { foreach ( $g['bots'] as $tok => $info ) { $welcome[ $tok ] = $info[1]; $group[ $tok ] = $gk; } } }
		foreach ( Botvanguard_Settings::lines( 'custom_allow' ) as $tok ) { $welcome[ $tok ] = null; }
		$custom_block = Botvanguard_Settings::lines( 'custom_block' );
		$blocked_by_owner = false; $welcome_hit = false;
		foreach ( $custom_block as $t ) { if ( false !== strpos( $ual, $t ) ) { $blocked_by_owner = true; } }
		if ( ! $blocked_by_owner ) {
			foreach ( $welcome as $tok => $suffixes ) {
				if ( '' === $tok || false === strpos( $ual, $tok ) ) { continue; }
				if ( ! empty( $s['verify'] ) && is_array( $suffixes ) && '' !== $ip ) {
					$v = Botvanguard_Verify::check( $ip, $suffixes );
					if ( 'fail' === $v ) { return $deny( 'fake_bot' ); }
					if ( 'unknown' === $v ) { break; } // the lookup gave no answer: the claim is not proven, so this visitor gets no welcome exemption.
				}
				if ( 'services' === ( $group[ $tok ] ?? '' ) || ! empty( $s['geo_bots_exempt'] ) || ! empty( $r['cron'] ) ) { return $ok; }
				$welcome_hit = true; break;
			}
		}
		// 5b. Country, VPN, proxy and Tor rules (not for wp-cron, which WordPress calls on itself).
		if ( empty( $r['cron'] ) ) {
			$r['page'] = empty( $r['special'] ) && in_array( strtoupper( (string) $r['method'] ), array( 'GET', 'HEAD' ), true );
			$why = self::network_rules( $r, $s );
			if ( '' !== $why ) { return $deny( $why ); }
		}
		if ( $welcome_hit ) { return $ok; }
		// 6. Unwanted bots (page requests only, so apps, forms and webhooks keep working).
		$method = strtoupper( (string) $r['method'] );
		if ( empty( $r['special'] ) && in_array( $method, array( 'GET', 'HEAD' ), true ) ) {
			if ( $blocked_by_owner ) { return $deny( 'custom_block' ); }
			foreach ( Botvanguard_Catalog::blocked() as $gk => $g ) {
				if ( empty( $s['block'][ $gk ] ) ) { continue; }
				foreach ( $g['tokens'] as $t ) { if ( false !== strpos( $ual, $t ) ) { return $deny( 'bad_bot_' . $gk ); } }
			}
			if ( ! empty( $s['block_empty'] ) && '' === trim( $ua ) ) { return $deny( 'empty_ua' ); }
		}
		// 7. Optional speed limit for everyone else.
		if ( ! empty( $s['rate_limit'] ) && '' !== $ip && empty( $r['special'] ) ) {
			$n = Botvanguard_Counter::hit( 'rate|' . $ip, MINUTE_IN_SECONDS );
			if ( $n > (int) $s['rate_per_min'] ) { return $deny( 'rate_limit' ); }
		}
		return $ok;
	}

	public static function run() {
		self::unlock_flow();
		$ip   = self::client_ip();
		$ua   = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';
		$uri  = isset( $_SERVER['REQUEST_URI'] ) ? wp_parse_url( esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ), PHP_URL_PATH ) : '';
		$special = is_admin() || wp_doing_ajax() || wp_doing_cron() || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) || ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) || ( defined( 'WP_CLI' ) && WP_CLI ) || false !== strpos( (string) $uri, '/wp-json/' ) || false !== strpos( (string) $uri, 'wp-login.php' );
		if ( ( defined( 'WP_CLI' ) && WP_CLI ) || 'cli' === PHP_SAPI ) { return; } // not a web request.
		$d = self::decide( array( 'ip' => $ip, 'ua' => $ua, 'path' => (string) $uri, 'method' => isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : 'GET', 'logged_in' => is_user_logged_in(), 'special' => $special, 'cron' => wp_doing_cron() ) );
		if ( 'block' !== $d['action'] ) { return; }
		$enforce = 'block' === Botvanguard_Settings::get( 'mode' );
		$skip_log = false;
		if ( 'banned' === $d['reason'] && '' !== $ip ) { $skip_log = Botvanguard_Counter::hit( 'blogged|' . $ip, MINUTE_IN_SECONDS ) > 1; }
		if ( ! $skip_log ) {
			Botvanguard_Log::add( $enforce ? 'block' : 'monitor', $d['reason'], $ip, $ua, (string) $uri, 'off' !== Botvanguard_Settings::get( 'geo_mode' ) ? Botvanguard_Geo::country( $ip ) : '' );
		}
		if ( ! $enforce ) { return; }
		if ( $d['ban'] && '' !== $ip ) { Botvanguard_Bans::add( $ip, (int) Botvanguard_Settings::get( 'ban_hours' ) * HOUR_IN_SECONDS, $d['reason'] ); }
		if ( 'rate_limit' !== $d['reason'] ) { self::banned_page( $ip, $d['reason'] ); }
		self::send_headers( 429, array_merge( array( 'X-Robots-Tag: noindex, nofollow' ), 'rate_limit' === $d['reason'] ? array( 'Retry-After: 60' ) : array(), array( 'Content-Type: text/plain; charset=UTF-8' ) ) );
		echo esc_html__( 'Access denied.', 'sidcraft-botvanguard' );
		exit;
	}

	/** Unlock link from the email, and the request form on the block page. Both work while the address is blocked. */
	private static function unlock_flow() {
		if ( ( defined( 'WP_CLI' ) && WP_CLI ) || 'cli' === PHP_SAPI ) { return; }
		if ( isset( $_GET['sbs_unlock'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- the signed link is the proof.
			$ip = Botvanguard_Notify::check_unlock( sanitize_text_field( wp_unslash( $_GET['sbs_unlock'] ) ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			self::send_headers( $ip ? 200 : 403, array( 'Content-Type: text/html; charset=UTF-8' ) );
			if ( $ip ) { Botvanguard_Bans::remove( $ip ); set_transient( 'botvanguard_adm_' . md5( $ip ), 1, 7 * DAY_IN_SECONDS ); foreach ( array( 'nf|', 'botvanguard_lf_', 'botvanguard_fp_', 'wafn|', 'rate|', 'rc|', 'botvanguard_uu_', 'botvanguard_wu_', 'botvanguard_pr_' ) as $p ) { Botvanguard_Counter::reset( $p . $ip ); } }
			echo '<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>' . esc_html__( 'Unblock', 'sidcraft-botvanguard' ) . '</title></head><body style="font:16px/1.5 sans-serif;max-width:480px;margin:12vh auto;padding:0 16px"><p>' . esc_html( $ip ? sprintf( /* translators: %s: IP address */ __( 'The address %s is unblocked.', 'sidcraft-botvanguard' ), $ip ) : __( 'This unlock link is not valid any more.', 'sidcraft-botvanguard' ) ) . '</p><p><a href="' . esc_url( home_url( '/' ) ) . '">' . esc_html__( 'Go to the site', 'sidcraft-botvanguard' ) . '</a></p></body></html>';
			exit;
		}
		if ( isset( $_GET['sbs_recover'] ) ) { self::recover_flow( sanitize_text_field( wp_unslash( $_GET['sbs_recover'] ) ) ); } // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- the secret key is the proof.
		if ( isset( $_POST['sbs_unlock_request'] ) ) { $ip = self::client_ip(); if ( '' !== $ip ) { Botvanguard_Notify::request_unlock( $ip ); } } // phpcs:ignore WordPress.Security.NonceVerification.Missing -- visitors have no nonce; the action only emails the owner.
	}


	/** The emergency recovery link the owner saved in the settings: unblocks this address without any email. */
	private static function recover_flow( $key ) {
		$ip = self::client_ip();
		if ( '' !== $ip && Botvanguard_Counter::hit( 'recover|' . $ip, HOUR_IN_SECONDS ) > 10 ) { self::send_headers( 429, array( 'Content-Type: text/plain; charset=UTF-8' ) ); echo esc_html__( 'Too many tries. Please wait an hour.', 'sidcraft-botvanguard' ); exit; }
		$hash = (string) get_option( 'sidcraft_botshield_recovery', '' );
		$ok   = '' !== $hash && '' !== $ip && strlen( $key ) >= 20 && hash_equals( $hash, self::recovery_hash( $key ) );
		if ( $ok ) {
			Botvanguard_Bans::remove( $ip );
			set_transient( 'botvanguard_rec_' . md5( $ip ), 1, 7 * DAY_IN_SECONDS );
			foreach ( array( 'nf|', 'botvanguard_lf_', 'botvanguard_fp_', 'wafn|', 'rate|', 'rc|', 'botvanguard_uu_', 'botvanguard_wu_', 'botvanguard_pr_' ) as $p ) { Botvanguard_Counter::reset( $p . $ip ); }
			if ( class_exists( 'Botvanguard_Activity' ) ) { Botvanguard_Activity::log( 'recovery', $ip ); }
		}
		self::send_headers( $ok ? 200 : 403, array( 'Content-Type: text/html; charset=UTF-8' ) );
		echo '<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>' . esc_html__( 'Unblock', 'sidcraft-botvanguard' ) . '</title></head><body style="font:16px/1.5 sans-serif;max-width:480px;margin:12vh auto;padding:0 16px"><p>' . esc_html( $ok ? sprintf( /* translators: %s: IP address */ __( 'The address %s is unblocked for 7 days. You can log in now.', 'sidcraft-botvanguard' ), $ip ) : __( 'This recovery link is not valid.', 'sidcraft-botvanguard' ) ) . '</p><p><a href="' . esc_url( $ok ? wp_login_url() : home_url( '/' ) ) . '">' . esc_html( $ok ? __( 'Log in', 'sidcraft-botvanguard' ) : __( 'Go to the site', 'sidcraft-botvanguard' ) ) . '</a></p></body></html>';
		exit;
	}

	public static function recovery_hash( $key ) { return hash_hmac( 'sha256', 'recovery|' . $key, wp_salt( 'auth' ) ); }

	/** Short, human names for the block reasons shown on the Access denied page. */
	public static function reason_label( $reason ) {
		$map = array(
			'tor' => __( 'Tor network rule', 'sidcraft-botvanguard' ), 'vpn' => __( 'VPN list rule', 'sidcraft-botvanguard' ), 'datacenter' => __( 'data-centre list rule', 'sidcraft-botvanguard' ),
			'proxy_header' => __( 'proxy headers rule', 'sidcraft-botvanguard' ), 'vpn_api' => __( 'live VPN check (proxycheck.io)', 'sidcraft-botvanguard' ),
			'geo_blocked' => __( 'country rule', 'sidcraft-botvanguard' ), 'geo_not_allowed' => __( 'country rule', 'sidcraft-botvanguard' ), 'geo_unknown' => __( 'country rule', 'sidcraft-botvanguard' ),
			'ip_blocked' => __( 'blocked address list', 'sidcraft-botvanguard' ), 'banned' => __( 'temporary ban', 'sidcraft-botvanguard' ), 'trap' => __( 'trap page', 'sidcraft-botvanguard' ),
			'scanner_path' => __( 'scanner path', 'sidcraft-botvanguard' ), 'empty_ua' => __( 'empty browser name', 'sidcraft-botvanguard' ), 'custom_block' => __( 'your own block list', 'sidcraft-botvanguard' ),
		);
		return isset( $map[ $reason ] ) ? $map[ $reason ] : ( 0 === strpos( $reason, 'bad_bot_' ) ? __( 'unwanted bot rule', 'sidcraft-botvanguard' ) : $reason );
	}

	/**
	 * Send the status and headers of a block page. Another plugin or the theme may already have printed something
	 * (a notice, a space before <?php): headers can no longer be sent then, and trying only fills the error log
	 * with "Cannot modify header information" warnings. The page itself is still shown.
	 */
	public static function send_headers( $status, array $headers, $no_cache = true ) {
		if ( headers_sent() ) { return; }
		status_header( $status );
		if ( $no_cache ) { nocache_headers(); }
		foreach ( $headers as $h ) { header( $h ); }
	}

	/** What a blocked address sees: a short message and a button that emails the site owner an unlock link. */
	public static function banned_page( $ip, $reason = 'banned' ) {
		self::send_headers( 403, array( 'X-Robots-Tag: noindex, nofollow', 'Content-Type: text/html; charset=UTF-8' ) );
		$custom = self::custom_message( $reason );
		$sent = isset( $_POST['sbs_unlock_request'] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- display only.
		echo '<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>' . esc_html__( 'Access denied', 'sidcraft-botvanguard' ) . '</title></head><body style="font:16px/1.5 -apple-system,Segoe UI,sans-serif;max-width:520px;margin:12vh auto;padding:0 16px;color:#1d2327"><h1 style="font-size:22px">' . esc_html__( 'Access denied', 'sidcraft-botvanguard' ) . '</h1><p>' . ( '' !== $custom ? nl2br( esc_html( $custom ) ) : esc_html( 'banned' === $reason ? __( 'Your address has been blocked because it sent too many suspicious requests.', 'sidcraft-botvanguard' ) : __( 'Your request was stopped by the security rules of this site.', 'sidcraft-botvanguard' ) ) ) . '</p>';
		if ( $sent ) { echo '<p style="background:#edfaef;border-left:4px solid #00a32a;padding:8px 12px">' . esc_html__( 'If you are the owner of this site, an unlock link was emailed to the site administrator.', 'sidcraft-botvanguard' ) . '</p>'; }
		else { echo '<p>' . esc_html__( 'If you are the owner of this site and blocked yourself, you can ask for an unlock link by email.', 'sidcraft-botvanguard' ) . '</p><form method="post"><input type="hidden" name="sbs_unlock_request" value="1"><button style="font:inherit;padding:8px 14px;cursor:pointer">' . esc_html__( 'Email me an unlock link', 'sidcraft-botvanguard' ) . '</button></form>'; }
		echo '<p style="color:#646970;font-size:13px">' . esc_html( $ip ) . ( ( Botvanguard_Settings::get( 'show_reason' ) || ( defined( 'SIDCRAFT_BOTSHIELD_DEBUG' ) && SIDCRAFT_BOTSHIELD_DEBUG ) ) ? ' &middot; ' . esc_html( self::reason_label( (string) $reason ) ) : '' ) . '</p></body></html>';
		exit;
	}

	/** The owner's message for a block reason: country rules and VPN / proxy / Tor rules each have their own. */
	private static function custom_message( $reason ) {
		if ( in_array( $reason, array( 'geo_unknown', 'geo_blocked', 'geo_not_allowed' ), true ) ) { return (string) Botvanguard_Settings::get( 'geo_message' ); }
		if ( in_array( $reason, array( 'tor', 'vpn', 'datacenter', 'proxy_header', 'vpn_api' ), true ) ) { return (string) Botvanguard_Settings::get( 'vpn_message' ); }
		return '';
	}

	public static function robots( $out ) {
		if ( Botvanguard_Settings::get( 'honeypot' ) ) { $out .= "\nUser-agent: *\nDisallow: /" . self::TRAP . "/\n"; }
		return $out;
	}

	/** A link no person sees and no polite bot follows (robots.txt forbids it). Whoever opens it is a bad bot. */
	public static function trap_link() {
		if ( Botvanguard_Settings::get( 'honeypot' ) ) { echo '<a href="' . esc_url( home_url( '/' . self::TRAP . '/' ) ) . '" rel="nofollow noindex" aria-hidden="true" tabindex="-1" style="position:absolute;left:-9999px;width:1px;height:1px;overflow:hidden">.</a>'; }
	}
}
