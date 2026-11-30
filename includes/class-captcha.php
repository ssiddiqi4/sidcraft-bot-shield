<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

// phpcs:disable WordPress.Security.NonceVerification -- the CAPTCHA answer is verified with the provider; the forms themselves are protected by WordPress.

/** CAPTCHA on login, registration, password reset and comments: Cloudflare Turnstile, hCaptcha or Google reCAPTCHA v2, with the owner's own keys. */
class Botvanguard_Captcha {

	private static function providers() {
		// phpcs:disable PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- the CAPTCHA provider's own script is what shows the widget; it is only loaded when the owner turns CAPTCHA on, and is listed under External services in readme.txt.
		return array(
			'turnstile' => array( 'js' => 'https://challenges.cloudflare.com/turnstile/v0/api.js', 'class' => 'cf-turnstile', 'field' => 'cf-turnstile-response', 'verify' => 'https://challenges.cloudflare.com/turnstile/v0/siteverify' ),
			'hcaptcha'  => array( 'js' => 'https://js.hcaptcha.com/1/api.js', 'class' => 'h-captcha', 'field' => 'h-captcha-response', 'verify' => 'https://api.hcaptcha.com/siteverify' ),
			'recaptcha' => array( 'js' => 'https://www.google.com/recaptcha/api.js', 'class' => 'g-recaptcha', 'field' => 'g-recaptcha-response', 'verify' => 'https://www.google.com/recaptcha/api/siteverify' ),
		);
	}
		// phpcs:enable PluginCheck.CodeAnalysis.Offloading.OffloadedContent

	public static function active() {
		$s = Botvanguard_Hardening::all();
		return 'off' !== $s['captcha'] && '' !== $s['captcha_site'] && '' !== $s['captcha_secret'] && isset( self::providers()[ $s['captcha'] ] );
	}

	private static function where( $k ) { $w = Botvanguard_Hardening::get( 'captcha_where' ); return ! empty( $w[ $k ] ); }

	public static function init() {
		if ( ! self::active() || Botvanguard_TwoFa::switched_off() ) { return; }
		if ( self::where( 'login' ) ) { add_action( 'login_form', array( __CLASS__, 'widget' ) ); add_filter( 'authenticate', array( __CLASS__, 'check_login' ), 30, 3 ); }
		if ( self::where( 'register' ) ) { add_action( 'register_form', array( __CLASS__, 'widget' ) ); add_filter( 'registration_errors', array( __CLASS__, 'check_register' ), 10, 1 ); }
		if ( self::where( 'lost' ) ) { add_action( 'lostpassword_form', array( __CLASS__, 'widget' ) ); add_action( 'lostpassword_post', array( __CLASS__, 'check_lost' ), 10, 1 ); }
		if ( self::where( 'comment' ) ) { add_action( 'comment_form_after_fields', array( __CLASS__, 'widget' ) ); add_action( 'pre_comment_on_post', array( __CLASS__, 'check_comment' ) ); }
	}

	public static function widget() {
		$s = Botvanguard_Hardening::all(); $p = self::providers()[ $s['captcha'] ];
		wp_enqueue_script( 'botvanguard-captcha', $p['js'], array(), null, array( 'strategy' => 'async', 'in_footer' => true ) ); // phpcs:ignore WordPress.WP.EnqueuedResourceParameters.MissingVersion -- the provider's own script, versioned by the provider.
		echo '<div class="' . esc_attr( $p['class'] ) . '" data-sitekey="' . esc_attr( $s['captcha_site'] ) . '" style="margin:8px 0 12px"></div>';
	}

	/** True when the visitor passed. */
	private static function passed() {
		$s = Botvanguard_Hardening::all(); $p = self::providers()[ $s['captcha'] ];
		$ip = Botvanguard_Guard::client_ip();
		// Addresses you listed as never blocked, and addresses an administrator logged in from, are never asked: a CAPTCHA that fails to load must not lock the owner out.
		if ( '' !== $ip && ( Botvanguard_Ranges::in_list( $ip, Botvanguard_Settings::lines( 'ip_allow' ) ) || Botvanguard_Guard::is_admin_ip( $ip ) ) ) { return true; }
		$resp = isset( $_POST[ $p['field'] ] ) ? sanitize_text_field( wp_unslash( $_POST[ $p['field'] ] ) ) : '';
		if ( '' === $resp ) { return false; }
		$r = wp_safe_remote_post( $p['verify'], array( 'timeout' => 8, 'body' => array( 'secret' => $s['captcha_secret'], 'response' => $resp, 'remoteip' => Botvanguard_Guard::client_ip() ) ) );
		if ( is_wp_error( $r ) || 200 !== (int) wp_remote_retrieve_response_code( $r ) ) { return (bool) $s['captcha_open']; } // the service cannot be reached: do not lock people out of their own site.
		$j = json_decode( (string) wp_remote_retrieve_body( $r ), true );
		return is_array( $j ) && ! empty( $j['success'] );
	}

	private static function error() { return __( 'Please confirm that you are not a robot. If the box does not appear, the site key is probably not allowed for this address: check it in your CAPTCHA provider account.', 'botvanguard' ); }

	/** Does the provider accept this secret key? A wrong secret is the common way to lock yourself out. null = could not find out. */
	public static function secret_ok( $provider, $secret ) {
		$all = self::providers(); if ( ! isset( $all[ $provider ] ) || '' === $secret ) { return null; }
		$r = wp_safe_remote_post( $all[ $provider ]['verify'], array( 'timeout' => 8, 'body' => array( 'secret' => $secret, 'response' => 'botvanguard-key-test' ) ) );
		if ( is_wp_error( $r ) ) { return null; }
		$j = json_decode( (string) wp_remote_retrieve_body( $r ), true ); if ( ! is_array( $j ) ) { return null; }
		$codes = array_map( 'strval', (array) ( $j['error-codes'] ?? $j['error_codes'] ?? array() ) );
		return ! array_intersect( $codes, array( 'invalid-input-secret', 'invalid-secret', 'missing-input-secret', 'bad-request' ) );
	}

	public static function check_login( $user, $login = '', $password = '' ) {
		if ( ! isset( $_SERVER['REQUEST_METHOD'] ) || 'POST' !== $_SERVER['REQUEST_METHOD'] || 'wp-login.php' !== ( $GLOBALS['pagenow'] ?? '' ) || '' === (string) $login || '' === (string) $password ) { return $user; }
		if ( ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) ) { return $user; }
		if ( isset( $_GET['action'] ) && in_array( sanitize_key( wp_unslash( $_GET['action'] ) ), array( 'sbs2fa', 'sbs_pk' ), true ) ) { return $user; }
		return self::passed() ? $user : new WP_Error( 'sbs_captcha', self::error() );
	}

	public static function check_register( $errors ) { if ( ! self::passed() ) { $errors->add( 'sbs_captcha', self::error() ); } return $errors; }
	public static function check_lost( $errors ) { if ( ! self::passed() ) { $errors->add( 'sbs_captcha', self::error() ); } }
	public static function check_comment() { if ( ! is_user_logged_in() && ! self::passed() ) { wp_die( esc_html( self::error() ), '', array( 'response' => 403, 'back_link' => true ) ); } }
}
