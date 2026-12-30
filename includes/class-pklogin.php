<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

// phpcs:disable WordPress.Security.NonceVerification -- the sign-in answers are verified by a one-time challenge and a cryptographic signature, not by a nonce.

/** Sign in with a passkey instead of a password. A passkey checked with fingerprint, face or PIN is already two factors, so no second step follows. */
class Botvanguard_PkLogin {

	public static function init() {
		if ( ! Botvanguard_Hardening::get( 'pk_login' ) || Botvanguard_TwoFa::switched_off() ) { return; }
		add_action( 'login_form', array( __CLASS__, 'button' ) );
		add_action( 'login_form_sbs_pk', array( __CLASS__, 'handle' ) );
		add_action( 'login_enqueue_scripts', array( __CLASS__, 'script' ) );
		add_action( 'init', array( __CLASS__, 'reindex' ) );
	}

	/** Passkeys are looked up by their id: keep one small row per passkey so that no big search is needed. */
	public static function reindex() {
		if ( get_option( 'botvanguard_pkidx' ) ) { return; }
		foreach ( get_users( array( 'meta_key' => 'sbs2fa_passkeys', 'meta_compare' => 'EXISTS', 'fields' => 'ID', 'number' => 5000 ) ) as $id ) { // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- one-time.
			delete_user_meta( $id, 'sbs2fa_pkid' );
			foreach ( array_filter( (array) get_user_meta( $id, 'sbs2fa_passkeys', true ) ) as $c ) { if ( ! empty( $c['id'] ) ) { add_user_meta( $id, 'sbs2fa_pkid', $c['id'] ); } }
		}
		update_option( 'botvanguard_pkidx', 1, true );
	}

	public static function button() {
		echo '<p style="margin:12px 0 0;clear:both"><button type="button" id="sbs-pkl" class="button button-secondary" style="width:100%;margin-bottom:8px">' . esc_html__( 'Sign in with a passkey', 'sidcraft-botvanguard' ) . '</button><span id="sbs-pkl-msg" style="display:none;color:#b32d2e"></span></p>';
	}

	private static function url() { return site_url( 'wp-login.php?action=sbs_pk', 'login_post' ); }

	public static function script() {
		$cfg = wp_json_encode( array( 'url' => self::url(), 'nonce' => wp_create_nonce( 'botvanguard_pklogin' ), 'redirect' => isset( $_REQUEST['redirect_to'] ) ? esc_url_raw( wp_unslash( $_REQUEST['redirect_to'] ) ) : '' ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- only echoes the address the login form was asked to return to.
		wp_register_script( 'botvanguard-pklogin', false, array(), BOTVANGUARD_VERSION, true );
		wp_add_inline_script( 'botvanguard-pklogin', '(function(){var C=' . $cfg . ',b=document.getElementById("sbs-pkl"),m=document.getElementById("sbs-pkl-msg");if(!b)return;function d(s){s=s.replace(/-/g,"+").replace(/_/g,"/");while(s.length%4)s+="=";var x=atob(s),a=new Uint8Array(x.length);for(var i=0;i<x.length;i++)a[i]=x.charCodeAt(i);return a.buffer}function e(q){var a=new Uint8Array(q),s="";for(var i=0;i<a.length;i++)s+=String.fromCharCode(a[i]);return btoa(s).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"")}' .
			'function err(t){m.style.display="block";m.textContent=t}function post(op,x){var p=new URLSearchParams();p.set("op",op);p.set("nonce",C.nonce);for(var k in x||{})p.set(k,x[k]);return fetch(C.url,{method:"POST",credentials:"same-origin",body:p}).then(function(r){return r.json()})}' .
			'b.addEventListener("click",function(){if(!window.PublicKeyCredential){err("This browser does not support passkeys.");return}var u=document.getElementById("user_login");m.style.display="none";post("begin",{user:u?u.value:""}).then(function(r){if(!r.success)throw new Error(r.data.message);var o=r.data,t=o.tok;delete o.tok;o.challenge=d(o.challenge);o.allowCredentials=(o.allowCredentials||[]).map(function(c){return{type:c.type,id:d(c.id)}});return navigator.credentials.get({publicKey:o}).then(function(c){var x=c.response;return post("finish",{tok:t,redirect_to:C.redirect,assertion:JSON.stringify({id:e(c.rawId),clientDataJSON:e(x.clientDataJSON),authenticatorData:e(x.authenticatorData),signature:e(x.signature),userHandle:x.userHandle?e(x.userHandle):""})})})}).then(function(r){if(!r.success)throw new Error(r.data.message);location.href=r.data.redirect}).catch(function(x){err(x&&x.message?x.message:"Passkey sign-in did not work.")})})})();' );
		wp_enqueue_script( 'botvanguard-pklogin' );
	}

	/** The passkey answer from the browser: JSON text (sanitized as text), whose every field is then verified cryptographically. */
	private static function assertion() {
		$raw = isset( $_POST['assertion'] ) ? sanitize_textarea_field( wp_unslash( $_POST['assertion'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- checked at the start of handle().
		$in  = json_decode( $raw, true );
		return is_array( $in ) ? map_deep( $in, 'sanitize_text_field' ) : null;
	}

	private static function user_for( $cid ) {
		$ids = get_users( array( 'meta_key' => 'sbs2fa_pkid', 'meta_value' => $cid, 'fields' => 'ID', 'number' => 1 ) ); // phpcs:ignore WordPress.DB.SlowDBQuery -- indexed lookup of one passkey id.
		return $ids ? get_userdata( (int) $ids[0] ) : null;
	}

	public static function handle() {
		if ( ! isset( $_POST['nonce'] ) || ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['nonce'] ) ), 'botvanguard_pklogin' ) ) { wp_send_json_error( array( 'message' => __( 'The page expired. Reload it and try again.', 'sidcraft-botvanguard' ) ), 403 ); }
		$ip = Botvanguard_Guard::client_ip();
		if ( Botvanguard_Counter::hit( 'pkl|' . $ip, 60 ) > 20 ) { wp_send_json_error( array( 'message' => __( 'Too many tries. Wait a minute.', 'sidcraft-botvanguard' ) ), 429 ); }
		$op = isset( $_POST['op'] ) ? sanitize_key( wp_unslash( $_POST['op'] ) ) : '';
		if ( 'begin' === $op ) {
			$ch = random_bytes( 32 ); $tok = wp_generate_password( 32, false ); $allow = array();
			$login = isset( $_POST['user'] ) ? sanitize_user( wp_unslash( $_POST['user'] ) ) : '';
			if ( '' !== $login ) { $u = get_user_by( 'login', $login ); if ( ! $u && is_email( $login ) ) { $u = get_user_by( 'email', $login ); } if ( $u ) { $allow = array_values( array_filter( (array) get_user_meta( $u->ID, 'sbs2fa_passkeys', true ) ) ); } }
			set_transient( 'botvanguard_pkl_' . $tok, Botvanguard_WebAuthn::b64u( $ch ), 5 * MINUTE_IN_SECONDS );
			$o = Botvanguard_WebAuthn::request_options( $ch, $allow ); $o['userVerification'] = 'required'; $o['tok'] = $tok;
			wp_send_json_success( $o );
		}
		if ( 'finish' === $op ) {
			$tok = isset( $_POST['tok'] ) ? preg_replace( '/[^A-Za-z0-9]/', '', sanitize_text_field( wp_unslash( $_POST['tok'] ) ) ) : '';
			$ch  = get_transient( 'botvanguard_pkl_' . $tok ); delete_transient( 'botvanguard_pkl_' . $tok );
			$in  = self::assertion();
			$fail = function ( $msg = '' ) { do_action( 'wp_login_failed', '', new WP_Error( 'sbs_pk', 'Passkey sign-in failed' ) ); wp_send_json_error( array( 'message' => '' !== $msg ? $msg : __( 'That passkey did not work.', 'sidcraft-botvanguard' ) ) ); }; // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core hook.
			if ( ! $ch || ! is_array( $in ) || empty( $in['id'] ) ) { $fail( __( 'The sign-in expired. Try again.', 'sidcraft-botvanguard' ) ); }
			$user = self::user_for( (string) $in['id'] );
			if ( ! $user ) { $fail(); }
			$creds = array_values( array_filter( (array) get_user_meta( $user->ID, 'sbs2fa_passkeys', true ) ) );
			$handle = Botvanguard_WebAuthn::b64u( hash_hmac( 'sha256', 'u' . $user->ID, wp_salt( 'auth' ), true ) );
			if ( ! empty( $in['userHandle'] ) && ! hash_equals( $handle, (string) $in['userHandle'] ) ) { $fail(); }
			$ad = Botvanguard_WebAuthn::unb64u( $in['authenticatorData'] ?? '' );
			if ( strlen( $ad ) < 37 || ! ( ord( $ad[32] ) & 4 ) ) { $fail( __( 'The passkey was not checked with a fingerprint, face or PIN.', 'sidcraft-botvanguard' ) ); } // user verification is what makes it two factors.
			$res = Botvanguard_WebAuthn::verify_assertion( $in, Botvanguard_WebAuthn::unb64u( $ch ), $creds );
			if ( is_wp_error( $res ) ) { $fail(); }
			$user = apply_filters( 'authenticate', $user, // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core hook, so lockout and "is this user allowed" rules apply to passkey sign-in too.
				 $user->user_login, '' ); // lets lockout and "is this user allowed" rules say no.
			if ( is_wp_error( $user ) || ! $user instanceof WP_User ) { $fail( is_wp_error( $user ) ? wp_strip_all_tags( $user->get_error_message() ) : '' ); }
			update_user_meta( $user->ID, 'sbs2fa_passkeys', $res );
			Botvanguard_TwoFa::allow_next();
			wp_set_current_user( $user->ID ); wp_set_auth_cookie( $user->ID, true );
			do_action( 'wp_login', $user->user_login, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core hook.
			$to = isset( $_POST['redirect_to'] ) ? esc_url_raw( wp_unslash( $_POST['redirect_to'] ) ) : '';
			$to = apply_filters( 'login_redirect', '' !== $to ? $to : admin_url(), $to, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core hook.
			wp_send_json_success( array( 'redirect' => wp_validate_redirect( $to, admin_url() ) ) );
		}
		wp_send_json_error( array( 'message' => 'Bad request.' ) );
	}
}
