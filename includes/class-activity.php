<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

/** Activity log: who signed in, who was created or promoted, plugins and themes installed, files edited, settings changed. With alerts for the events that matter most. */
class Botvanguard_Activity {

	public static function init() {
		if ( ! Botvanguard_Hardening::get( 'activity_on' ) ) { return; }
		add_action( 'wp_login', array( __CLASS__, 'login' ), 20, 2 );
		add_action( 'wp_login_failed', array( __CLASS__, 'login_failed' ), 20, 1 );
		add_action( 'user_register', array( __CLASS__, 'registered' ), 10, 1 );
		add_action( 'delete_user', array( __CLASS__, 'deleted' ), 10, 1 );
		add_action( 'set_user_role', array( __CLASS__, 'role_set' ), 10, 3 );
		add_action( 'add_user_role', array( __CLASS__, 'role_added' ), 10, 2 );
		add_action( 'after_password_reset', array( __CLASS__, 'pw_reset' ), 10, 1 );
		add_action( 'profile_update', array( __CLASS__, 'profile' ), 10, 3 );
		add_action( 'activated_plugin', function ( $p ) { Botvanguard_Activity::log( 'plugin_on', $p ); } );
		add_action( 'deactivated_plugin', function ( $p ) { Botvanguard_Activity::log( 'plugin_off', $p ); } );
		add_action( 'deleted_plugin', function ( $p ) { Botvanguard_Activity::log( 'plugin_deleted', $p ); } );
		add_action( 'switch_theme', function ( $n ) { Botvanguard_Activity::log( 'theme_switch', $n ); } );
		add_action( 'upgrader_process_complete', array( __CLASS__, 'upgraded' ), 10, 2 );
		add_action( 'admin_init', array( __CLASS__, 'file_edit' ) );
		foreach ( array( 'admin_email', 'siteurl', 'home', 'users_can_register', 'default_role' ) as $o ) {
			add_action( 'update_option_' . $o, function ( $old, $new ) use ( $o ) { Botvanguard_Activity::log( 'setting', $o . ': ' . ( is_scalar( $old ) ? $old : '' ) . ' → ' . ( is_scalar( $new ) ? $new : '' ) ); }, 10, 2 );
		}
		add_action( 'wp_create_application_password', function ( $uid ) { Botvanguard_Activity::log( 'app_password', '', (int) $uid ); } );
	}

	/** Write one row. $uid 0 = the signed-in user. */
	public static function log( $event, $detail = '', $uid = 0, $username = '' ) {
		global $wpdb;
		if ( ! $uid && function_exists( 'get_current_user_id' ) ) { $uid = get_current_user_id(); }
		if ( '' === $username && $uid ) { $u = get_userdata( $uid ); $username = $u ? $u->user_login : ''; }
		$wpdb->insert( Botvanguard_Db::t( 'activity' ), array( 't' => time(), 'uid' => (int) $uid, 'user' => substr( (string) $username, 0, 60 ), 'ev' => substr( (string) $event, 0, 40 ), 'detail' => substr( (string) $detail, 0, 500 ), 'ip' => substr( Botvanguard_Guard::client_ip(), 0, 45 ) ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- our own table.
	}

	public static function login( $login, $user ) {
		self::log( 'login', '', $user->ID, $login );
		if ( user_can( $user, 'manage_options' ) ) { self::country_check( $user ); }
	}

	public static function login_failed( $username ) {
		if ( Botvanguard_Counter::hit( 'actfail|' . Botvanguard_Guard::client_ip(), 60 ) > 5 ) { return; } // a flood of guesses is one line, not thousands.
		self::log( 'login_failed', '', 0, (string) $username );
	}

	public static function registered( $uid ) {
		$u = get_userdata( $uid ); if ( ! $u ) { return; }
		self::log( 'user_created', implode( ',', (array) $u->roles ), $uid, $u->user_login );
		if ( in_array( 'administrator', (array) $u->roles, true ) ) { self::alert_admin( sprintf( /* translators: 1: user name 2: who */ __( 'A new administrator account was created: %1$s (by %2$s).', 'sidcraft-botvanguard' ), $u->user_login, self::actor() ) ); }
	}

	public static function deleted( $uid ) { $u = get_userdata( $uid ); self::log( 'user_deleted', $u ? $u->user_login : '', 0 ); }

	public static function role_set( $uid, $role, $old ) {
		self::log( 'role', implode( ',', (array) $old ) . ' → ' . $role, $uid );
		if ( 'administrator' === $role && ! in_array( 'administrator', (array) $old, true ) && ! doing_action( 'user_register' ) ) {
			$u = get_userdata( $uid ); self::alert_admin( sprintf( /* translators: 1: user name 2: who */ __( 'A user was made an administrator: %1$s (by %2$s).', 'sidcraft-botvanguard' ), $u ? $u->user_login : '#' . $uid, self::actor() ) );
		}
	}

	public static function role_added( $uid, $role ) {
		self::log( 'role', '+ ' . $role, $uid );
		if ( 'administrator' === $role ) { $u = get_userdata( $uid ); self::alert_admin( sprintf( /* translators: 1: user name 2: who */ __( 'A user was made an administrator: %1$s (by %2$s).', 'sidcraft-botvanguard' ), $u ? $u->user_login : '#' . $uid, self::actor() ) ); }
	}

	public static function pw_reset( $user ) { self::log( 'password_reset', '', $user->ID, $user->user_login ); }

	public static function profile( $uid, $old, $data ) {
		if ( isset( $old->user_email, $data['user_email'] ) && $old->user_email !== $data['user_email'] ) { self::log( 'email_changed', $old->user_email . ' → ' . $data['user_email'], $uid ); }
	}

	public static function upgraded( $upgrader, $info ) {
		$type = $info['type'] ?? ''; $act = $info['action'] ?? '';
		if ( ! in_array( $act, array( 'install', 'update' ), true ) || ! in_array( $type, array( 'plugin', 'theme', 'core' ), true ) ) { return; }
		$what = 'core' === $type ? 'WordPress' : implode( ', ', array_slice( (array) ( $info['plugins'] ?? $info['themes'] ?? array( $upgrader->result['destination_name'] ?? '' ) ), 0, 6 ) );
		self::log( $type . '_' . $act, $what );
		if ( class_exists( 'Botvanguard_Integrity' ) ) { Botvanguard_Integrity::note_update(); }
	}

	/** The theme / plugin file editor posts here when someone saves a file. */
	public static function file_edit() {
		if ( empty( $_POST['action'] ) || 'edit-theme-plugin-file' !== $_POST['action'] || ! current_user_can( 'edit_plugins' ) ) { return; } // phpcs:ignore WordPress.Security.NonceVerification, WordPress.Security.ValidatedSanitizedInput -- only looks at which action this is; the nonce is checked right below, before anything is logged.
		// The editor sends its own nonce: 'edit-plugin_<file>' for a plugin file, 'edit-theme_<theme>_<file>' for a theme file. Nothing is logged or mailed unless it is valid.
		$nonce = isset( $_POST['nonce'] ) ? sanitize_text_field( wp_unslash( $_POST['nonce'] ) ) : '';
		$f     = isset( $_POST['file'] ) ? sanitize_text_field( wp_unslash( $_POST['file'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification -- verified next.
		$theme = isset( $_POST['theme'] ) ? sanitize_text_field( wp_unslash( $_POST['theme'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification -- verified next.
		$plug  = isset( $_POST['plugin'] ) ? sanitize_text_field( wp_unslash( $_POST['plugin'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification -- verified next.
		if ( '' === $nonce || '' === $f ) { return; }
		$ok = '' !== $plug ? wp_verify_nonce( $nonce, 'edit-plugin_' . $f ) : ( '' !== $theme && wp_verify_nonce( $nonce, 'edit-theme_' . $theme . '_' . $f ) );
		if ( ! $ok ) { return; }
		self::log( 'file_edit', $f );
		self::alert_admin( sprintf( /* translators: 1: file 2: user */ __( 'A file was edited in the dashboard: %1$s (by %2$s).', 'sidcraft-botvanguard' ), $f, self::actor() ) );
	}

	private static function actor() { $u = wp_get_current_user(); return $u && $u->exists() ? $u->user_login : __( 'unknown', 'sidcraft-botvanguard' ); }

	private static function alert_to() {
		$e = (string) Botvanguard_Hardening::get( 'alert_email' ); return is_email( $e ) ? $e : (string) get_option( 'admin_email' );
	}

	public static function alert_admin( $msg ) {
		if ( ! Botvanguard_Hardening::get( 'alert_admin' ) ) { return; }
		if ( Botvanguard_Counter::hit( 'actalert|' . md5( $msg ), HOUR_IN_SECONDS ) > 1 ) { return; }
		self::mail( __( 'Security alert', 'sidcraft-botvanguard' ), $msg );
	}

	private static function mail( $subject, $msg ) {
		$site = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		$ip   = Botvanguard_Guard::client_ip();
		Botvanguard_Alert::send( '[' . $site . '] ' . $subject, $msg . "\n\n" . sprintf( /* translators: 1: IP 2: URL */ __( "Address: %1\$s\nSite: %2\$s", 'sidcraft-botvanguard' ), '' === $ip ? '?' : $ip, home_url() ) );
	}

	/** An administrator signed in from a country they have not used before. The first sign-in only records the country. */
	private static function country_check( $user ) {
		if ( ! Botvanguard_Hardening::get( 'alert_country' ) ) { return; }
		$ip = Botvanguard_Guard::client_ip(); if ( '' === $ip ) { return; }
		$c = (string) Botvanguard_Geo::country( $ip ); if ( '' === $c ) { return; }
		$seen = get_user_meta( $user->ID, 'botvanguard_countries', true ); $seen = is_array( $seen ) ? $seen : array();
		if ( in_array( $c, $seen, true ) ) { return; }
		$seen[] = $c; update_user_meta( $user->ID, 'botvanguard_countries', array_slice( $seen, -20 ) );
		if ( count( $seen ) < 2 ) { return; }
		self::log( 'new_country', $c, $user->ID, $user->user_login );
		self::mail( __( 'Administrator signed in from a new country', 'sidcraft-botvanguard' ), sprintf( /* translators: 1: user 2: country code */ __( 'The administrator %1$s signed in from a country not seen before: %2$s. If this was not them, change the password and sign out all sessions.', 'sidcraft-botvanguard' ), $user->user_login, $c ) );
	}

	// ---- reading ----
	public static function labels() {
		return array(
			'login' => __( 'Signed in', 'sidcraft-botvanguard' ), 'recovery' => __( 'Recovery link used', 'sidcraft-botvanguard' ), 'login_failed' => __( 'Failed sign-in', 'sidcraft-botvanguard' ), 'user_created' => __( 'User created', 'sidcraft-botvanguard' ), 'user_deleted' => __( 'User deleted', 'sidcraft-botvanguard' ),
			'role' => __( 'Role changed', 'sidcraft-botvanguard' ), 'password_reset' => __( 'Password reset', 'sidcraft-botvanguard' ), 'email_changed' => __( 'Email changed', 'sidcraft-botvanguard' ),
			'plugin_on' => __( 'Plugin activated', 'sidcraft-botvanguard' ), 'plugin_off' => __( 'Plugin deactivated', 'sidcraft-botvanguard' ), 'plugin_deleted' => __( 'Plugin deleted', 'sidcraft-botvanguard' ),
			'plugin_install' => __( 'Plugin installed', 'sidcraft-botvanguard' ), 'plugin_update' => __( 'Plugin updated', 'sidcraft-botvanguard' ), 'theme_install' => __( 'Theme installed', 'sidcraft-botvanguard' ), 'theme_update' => __( 'Theme updated', 'sidcraft-botvanguard' ),
			'theme_switch' => __( 'Theme switched', 'sidcraft-botvanguard' ), 'core_update' => __( 'WordPress updated', 'sidcraft-botvanguard' ), 'file_edit' => __( 'File edited', 'sidcraft-botvanguard' ), 'setting' => __( 'Site setting changed', 'sidcraft-botvanguard' ),
			'app_password' => __( 'Application password created', 'sidcraft-botvanguard' ), 'new_country' => __( 'New country', 'sidcraft-botvanguard' ), 'file_repair' => __( 'File repaired', 'sidcraft-botvanguard' ), 'reinfection' => __( 'File changed again after clean-up', 'sidcraft-botvanguard' ), 'holiday' => __( 'Holiday mode', 'sidcraft-botvanguard' ), 'cloak' => __( 'Cloaking check', 'sidcraft-botvanguard' ),
		);
	}

	public static function query( $event = '', $page = 1, $per = 50 ) {
		global $wpdb; $t = Botvanguard_Db::t( 'activity' ); $off = max( 0, ( $page - 1 ) * $per );
		if ( '' !== $event ) {
			$total = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE ev = %s', $t, $event ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$rows  = $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM %i WHERE ev = %s ORDER BY id DESC LIMIT %d OFFSET %d', $t, $event, $per, $off ), ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		} else {
			$total = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', $t ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$rows  = $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM %i ORDER BY id DESC LIMIT %d OFFSET %d', $t, $per, $off ), ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		}
		return array( 'total' => $total, 'rows' => (array) $rows );
	}

	public static function clear() { global $wpdb; $wpdb->query( $wpdb->prepare( 'TRUNCATE TABLE %i', Botvanguard_Db::t( 'activity' ) ) ); } // phpcs:ignore WordPress.DB.DirectDatabaseQuery
}
