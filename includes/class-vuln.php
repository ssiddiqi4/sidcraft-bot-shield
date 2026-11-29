<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

/**
 * Known-vulnerability lookup for WordPress, plugins and themes through the WPScan API (needs the owner's own free or paid API token).
 * Results are remembered for a week and at most 20 lookups are made a day, so a free token is enough.
 */
class Botvanguard_Vuln {
	const CRON   = 'botvanguard_vuln';
	const DATA   = 'botvanguard_vuln_data';
	const DAILY  = 20;
	const API    = 'https://wpscan.com/api/v3/';

	public static function init() {
		add_action( self::CRON, array( __CLASS__, 'run' ) );
		add_action( 'init', array( __CLASS__, 'plan' ) );
		add_action( 'admin_notices', array( __CLASS__, 'notice' ) );
	}

	public static function plan() {
		if ( Botvanguard_Hardening::get( 'vuln_on' ) && '' !== Botvanguard_Hardening::get( 'vuln_key' ) ) { if ( ! wp_next_scheduled( self::CRON ) ) { wp_schedule_event( time() + 1200, 'daily', self::CRON ); } }
		else { wp_clear_scheduled_hook( self::CRON ); }
	}

	public static function data() { $d = get_option( self::DATA, array() ); return is_array( $d ) ? $d : array(); }

	/** Everything installed: key => array( type, slug, name, version ). */
	public static function inventory() {
		if ( ! function_exists( 'get_plugins' ) ) { require_once ABSPATH . 'wp-admin/includes/plugin.php'; }
		global $wp_version; $out = array();
		$out['core'] = array( 'type' => 'wordpresses', 'slug' => str_replace( '.', '', $wp_version ), 'name' => 'WordPress', 'version' => $wp_version );
		foreach ( get_plugins() as $file => $p ) { $slug = false !== strpos( $file, '/' ) ? dirname( $file ) : basename( $file, '.php' ); $out[ 'plugins/' . $slug ] = array( 'type' => 'plugins', 'slug' => $slug, 'name' => $p['Name'], 'version' => $p['Version'] ); }
		foreach ( wp_get_themes() as $slug => $t ) { $out[ 'themes/' . $slug ] = array( 'type' => 'themes', 'slug' => $slug, 'name' => $t->get( 'Name' ), 'version' => $t->get( 'Version' ) ); }
		return $out;
	}

	private static function fetch( $it ) {
		$r = wp_safe_remote_get( self::API . $it['type'] . '/' . rawurlencode( $it['slug'] ), array( 'timeout' => 12, 'headers' => array( 'Authorization' => 'Token token=' . Botvanguard_Hardening::get( 'vuln_key' ) ) ) );
		if ( is_wp_error( $r ) ) { return array( 'err' => $r->get_error_message() ); }
		$code = (int) wp_remote_retrieve_response_code( $r );
		if ( 404 === $code ) { return array( 'vulns' => array(), 'unknown' => true ); } // not in their database (premium or custom).
		if ( 200 !== $code ) { return array( 'err' => 'HTTP ' . $code, 'stop' => in_array( $code, array( 401, 403, 429 ), true ) ); }
		$j = json_decode( (string) wp_remote_retrieve_body( $r ), true ); if ( ! is_array( $j ) ) { return array( 'err' => 'bad answer' ); }
		$first = reset( $j ); $list = is_array( $first ) ? (array) ( $first['vulnerabilities'] ?? array() ) : array();
		return array( 'vulns' => self::affecting( $list, $it['version'] ) );
	}

	/** Only entries that still apply to the installed version: fixed_in missing (no fix yet) or newer than what is installed. */
	public static function affecting( array $list, $installed ) {
		$out = array();
		foreach ( $list as $v ) {
			if ( ! is_array( $v ) ) { continue; }
			$fix = isset( $v['fixed_in'] ) ? (string) $v['fixed_in'] : '';
			if ( '' !== $fix && version_compare( (string) $installed, $fix, '>=' ) ) { continue; }
			$out[] = array( 'id' => (string) ( $v['id'] ?? '' ), 'title' => substr( (string) ( $v['title'] ?? '' ), 0, 200 ), 'fixed_in' => $fix, 'type' => substr( (string) ( $v['vuln_type'] ?? '' ), 0, 40 ), 'cvss' => isset( $v['cvss']['score'] ) ? (string) $v['cvss']['score'] : '' );
		}
		return $out;
	}

	/** Look up what is due (new version or older than a week), at most DAILY times. Returns the number of lookups made. */
	public static function run( $force = false ) {
		if ( '' === Botvanguard_Hardening::get( 'vuln_key' ) ) { return 0; }
		$data = self::data(); $made = 0; $new_ids = array(); $day = gmdate( 'Ymd' );
		$used = (array) get_option( 'botvanguard_vuln_used', array() ); $n = ( ( $used['d'] ?? '' ) === $day ) ? (int) $used['n'] : 0;
		foreach ( self::inventory() as $key => $it ) {
			$c = $data[ $key ] ?? null;
			if ( $c && $c['ver'] === $it['version'] && time() - (int) $c['at'] < 7 * DAY_IN_SECONDS ) { continue; }
			if ( $n >= self::DAILY ) { break; }
			$res = self::fetch( $it ); $n++; $made++;
			if ( isset( $res['err'] ) ) { $data[ $key ] = array( 'ver' => $it['version'], 'at' => time() - 6 * DAY_IN_SECONDS, 'name' => $it['name'], 'vulns' => $c['vulns'] ?? array(), 'err' => $res['err'] ); if ( ! empty( $res['stop'] ) ) { break; } continue; }
			$old_ids = $c ? wp_list_pluck( (array) $c['vulns'], 'id' ) : array();
			foreach ( $res['vulns'] as $v ) { if ( ! in_array( $v['id'], $old_ids, true ) ) { $new_ids[] = $it['name'] . ' ' . $it['version'] . ': ' . $v['title']; } }
			$data[ $key ] = array( 'ver' => $it['version'], 'at' => time(), 'name' => $it['name'], 'vulns' => $res['vulns'], 'unknown' => ! empty( $res['unknown'] ) );
		}
		update_option( 'botvanguard_vuln_used', array( 'd' => $day, 'n' => $n ), false );
		$keys = array_keys( self::inventory() ); foreach ( array_keys( $data ) as $k ) { if ( ! in_array( $k, $keys, true ) ) { unset( $data[ $k ] ); } }
		update_option( self::DATA, $data, false );
		if ( $new_ids && ! $force ) {
			$e = (string) Botvanguard_Hardening::get( 'alert_email' ); $e = is_email( $e ) ? $e : (string) get_option( 'admin_email' );
			Botvanguard_Mailer::send( $e, '[' . wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ) . '] ' . __( 'Known vulnerabilities found', 'botvanguard' ), implode( "\n", array_slice( $new_ids, 0, 30 ) ) . "\n\n" . admin_url( 'admin.php?page=botvanguard-activity' ) );
		}
		return $made;
	}

	/** Items that currently have at least one open vulnerability. */
	public static function open() { $o = array(); foreach ( self::data() as $k => $c ) { if ( ! empty( $c['vulns'] ) ) { $o[ $k ] = $c; } } return $o; }

	public static function notice() {
		if ( ! current_user_can( 'update_plugins' ) || ! Botvanguard_Hardening::get( 'vuln_on' ) ) { return; }
		$o = self::open(); if ( ! $o ) { return; }
		echo '<div class="notice notice-error"><p><strong>' . esc_html( sprintf( /* translators: %d: number of items */ _n( 'Sidcraft BotVanguard: %d installed item has a known vulnerability.', 'Sidcraft BotVanguard: %d installed items have known vulnerabilities.', count( $o ), 'botvanguard' ), count( $o ) ) ) . '</strong> <a href="' . esc_url( admin_url( 'admin.php?page=botvanguard-activity' ) ) . '">' . esc_html__( 'See which', 'botvanguard' ) . '</a></p></div>';
	}
}
