<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

class Botvanguard_Log {

	public static function add( $action, $reason, $ip, $ua, $path, $country = '', $time = 0 ) {
		global $wpdb;
		$time = $time ? (int) $time : time(); $action = 'block' === $action ? 'block' : 'monitor';
		$wpdb->query( $wpdb->prepare( 'INSERT INTO %i (d, r, a, n) VALUES (%d, %s, %s, 1) ON DUPLICATE KEY UPDATE n = n + 1', Botvanguard_Db::t( 'stats' ), (int) gmdate( 'Ymd', $time ), substr( (string) $reason, 0, 48 ), $action ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- our own table.
		if ( ! Botvanguard_Settings::get( 'keep_log' ) ) { return; }
		// One address repeating the same thing is counted above but only written to the list a few times a minute.
		if ( Botvanguard_Counter::hit( 'lg|' . $ip . '|' . $reason, 60 ) > 3 ) { return; }
		$wpdb->insert( Botvanguard_Db::t( 'log' ), array( 't' => $time, 'a' => $action, 'r' => substr( (string) $reason, 0, 48 ), 'ip' => substr( (string) $ip, 0, 45 ), 'ua' => substr( (string) $ua, 0, 160 ), 'p' => substr( (string) $path, 0, 200 ), 'c' => substr( (string) $country, 0, 4 ) ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
	}

	/** Reason codes grouped into the types shown on the overview card. */
	public static function types() {
		return array(
			'bots'    => array( __( 'Bad bots', 'sidcraft-botvanguard' ), '#b32d2e' ),
			'probes'  => array( __( 'Attack probes & bans', 'sidcraft-botvanguard' ), '#8a2be2' ),
			'country' => array( __( 'Country', 'sidcraft-botvanguard' ), '#2271b1' ),
			'ip'      => array( __( 'Blocked addresses', 'sidcraft-botvanguard' ), '#bd5b00' ),
			'vpn'     => array( __( 'VPN / proxy / Tor', 'sidcraft-botvanguard' ), '#007a5a' ),
			'waf'     => array( __( 'Firewall rules', 'sidcraft-botvanguard' ), '#d63638' ),
			'login'   => array( __( 'Login protection', 'sidcraft-botvanguard' ), '#996800' ),
			'ddos'    => array( __( 'DDoS', 'sidcraft-botvanguard' ), '#7a1f1f' ),
			'rest'    => array( __( 'REST API', 'sidcraft-botvanguard' ), '#0a7ea4' ),
			'rate'    => array( __( 'Too many requests', 'sidcraft-botvanguard' ), '#646970' ),
		);
	}

	public static function type_of( $reason ) {
		if ( 0 === strpos( $reason, 'bad_bot' ) || in_array( $reason, array( 'empty_ua', 'fake_bot', 'custom_block' ), true ) ) { return 'bots'; }
		if ( in_array( $reason, array( 'scanner_path', 'trap', 'banned' ), true ) ) { return 'probes'; }
		if ( 0 === strpos( $reason, 'waf_' ) || in_array( $reason, array( 'enum_author', 'blank_post' ), true ) ) { return 'waf'; }
		if ( 0 === strpos( $reason, 'rest_' ) ) { return 'rest'; }
		if ( 0 === strpos( $reason, 'ddos_' ) ) { return 'ddos'; }
		if ( 0 === strpos( $reason, 'brute_' ) || 'login_url' === $reason ) { return 'login'; }
		if ( 0 === strpos( $reason, 'geo_' ) ) { return 'country'; }
		if ( 'ip_blocked' === $reason ) { return 'ip'; }
		if ( in_array( $reason, array( 'tor', 'vpn', 'datacenter', 'proxy_header', 'vpn_api' ), true ) ) { return 'vpn'; }
		return 'rate';
	}

	/** Totals for the last $days days: array( blocked, monitored, by_type => array( type => count ) ). */
	public static function summary( $days ) {
		global $wpdb; $out = array( 'blocked' => 0, 'monitored' => 0, 'by_type' => array() );
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT r, a, SUM(n) AS n FROM %i WHERE d >= %d GROUP BY r, a', Botvanguard_Db::t( 'stats' ), (int) gmdate( 'Ymd', time() - ( $days - 1 ) * DAY_IN_SECONDS ) ), ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		foreach ( (array) $rows as $r ) {
			$n = (int) $r['n'];
			if ( 'block' === $r['a'] ) { $out['blocked'] += $n; } else { $out['monitored'] += $n; }
			$t = self::type_of( $r['r'] ); $out['by_type'][ $t ] = ( $out['by_type'][ $t ] ?? 0 ) + $n;
		}
		return $out;
	}

	/** The newest 500 entries (last 30 days), as before: t, a, r, ip, ua, p, c. */
	public static function entries() {
		global $wpdb;
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT t, a, r, ip, ua, p, c FROM %i WHERE t >= %d ORDER BY id DESC LIMIT 500', Botvanguard_Db::t( 'log' ), time() - 30 * DAY_IN_SECONDS ), ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		foreach ( (array) $rows as &$r ) { $r['t'] = (int) $r['t']; }
		return is_array( $rows ) ? $rows : array();
	}

	public static function clear() {
		global $wpdb;
		foreach ( array( 'log', 'stats' ) as $n ) { $wpdb->query( $wpdb->prepare( 'TRUNCATE TABLE %i', Botvanguard_Db::t( $n ) ) ); } // phpcs:ignore WordPress.DB.DirectDatabaseQuery
	}
}
