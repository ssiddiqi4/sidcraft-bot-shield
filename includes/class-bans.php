<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

/** Address bans, kept in their own indexed table (one row per address). until = 0 means blocked for good. */
class Botvanguard_Bans {
	private static $seen = array();

	/** Ban an address. $seconds of 0 means permanently. $kind 'nf' marks the missing-pages rule. */
	public static function add( $ip, $seconds, $reason, $kind = 'auto' ) {
		if ( '' === $ip ) { return; }
		global $wpdb; $seconds = (int) $seconds; $now = time();
		$wpdb->query( $wpdb->prepare( 'INSERT INTO %i (ip, ban_until, reason, since, host) VALUES (%s, %d, %s, %d, %s) ON DUPLICATE KEY UPDATE ban_until = VALUES(ban_until), reason = VALUES(reason), since = VALUES(since)', Botvanguard_Db::t( 'bans' ), $ip, $seconds > 0 ? $now + $seconds : 0, substr( (string) $reason, 0, 255 ), $now, '' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- our own table.
		unset( self::$seen[ $ip ] );
		Botvanguard_Notify::schedule( $ip, (string) $reason, $seconds, $kind );
	}

	public static function is_banned( $ip ) {
		if ( '' === $ip ) { return false; }
		if ( isset( self::$seen[ $ip ] ) ) { return self::$seen[ $ip ]; }
		global $wpdb;
		$u = $wpdb->get_var( $wpdb->prepare( 'SELECT ban_until FROM %i WHERE ip = %s', Botvanguard_Db::t( 'bans' ), $ip ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- our own table, one indexed lookup.
		self::$seen[ $ip ] = null !== $u && ( 0 === (int) $u || (int) $u > time() );
		return self::$seen[ $ip ];
	}

	public static function remove( $ip ) {
		global $wpdb; $wpdb->delete( Botvanguard_Db::t( 'bans' ), array( 'ip' => $ip ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		unset( self::$seen[ $ip ] );
	}

	public static function set_host( $ip, $host ) {
		global $wpdb; $wpdb->update( Botvanguard_Db::t( 'bans' ), array( 'host' => substr( (string) $host, 0, 190 ) ), array( 'ip' => $ip ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
	}

	/** Current bans, newest first: ip => array( until, reason, since, host ). */
	public static function all() {
		global $wpdb; $out = array();
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM %i WHERE ban_until = 0 OR ban_until > %d ORDER BY since DESC LIMIT 1000', Botvanguard_Db::t( 'bans' ), time() ), ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		foreach ( (array) $rows as $r ) { $out[ $r['ip'] ] = array( 'until' => (int) $r['ban_until'], 'reason' => $r['reason'], 'since' => (int) $r['since'], 'host' => $r['host'] ); }
		return $out;
	}
}
