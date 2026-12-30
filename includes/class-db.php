<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

/**
 * Own tables for the things that change on (almost) every request: counters, the blocked log, daily totals and bans.
 * They replace transients and big serialised options, so a flood of bad requests costs one small indexed write instead of
 * reading and rewriting whole option arrays, and counts stay correct when requests overlap.
 */
class Botvanguard_Db {
	const VERSION = '4';
	const OPT     = 'botvanguard_db';
	const CRON    = 'botvanguard_db_prune';

	public static function t( $name ) { global $wpdb; return $wpdb->prefix . 'botvanguard_' . $name; }

	public static function init() {
		self::maybe_install();
		add_action( self::CRON, array( __CLASS__, 'prune' ) );
		if ( ! wp_next_scheduled( self::CRON ) ) { wp_schedule_event( time() + 600, 'hourly', self::CRON ); }
	}

	public static function maybe_install() {
		if ( self::VERSION === get_option( self::OPT ) ) { return; }
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		$c = $wpdb->get_charset_collate();
		// Earlier versions named the ban-expiry column with a reserved SQL word; rename it before the table definition below is applied.
		$bans = self::t( 'bans' );
		if ( $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $bans ) ) ) === $bans && $wpdb->get_var( $wpdb->prepare( 'SHOW COLUMNS FROM %i LIKE %s', $bans, 'until' ) ) ) { // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- our own table, once.
			$wpdb->query( $wpdb->prepare( 'ALTER TABLE %i DROP INDEX `until`', $bans ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery,WordPress.DB.PreparedSQL.NotPrepared -- our own table, once.
			$wpdb->query( $wpdb->prepare( 'ALTER TABLE %i CHANGE `until` `ban_until` int(10) unsigned NOT NULL DEFAULT 0', $bans ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery,WordPress.DB.PreparedSQL.NotPrepared -- our own table, once.
		}
		dbDelta( 'CREATE TABLE ' . self::t( 'hits' ) . " (
			k varchar(64) NOT NULL,
			n int(10) unsigned NOT NULL DEFAULT 0,
			exp int(10) unsigned NOT NULL DEFAULT 0,
			PRIMARY KEY  (k),
			KEY exp (exp)
		) $c;" );
		dbDelta( 'CREATE TABLE ' . self::t( 'log' ) . " (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			t int(10) unsigned NOT NULL,
			a varchar(10) NOT NULL DEFAULT '',
			r varchar(48) NOT NULL DEFAULT '',
			ip varchar(45) NOT NULL DEFAULT '',
			ua varchar(160) NOT NULL DEFAULT '',
			p varchar(200) NOT NULL DEFAULT '',
			c varchar(4) NOT NULL DEFAULT '',
			PRIMARY KEY  (id),
			KEY t (t),
			KEY r (r)
		) $c;" );
		dbDelta( 'CREATE TABLE ' . self::t( 'stats' ) . " (
			d int(10) unsigned NOT NULL,
			r varchar(48) NOT NULL,
			a varchar(10) NOT NULL,
			n int(10) unsigned NOT NULL DEFAULT 0,
			PRIMARY KEY  (d,r,a)
		) $c;" );
		dbDelta( 'CREATE TABLE ' . self::t( 'bans' ) . " (
			ip varchar(45) NOT NULL,
			ban_until int(10) unsigned NOT NULL DEFAULT 0,
			reason varchar(255) NOT NULL DEFAULT '',
			since int(10) unsigned NOT NULL DEFAULT 0,
			host varchar(190) NOT NULL DEFAULT '',
			PRIMARY KEY  (ip),
			KEY ban_until (ban_until)
		) $c;" );
		dbDelta( 'CREATE TABLE ' . self::t( 'activity' ) . " (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			t int(10) unsigned NOT NULL,
			uid bigint(20) unsigned NOT NULL DEFAULT 0,
			user varchar(60) NOT NULL DEFAULT '',
			ev varchar(40) NOT NULL DEFAULT '',
			detail varchar(500) NOT NULL DEFAULT '',
			ip varchar(45) NOT NULL DEFAULT '',
			PRIMARY KEY  (id),
			KEY t (t),
			KEY ev (ev),
			KEY uid (uid)
		) $c;" );
		foreach ( array( 'hits', 'log', 'stats', 'bans', 'activity' ) as $k ) { // record the version only when every table really exists, so a failed creation is tried again on the next load.
			if ( self::t( $k ) !== $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( self::t( $k ) ) ) ) ) { return; } // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- checking our own tables.
		}
		self::migrate();
		update_option( self::OPT, self::VERSION, true );
	}

	/** Move what older versions kept in options into the tables (once). */
	private static function migrate() {
		global $wpdb;
		$log = get_option( 'sidcraft_botshield_log', array() );
		if ( is_array( $log ) ) {
			foreach ( array_reverse( array_slice( $log, 0, 500 ) ) as $r ) {
				if ( ! is_array( $r ) || empty( $r['t'] ) ) { continue; }
				$wpdb->insert( self::t( 'log' ), array( 't' => (int) $r['t'], 'a' => substr( (string) ( $r['a'] ?? '' ), 0, 10 ), 'r' => substr( (string) ( $r['r'] ?? '' ), 0, 48 ), 'ip' => substr( (string) ( $r['ip'] ?? '' ), 0, 45 ), 'ua' => substr( (string) ( $r['ua'] ?? '' ), 0, 160 ), 'p' => substr( (string) ( $r['p'] ?? '' ), 0, 200 ), 'c' => substr( (string) ( $r['c'] ?? '' ), 0, 4 ) ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- one-time move of our own data.
			}
		}
		$st = get_option( 'sidcraft_botshield_stats', array() );
		if ( is_array( $st ) ) {
			foreach ( $st as $day => $d ) {
				if ( ! is_array( $d ) ) { continue; }
				foreach ( (array) ( $d['reasons'] ?? array() ) as $r => $n ) { $wpdb->replace( self::t( 'stats' ), array( 'd' => (int) $day, 'r' => substr( (string) $r, 0, 48 ), 'a' => 'block', 'n' => (int) $n ) ); } // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			}
		}
		$reg = get_option( 'sidcraft_botshield_bans', array() ); $perm = get_option( 'sidcraft_botshield_perm', array() );
		if ( is_array( $reg ) ) {
			foreach ( $reg as $ip => $b ) {
				if ( ! is_array( $b ) ) { continue; }
				$until = (int) ( $b['until'] ?? 0 );
				if ( 0 !== $until && $until < time() ) { continue; }
				$wpdb->replace( self::t( 'bans' ), array( 'ip' => substr( (string) $ip, 0, 45 ), 'ban_until' => $until, 'reason' => substr( (string) ( $b['reason'] ?? '' ), 0, 255 ), 'since' => (int) ( $b['since'] ?? time() ), 'host' => substr( (string) ( $b['host'] ?? '' ), 0, 190 ) ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			}
		}
		if ( is_array( $perm ) ) {
			foreach ( array_keys( $perm ) as $ip ) { $wpdb->query( $wpdb->prepare( 'INSERT IGNORE INTO %i (ip, ban_until, reason, since) VALUES (%s, 0, %s, %d)', self::t( 'bans' ), substr( (string) $ip, 0, 45 ), 'Blocked for good', time() ) ); } // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		}
		foreach ( array( 'sidcraft_botshield_log', 'sidcraft_botshield_stats', 'sidcraft_botshield_bans', 'sidcraft_botshield_perm' ) as $o ) { delete_option( $o ); }
	}

	public static function prune() {
		global $wpdb;
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE exp < %d', self::t( 'hits' ), time() ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- our own table.
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE ban_until > 0 AND ban_until < %d', self::t( 'bans' ), time() ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE t < %d', self::t( 'log' ), time() - 30 * DAY_IN_SECONDS ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE d < %d', self::t( 'stats' ), (int) gmdate( 'Ymd', time() - 35 * DAY_IN_SECONDS ) ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$days = max( 7, (int) Botvanguard_Hardening::get( 'activity_days' ) );
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE t < %d', self::t( 'activity' ), time() - $days * DAY_IN_SECONDS ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
	}

	public static function drop() {
		global $wpdb;
		foreach ( array( 'hits', 'log', 'stats', 'bans', 'activity' ) as $n ) { $wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', self::t( $n ) ) ); } // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.DirectDatabaseQuery.SchemaChange
		delete_option( self::OPT );
	}
}

/** Fixed-window counters that are atomic: object cache, APCu, or one upsert on our own table. */
class Botvanguard_Counter {
	/** Count one event for $key and return how many happened in the current $seconds window. */
	public static function hit( $key, $seconds ) {
		$seconds = max( 1, (int) $seconds ); $k = substr( 'bv_' . md5( (string) $key ), 0, 40 );
		if ( function_exists( 'wp_using_ext_object_cache' ) && wp_using_ext_object_cache() ) {
			wp_cache_add( $k, 0, 'botvanguard', $seconds ); $n = wp_cache_incr( $k, 1, 'botvanguard' );
			return false === $n ? 1 : (int) $n;
		}
		if ( function_exists( 'apcu_inc' ) && function_exists( 'apcu_enabled' ) && apcu_enabled() ) {
			apcu_add( $k, 0, $seconds ); $n = apcu_inc( $k );
			return false === $n ? 1 : (int) $n;
		}
		global $wpdb; $now = time(); $exp = $now + $seconds; $t = Botvanguard_Db::t( 'hits' );
		// n restarts at 1 once the window has ended; LAST_INSERT_ID(expr) hands the new value back without a second query.
		$wpdb->query( $wpdb->prepare( "INSERT INTO %i (k, n, exp) VALUES (%s, 1, %d) ON DUPLICATE KEY UPDATE n = LAST_INSERT_ID(IF(exp < %d, 1, n + 1)), exp = IF(exp < %d, %d, exp)", $t, $k, $exp, $now, $now, $exp ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- our own table, atomic upsert.
		$id = (int) $wpdb->insert_id;
		return $id > 0 ? $id : 1;
	}

	/** Start counting again for $key. */
	public static function reset( $key ) {
		$k = substr( 'bv_' . md5( (string) $key ), 0, 40 );
		if ( function_exists( 'wp_using_ext_object_cache' ) && wp_using_ext_object_cache() ) { wp_cache_delete( $k, 'botvanguard' ); return; }
		if ( function_exists( 'apcu_delete' ) && function_exists( 'apcu_enabled' ) && apcu_enabled() ) { apcu_delete( $k ); return; }
		global $wpdb; $wpdb->delete( Botvanguard_Db::t( 'hits' ), array( 'k' => $k ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
	}
}
