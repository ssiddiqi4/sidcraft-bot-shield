<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

/**
 * File change watch. The first run records a fingerprint of every code file in plugins, themes, mu-plugins, the WordPress folders and
 * the site root. Later runs list what is new, changed or gone since then, for premium and custom code too (nothing to compare with online).
 * Changes made by a WordPress update the same day are accepted by themselves.
 */
class Botvanguard_Integrity {
	const CRON   = 'botvanguard_integrity';
	const RESULT = 'botvanguard_integrity_result';
	const UPD    = 'botvanguard_integrity_upd';
	const BUDGET = 12; // seconds per step.

	public static function init() {
		add_action( self::CRON, array( __CLASS__, 'step' ) );
		add_action( 'init', array( __CLASS__, 'plan' ) );
	}

	public static function plan() {
		if ( Botvanguard_Hardening::get( 'int_on' ) ) { if ( ! wp_next_scheduled( self::CRON ) ) { wp_schedule_event( time() + 900, 'daily', self::CRON ); } }
		else { wp_clear_scheduled_hook( self::CRON ); }
	}

	/** WordPress just installed or updated something: the files that changed because of it are expected. */
	public static function note_update() { update_option( self::UPD, time(), false ); }

	private static function file( $n ) { return rtrim( Botvanguard_Lists::dir(), '/' ) . '/' . Botvanguard_Lists::private_name( $n ); }
	private static function read( $n, $d = array() ) { $f = self::file( $n ); if ( ! is_file( $f ) ) { return $d; } $j = json_decode( (string) file_get_contents( $f ), true ); return is_array( $j ) ? $j : $d; } // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- our own data file.
	private static function write( $n, $v ) { Botvanguard_Lists::ensure_dir(); file_put_contents( self::file( $n ), wp_json_encode( $v ) ); } // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- our own data file.

	/** Folders to watch: path => php-only? */
	private static function roots() {
		$r = array( ABSPATH . 'wp-admin' => false, ABSPATH . 'wp-includes' => false, Botvanguard_Paths::plugins_dir() => false, get_theme_root() => false );
		if ( defined( 'WPMU_PLUGIN_DIR' ) ) { $r[ WPMU_PLUGIN_DIR ] = false; }
		$up = wp_get_upload_dir(); if ( empty( $up['error'] ) ) { $r[ $up['basedir'] ] = true; } // a PHP file in uploads is never normal.
		$out = array(); foreach ( $r as $p => $php ) { $p = wp_normalize_path( (string) $p ); if ( is_dir( $p ) ) { $out[ rtrim( $p, '/' ) ] = $php; } }
		return $out;
	}

	private static function skip_dir( $name ) {
		return in_array( strtolower( $name ), array( 'cache', 'caches', 'tmp', 'temp', 'node_modules', '.git', '.svn', 'logs', 'log', 'upgrade', 'backups', 'backup', 'languages', 'sidcraft-bot-shield' ), true );
	}

	private static function watched( $name, $php_only ) {
		$e = strtolower( pathinfo( $name, PATHINFO_EXTENSION ) );
		if ( in_array( $e, array( 'php', 'phtml', 'phar', 'php5', 'php7', 'inc' ), true ) ) { return true; }
		return ! $php_only && in_array( $name, array( '.htaccess', '.user.ini', 'php.ini' ), true );
	}

	public static function start() {
		$q = array(); foreach ( self::roots() as $p => $php ) { $q[] = array( $p, $php ); }
		self::write( 'integrity-state.json', array( 'queue' => $q, 'found' => array(), 'root_files' => false, 'started' => time() ) );
		self::step();
	}

	/** Walk folders for a few seconds at a time; when done, compare with the saved fingerprints. */
	public static function step() {
		$st = self::read( 'integrity-state.json', array() );
		if ( empty( $st['queue'] ) && empty( $st['found'] ) && empty( $st['root_files'] ) ) { self::start(); return; }
		$base = self::read( 'integrity-base.json', array() ); $old = (array) ( $base['files'] ?? array() ); $t0 = microtime( true );
		if ( empty( $st['root_files'] ) ) { // files directly in the site folder (wp-config.php, index.php, .htaccess ...).
			foreach ( (array) scandir( ABSPATH ) as $n ) { $p = ABSPATH . $n; if ( is_file( $p ) && self::watched( $n, false ) ) { $st['found'] = self::add( $st['found'], $p, $old ); } }
			$st['root_files'] = true;
		}
		while ( ! empty( $st['queue'] ) && microtime( true ) - $t0 < self::BUDGET ) {
			list( $dir, $php ) = array_pop( $st['queue'] );
			$items = @scandir( $dir ); if ( ! is_array( $items ) ) { continue; } // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- unreadable folders are skipped.
			foreach ( $items as $n ) {
				if ( '.' === $n || '..' === $n ) { continue; }
				$p = $dir . '/' . $n;
				if ( is_link( $p ) ) { continue; }
				if ( is_dir( $p ) ) { if ( ! self::skip_dir( $n ) ) { $st['queue'][] = array( $p, $php ); } continue; }
				if ( self::watched( $n, $php ) ) { $st['found'] = self::add( $st['found'], $p, $old ); }
			}
		}
		if ( ! empty( $st['queue'] ) ) { self::write( 'integrity-state.json', $st ); wp_schedule_single_event( time() + 60, self::CRON ); return; }
		wp_delete_file( self::file( 'integrity-state.json' ) );
		self::finish( $st['found'], $base );
	}

	private static function add( $found, $path, $old ) {
		$rel = Botvanguard_Paths::to_rel( $path ); if ( '' === $rel ) { $rel = ltrim( str_replace( wp_normalize_path( ABSPATH ), '', wp_normalize_path( $path ) ), '/' ); }
		$sz = (int) @filesize( $path ); $mt = (int) @filemtime( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( isset( $old[ $rel ] ) && (int) $old[ $rel ][0] === $sz && (int) $old[ $rel ][1] === $mt ) { $found[ $rel ] = $old[ $rel ]; return $found; } // untouched: reuse the fingerprint.
		$h = $sz > 8 * MB_IN_BYTES ? 'big' : (string) @md5_file( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		$found[ $rel ] = array( $sz, $mt, $h );
		return $found;
	}

	private static function finish( $found, $base ) {
		$old = (array) ( $base['files'] ?? array() ); $now = time();
		if ( ! $old ) { // first run: this is the starting point.
			self::write( 'integrity-base.json', array( 'built' => $now, 'files' => $found ) ); Botvanguard_Baseline::schedule();
			update_option( self::RESULT, array( 'time' => $now, 'first' => true, 'total' => count( $found ), 'new' => array(), 'changed' => array(), 'deleted' => array(), 'updated' => 0 ), false );
			return;
		}
		$new = $chg = $del = array();
		foreach ( $found as $rel => $f ) { if ( ! isset( $old[ $rel ] ) ) { $new[] = $rel; } elseif ( $old[ $rel ][2] !== $f[2] ) { $chg[] = $rel; } }
		foreach ( $old as $rel => $f ) { if ( ! isset( $found[ $rel ] ) ) { $del[] = $rel; } }
		$upd = (int) get_option( self::UPD, 0 ); $expected = 0;
		if ( $upd && $now - $upd < 26 * HOUR_IN_SECONDS ) { // a WordPress update ran: changes inside plugins, themes and core are its work.
			$is_code = function ( $r ) { return (bool) preg_match( '#^(wp-admin/|wp-includes/|wp-content/(plugins|themes|mu-plugins)/)#', $r ) && false === strpos( $r, '.php/' ); };
			foreach ( array( 'new', 'chg', 'del' ) as $k ) { $keep = array(); foreach ( $$k as $r ) { if ( $is_code( $r ) && 'uploads' !== substr( $r, 0, 7 ) ) { $expected++; } else { $keep[] = $r; } } $$k = $keep; }
			delete_option( self::UPD );
		}
		$res = array( 'time' => $now, 'first' => false, 'total' => count( $found ), 'new' => array_slice( $new, 0, 300 ), 'changed' => array_slice( $chg, 0, 300 ), 'deleted' => array_slice( $del, 0, 300 ), 'n' => array( count( $new ), count( $chg ), count( $del ) ), 'updated' => $expected );
		self::write( 'integrity-base.json', array( 'built' => (int) ( $base['built'] ?? $now ), 'files' => self::merge_pending( $found, $old, $new, $chg, $del ) ) );
		update_option( self::RESULT, $res, false ); Botvanguard_Baseline::schedule();
		if ( ( $new || $chg || $del ) && Botvanguard_Hardening::get( 'int_alert' ) ) {
			$prev = (string) get_option( 'botvanguard_integrity_sent', '' ); $sig = md5( implode( '|', array_merge( $new, $chg, $del ) ) );
			if ( $sig !== $prev ) {
				update_option( 'botvanguard_integrity_sent', $sig, false );
				$e = (string) Botvanguard_Hardening::get( 'alert_email' ); $e = is_email( $e ) ? $e : (string) get_option( 'admin_email' );
				$list = array_slice( array_merge( array_map( function ( $r ) { return 'NEW      ' . $r; }, $new ), array_map( function ( $r ) { return 'CHANGED  ' . $r; }, $chg ), array_map( function ( $r ) { return 'DELETED  ' . $r; }, $del ) ), 0, 40 );
				Botvanguard_Alert::send( '[' . wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ) . '] ' . __( 'Code files changed on your site', 'sidcraft-botvanguard' ), sprintf( /* translators: 1: new 2: changed 3: deleted */ __( "%1\$d new, %2\$d changed and %3\$d deleted code files since the last check, and no WordPress update explains them.\n\n", 'sidcraft-botvanguard' ), count( $new ), count( $chg ), count( $del ) ) . implode( "\n", $list ) . "\n\n" . admin_url( 'admin.php?page=botvanguard-activity' ) );
			}
		}
	}

	/** Keep reporting changes until the owner accepts them: the saved fingerprints only take over files nobody needs to look at. */
	private static function merge_pending( $found, $old, $new, $chg, $del ) {
		$out = $old; $flag = array_flip( array_merge( $new, $chg, $del ) );
		foreach ( $found as $rel => $f ) { if ( ! isset( $flag[ $rel ] ) ) { $out[ $rel ] = $f; } } // unchanged or accepted-update files.
		return $out;
	}

	/** The owner looked at the list: today's state becomes the new starting point. */
	public static function accept_all() {
		delete_option( 'botvanguard_integrity_sent' ); delete_option( self::RESULT );
		wp_delete_file( self::file( 'integrity-base.json' ) );
		self::start();
	}

	/** The fingerprints of the starting point: rel => array( size, mtime, md5 ). */
	public static function baseline_files() { $b = self::read( 'integrity-base.json', array() ); return (array) ( $b['files'] ?? array() ); }

	public static function result() { $r = get_option( self::RESULT, array() ); return is_array( $r ) ? $r : array(); }
	public static function running() { return is_file( self::file( 'integrity-state.json' ) ); }
}
