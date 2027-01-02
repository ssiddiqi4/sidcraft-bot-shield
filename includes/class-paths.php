<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

/**
 * Where things really are on this server. The scanner, the baseline and the incident tools talk about files by a site-relative name
 * ("wp-content/plugins/foo/foo.php"). This class turns that name into the real folder and back, so sites whose plugins, themes,
 * mu-plugins, uploads or wp-content folder live somewhere else (another folder, or outside the WordPress folder) are handled correctly.
 */
class Botvanguard_Paths {

	private static $map = null;

	private static function norm( $p ) { return untrailingslashit( wp_normalize_path( (string) $p ) ); }

	/** The folder this plugin sits in, i.e. the plugins folder (worked out from this plugin's own location). */
	public static function plugins_dir() { return self::norm( dirname( untrailingslashit( BOTVANGUARD_DIR ) ) ); }

	/** site-relative prefix => real folder. */
	public static function map() {
		if ( null !== self::$map ) { return self::$map; }
		$up  = wp_get_upload_dir();
		$map = array(
			'wp-content/plugins' => self::plugins_dir(),
			'wp-content/themes'  => self::norm( get_theme_root() ),
			'wp-content'         => self::norm( WP_CONTENT_DIR ),
			''                   => self::norm( ABSPATH ),
		);
		if ( defined( 'WPMU_PLUGIN_DIR' ) ) { $map['wp-content/mu-plugins'] = self::norm( WPMU_PLUGIN_DIR ); }
		if ( empty( $up['error'] ) && ! empty( $up['basedir'] ) ) { $map['wp-content/uploads'] = self::norm( $up['basedir'] ); }
		return self::$map = $map;
	}

	/** Real path of a site-relative name. */
	public static function to_abs( $rel ) {
		$rel = ltrim( str_replace( '\\', '/', (string) $rel ), '/' );
		$map = self::map(); uksort( $map, function ( $a, $b ) { return strlen( $b ) - strlen( $a ); } );
		foreach ( $map as $prefix => $dir ) {
			if ( '' === $prefix ) { continue; }
			if ( $rel === $prefix || 0 === strpos( $rel, $prefix . '/' ) ) { return $dir . substr( $rel, strlen( $prefix ) ); }
		}
		return $map[''] . '/' . $rel;
	}

	/** Site-relative name of a real path ('' when the path is in none of the known folders). */
	public static function to_rel( $abs ) {
		$abs = self::norm( $abs );
		$map = self::map(); uasort( $map, function ( $a, $b ) { return strlen( $b ) - strlen( $a ); } );
		foreach ( $map as $prefix => $dir ) {
			if ( $abs === $dir || 0 === strpos( $abs, $dir . '/' ) ) { return ltrim( ( '' === $prefix ? '' : $prefix . '/' ) . ltrim( substr( $abs, strlen( $dir ) ), '/' ), '/' ); }
		}
		return '';
	}

	/** Folders a scan starts from: the WordPress folder, plus every known folder that is not inside it. */
	public static function scan_roots() {
		$map = self::map(); $base = $map[''] . '/'; $out = array( $map[''] );
		foreach ( $map as $prefix => $dir ) {
			if ( '' === $prefix || ! is_dir( $dir ) ) { continue; }
			if ( 0 !== strpos( $dir . '/', $base ) ) { $out[] = $dir; }
		}
		$out = array_values( array_unique( $out ) ); $keep = array();
		foreach ( $out as $d ) { // a folder that sits inside another folder of the list is scanned with that one.
			$nested = false; foreach ( $out as $o ) { if ( $o !== $d && 0 === strpos( $d . '/', $o . '/' ) ) { $nested = true; break; } }
			if ( ! $nested ) { $keep[] = $d; }
		}
		return $keep;
	}

	/** Is this (real) path inside one of the known folders? */
	public static function inside( $real ) {
		$real = self::norm( $real );
		foreach ( self::map() as $dir ) {
			$r = realpath( $dir ); if ( ! $r ) { continue; } $r = self::norm( $r );
			if ( $real === $r || 0 === strpos( $real, $r . '/' ) ) { return true; }
		}
		return false;
	}

	/** Folders holding plugin code: plugins and mu-plugins. */
	public static function code_dirs() {
		$m = self::map(); $o = array( $m['wp-content/plugins'], $m['wp-content/themes'] );
		if ( isset( $m['wp-content/mu-plugins'] ) ) { $o[] = $m['wp-content/mu-plugins']; }
		return $o;
	}
}
