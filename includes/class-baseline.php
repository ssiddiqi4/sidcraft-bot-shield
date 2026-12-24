<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

/**
 * Clean copies, the line-by-line view of what changed, and repair that removes only the injected lines.
 *
 * Every plugin, theme and mu-plugin code file (and the root .htaccess) that the file watch has recorded gets a compressed copy in the
 * protected data folder, as long as the file still matches its recorded fingerprint. When such a file changes later, the copy shows exactly
 * which lines were added, and "repair" can put the file back or take out only the lines that look malicious. For files from WordPress.org the
 * official file is used when no copy exists. A copy made when a file was already infected is not clean: the view says where it came from.
 */
class Botvanguard_Baseline {
	const CRON       = 'botvanguard_baseline';
	const UNDO       = 'botvanguard_undo';
	const MAX_FILE   = 2097152;    // bytes: bigger code files are not copied.
	const MAX_TOTAL  = 209715200;  // bytes of compressed copies in all.
	const BUDGET     = 10;         // seconds per step.
	const MAX_LINES  = 6000;

	public static function init() { add_action( self::CRON, array( __CLASS__, 'step' ) ); }

	private static function root() { return rtrim( wp_normalize_path( ABSPATH ), '/' ) . '/'; }
	private static function dir() { return rtrim( Botvanguard_Lists::dir(), '/' ) . '/baseline/'; }
	private static function udir() { return self::dir() . 'undo/'; }
	private static function mfile() { return rtrim( Botvanguard_Lists::dir(), '/' ) . '/baseline-copies.json'; }
	private static function gz_ok() { return function_exists( 'gzencode' ) && function_exists( 'gzdecode' ); }

	private static function manifest() {
		$f = self::mfile(); $j = is_file( $f ) ? json_decode( (string) file_get_contents( $f ), true ) : null; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- our own data file.
		return is_array( $j ) ? array_merge( array( 'files' => array(), 'bytes' => 0 ), $j ) : array( 'files' => array(), 'bytes' => 0 );
	}
	private static function save_manifest( $m ) { Botvanguard_Lists::ensure_dir(); file_put_contents( self::mfile(), wp_json_encode( $m ) ); } // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- our own data file.

	private static function copy_path( $rel ) { return self::dir() . md5( $rel ) . '.gz'; }

	/** Files that get a copy: code under plugins, themes and mu-plugins, plus the root server-settings files. */
	public static function eligible( $rel ) {
		$rel = ltrim( (string) $rel, '/' ); if ( '' === $rel || false !== strpos( $rel, '..' ) || 'wp-config.php' === basename( $rel ) ) { return false; }
		if ( false === strpos( $rel, '/' ) ) { return in_array( $rel, array( '.htaccess', '.user.ini', 'php.ini' ), true ); }
		$abs = self::root() . $rel;
		foreach ( array( WP_PLUGIN_DIR, get_theme_root() ) as $d ) { if ( 0 === strpos( $abs, rtrim( wp_normalize_path( (string) $d ), '/' ) . '/' ) ) { return true; } }
		return defined( 'WPMU_PLUGIN_DIR' ) && 0 === strpos( $abs, rtrim( wp_normalize_path( WPMU_PLUGIN_DIR ), '/' ) . '/' );
	}

	/** A file path that may be written: inside the site folder, under a folder this plugin watches, no "..". Returns the absolute path or ''. */
	public static function target( $rel ) {
		$rel = ltrim( str_replace( '\\', '/', (string) $rel ), '/' );
		if ( '' === $rel || false !== strpos( $rel, '..' ) || false !== strpos( $rel, "\0" ) || 'wp-config.php' === basename( $rel ) ) { return ''; }
		if ( ! self::eligible( $rel ) && ! Botvanguard_Scanner::is_core_path( $rel ) ) { return ''; }
		$root = realpath( ABSPATH ); if ( ! $root ) { return ''; }
		$full = $root . '/' . $rel; $anc = dirname( $full ); // the folder may be missing too: the nearest folder that exists must be inside the site.
		while ( ! is_dir( $anc ) && dirname( $anc ) !== $anc && strlen( $anc ) > strlen( $root ) ) { $anc = dirname( $anc ); }
		$real = realpath( $anc ); if ( ! $real || ( $real !== $root && 0 !== strpos( $real, $root . DIRECTORY_SEPARATOR ) ) ) { return ''; }
		return $real . substr( dirname( $full ), strlen( $anc ) ) . '/' . basename( $rel );
	}

	// ============================================================ copies
	/** Make the missing copies (a few seconds at a time). */
	public static function step() {
		if ( ! self::gz_ok() || ! Botvanguard_Hardening::get( 'base_on' ) || ! Botvanguard_Lists::ensure_dir() ) { return; }
		wp_mkdir_p( self::dir() );
		$base = Botvanguard_Integrity::baseline_files(); $m = self::manifest(); $t0 = microtime( true ); $more = false;
		foreach ( array_keys( $m['files'] ) as $rel ) { // gone from the starting point: drop the copy.
			if ( ! isset( $base[ $rel ] ) || ! self::eligible( $rel ) ) { $m['bytes'] -= (int) @filesize( self::copy_path( $rel ) ); wp_delete_file( self::copy_path( $rel ) ); unset( $m['files'][ $rel ] ); } // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		}
		foreach ( $base as $rel => $f ) {
			if ( ! self::eligible( $rel ) || ( isset( $m['files'][ $rel ] ) && $m['files'][ $rel ] === $f[2] ) ) { continue; }
			if ( 'big' === $f[2] || (int) $f[0] > self::MAX_FILE ) { continue; }
			if ( microtime( true ) - $t0 > self::BUDGET ) { $more = true; break; }
			$abs = self::root() . $rel; if ( ! is_file( $abs ) ) { continue; }
			$c = (string) file_get_contents( $abs ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- a code file of this site.
			if ( md5( $c ) !== $f[2] ) { continue; } // changed since it was recorded: not a clean copy.
			$z = gzencode( $c, 6 ); if ( false === $z ) { continue; }
			if ( $m['bytes'] + strlen( $z ) > (int) apply_filters( 'botvanguard_baseline_max_bytes', self::MAX_TOTAL ) ) { break; }
			if ( false === file_put_contents( self::copy_path( $rel ), $z ) ) { break; } // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- our own data file.
			$m['bytes'] += strlen( $z ) - ( isset( $m['files'][ $rel ] ) ? (int) @filesize( self::copy_path( $rel ) ) : 0 ); $m['files'][ $rel ] = $f[2]; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			$m['bytes'] = max( 0, (int) $m['bytes'] );
		}
		$m['time'] = time(); self::save_manifest( $m );
		if ( $more ) { wp_schedule_single_event( time() + 30, self::CRON ); }
	}

	public static function schedule() { if ( Botvanguard_Hardening::get( 'base_on' ) && ! wp_next_scheduled( self::CRON ) ) { wp_schedule_single_event( time() + 20, self::CRON ); } }

	public static function stats() { $m = self::manifest(); return array( 'files' => count( $m['files'] ), 'bytes' => (int) $m['bytes'], 'time' => (int) ( $m['time'] ?? 0 ) ); }

	/** The saved clean copy of a file, or null. Checked against its fingerprint. */
	public static function clean_copy( $rel ) {
		if ( ! self::gz_ok() ) { return null; }
		$m = self::manifest(); if ( empty( $m['files'][ $rel ] ) || ! is_file( self::copy_path( $rel ) ) ) { return null; }
		$c = gzdecode( (string) file_get_contents( self::copy_path( $rel ) ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- our own data file.
		return ( is_string( $c ) && md5( $c ) === $m['files'][ $rel ] ) ? $c : null;
	}

	/** Where to fetch the official copy of a file (WordPress itself, a plugin or a theme from WordPress.org), or ''. */
	public static function official_url( $rel ) {
		global $wp_version;
		$enc = function ( $p ) { return implode( '/', array_map( 'rawurlencode', explode( '/', $p ) ) ); };
		$rel = ltrim( (string) $rel, '/' );
		if ( Botvanguard_Scanner::is_core_path( $rel ) ) { return 'https://core.svn.wordpress.org/tags/' . rawurlencode( $wp_version ) . '/' . $enc( $rel ); }
		$abs = self::root() . $rel; $pd = rtrim( wp_normalize_path( WP_PLUGIN_DIR ), '/' ) . '/'; $td = rtrim( wp_normalize_path( get_theme_root() ), '/' ) . '/';
		if ( 0 === strpos( $abs, $pd ) ) {
			$sub = substr( $abs, strlen( $pd ) ); $slug = (string) strstr( $sub, '/', true ); $file = (string) substr( (string) strstr( $sub, '/' ), 1 );
			if ( '' === $slug || '' === $file ) { return ''; }
			foreach ( Botvanguard_Scanner::wporg_slugs() as $e ) { if ( $e['slug'] === $slug ) { return 'https://plugins.svn.wordpress.org/' . rawurlencode( $slug ) . '/tags/' . rawurlencode( $e['version'] ) . '/' . $enc( $file ); } }
		} elseif ( 0 === strpos( $abs, $td ) ) {
			$sub = substr( $abs, strlen( $td ) ); $slug = (string) strstr( $sub, '/', true ); $file = (string) substr( (string) strstr( $sub, '/' ), 1 );
			$t = get_site_transient( 'update_themes' ); $e = $t && isset( $t->response[ $slug ] ) ? $t->response[ $slug ] : ( $t && isset( $t->no_update[ $slug ] ) ? $t->no_update[ $slug ] : null ); $e = is_array( $e ) ? $e : null;
			if ( '' !== $slug && '' !== $file && $e && ! empty( $e['theme'] ) ) { $v = wp_get_theme( $slug )->get( 'Version' ); if ( '' !== (string) $v ) { return 'https://themes.svn.wordpress.org/' . rawurlencode( $slug ) . '/' . rawurlencode( (string) $v ) . '/' . $enc( $file ); } }
		}
		return '';
	}

	public static function official_copy( $rel ) {
		$u = self::official_url( $rel ); if ( '' === $u ) { return null; }
		$k = 'bv_off_' . md5( $u ); $c = get_transient( $k ); if ( is_string( $c ) ) { return $c; }
		$r = wp_safe_remote_get( $u, array( 'timeout' => 20, 'limit_response_size' => 4 * MB_IN_BYTES ) );
		if ( is_wp_error( $r ) || 200 !== (int) wp_remote_retrieve_response_code( $r ) ) { return null; }
		$c = (string) wp_remote_retrieve_body( $r ); if ( strlen( $c ) < 400000 ) { set_transient( $k, $c, HOUR_IN_SECONDS ); }
		return $c;
	}

	/** The best clean source for a file: array( content, label ) or null. */
	public static function source( $rel ) {
		$c = self::clean_copy( $rel );
		if ( null !== $c ) { $m = self::manifest(); return array( $c, sprintf( /* translators: %s: date */ __( 'the clean copy BotVanguard saved on %s', 'sidcraft-botvanguard' ), wp_date( 'Y-m-d', (int) ( $m['time'] ?? time() ) ) ), 'copy' ); }
		$c = self::official_copy( $rel );
		return null !== $c ? array( $c, __( 'the official version from WordPress.org', 'sidcraft-botvanguard' ), 'official' ) : null;
	}

	// ============================================================ diff
	public static function lines( $s ) { $l = preg_split( '/(?<=\n)/', (string) $s, -1, PREG_SPLIT_NO_EMPTY ); return is_array( $l ) ? $l : array(); }

	/** Edit script between two texts: a list of array( type copy|chg, orig lines, final lines ), or null when a file is too long. */
	public static function ops( $clean, $cur ) {
		$a = self::lines( $clean ); $b = self::lines( $cur );
		if ( count( $a ) > self::MAX_LINES || count( $b ) > self::MAX_LINES ) { return null; }
		if ( ! class_exists( 'Text_Diff', false ) ) { require_once ABSPATH . WPINC . '/wp-diff.php'; }
		// Text_Diff strips line endings from what it is given. Hide them in markers so the text can be rebuilt exactly (CRLF too).
		$enc = function ( $l ) { return strtr( $l, array( "\n" => "\x01n", "\r" => "\x01r" ) ); };
		$dec = function ( $l ) { return strtr( $l, array( "\x01n" => "\n", "\x01r" => "\r" ) ); };
		$d = new Text_Diff( 'auto', array( array_map( $enc, $a ), array_map( $enc, $b ) ) ); $out = array();
		foreach ( $d->getDiff() as $op ) {
			$o = is_array( $op->orig ) ? array_map( $dec, $op->orig ) : array(); $f = is_array( $op->final ) ? array_map( $dec, $op->final ) : array();
			$out[] = $op instanceof Text_Diff_Op_copy ? array( 'copy', $o, $o ) : array( 'chg', $o, $f );
		}
		return $out;
	}

	private static function kind( $rel ) { $b = basename( $rel ); return ( '.htaccess' === $b ) ? 'ht' : ( 'js' === strtolower( pathinfo( $b, PATHINFO_EXTENSION ) ) ? 'js' : 'php' ); }

	/** Why added text looks malicious: a list of short reasons (empty = looks normal). */
	public static function suspicious( $text, $kind ) {
		$why = array();
		foreach ( Botvanguard_Scanner::quick_hits( $text, $kind ) as $h ) { $why[] = $h[2]; }
		if ( 'js' !== $kind ) { foreach ( Botvanguard_Scanner::quick_hits( $text, 'js' ) as $h ) { $why[] = $h[2]; } }
		$x = array(
			'/\b(?:eval|assert)\s*\(/i'                                   => __( 'Runs code from a string (eval)', 'sidcraft-botvanguard' ),
			'/\b(?:gzinflate|gzuncompress|str_rot13|convert_uudecode)\s*\(/i' => __( 'Unpacks hidden code', 'sidcraft-botvanguard' ),
			'/base64_decode\s*\(\s*[\'"][A-Za-z0-9+\/=]{40,}/'            => __( 'Decodes a hidden block of text', 'sidcraft-botvanguard' ),
			'/[\'"][A-Za-z0-9+\/]{200,}={0,2}[\'"]/'                      => __( 'Contains a very long encoded string', 'sidcraft-botvanguard' ),
			'/<iframe\b[^>]*\bsrc\s*=\s*[\'"]?https?:/i'                  => __( 'Adds an outside iframe', 'sidcraft-botvanguard' ),
			'/<script\b[^>]*\bsrc\s*=\s*[\'"]?(?:https?:)?\/\/(?!(?:www\.)?(?:google|gstatic|googletagmanager|jquery|cloudflare|cdnjs|jsdelivr|unpkg|wp\.com|wordpress)\b)/i' => __( 'Loads a script from an outside site', 'sidcraft-botvanguard' ),
			'/String\.fromCharCode\s*\([^)]{30,}\)/i'                     => __( 'Builds code from character numbers', 'sidcraft-botvanguard' ),
			'/(?:\\\\x[0-9a-f]{2}){8,}/i'                                 => __( 'Hex-escaped text', 'sidcraft-botvanguard' ),
			'/error_reporting\s*\(\s*0\s*\)\s*;\s*(?:@?ini_set|\$)/i'      => __( 'Hides errors before running code', 'sidcraft-botvanguard' ),
			'/\b(?:file_put_contents|fwrite|fputs)\s*\([^;]{0,160}\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b/i' => __( 'Writes data sent by a visitor', 'sidcraft-botvanguard' ),
			'/\b(?:system|shell_exec|passthru|exec|popen|proc_open)\s*\(/i' => __( 'Runs a server command', 'sidcraft-botvanguard' ),
		);
		foreach ( $x as $re => $label ) { if ( 'ht' !== $kind && preg_match( $re, $text ) ) { $why[] = $label; } }
		return array_values( array_unique( $why ) );
	}

	/** The edit script with a verdict on each changed block. */
	public static function analyse( $clean, $cur, $kind ) {
		$ops = self::ops( $clean, $cur ); if ( null === $ops ) { return null; }
		foreach ( $ops as $i => $op ) { $ops[ $i ][3] = ( 'chg' === $op[0] && $op[2] ) ? self::suspicious( implode( '', $op[2] ), $kind ) : array(); }
		return $ops;
	}

	/** Build the text again: blocks that look malicious go back to the clean lines, every other change is kept (or all go back when $all). */
	public static function rebuild( $ops, $all = false ) {
		$out = '';
		foreach ( $ops as $op ) { $out .= ( 'chg' === $op[0] && ( $all || ! empty( $op[3] ) ) ) ? implode( '', $op[1] ) : implode( '', $op[2] ); }
		return $out;
	}

	// ============================================================ repair
	private static function parses( $rel, $code ) {
		if ( 'php' !== self::kind( $rel ) || ! in_array( strtolower( pathinfo( $rel, PATHINFO_EXTENSION ) ), array( 'php', 'phtml', 'inc', 'php5', 'php7' ), true ) ) { return true; }
		try { token_get_all( $code, TOKEN_PARSE ); return true; } catch ( \Throwable $e ) { return false; }
	}

	private static function write( $abs, $code ) {
		require_once ABSPATH . 'wp-admin/includes/file.php'; WP_Filesystem(); global $wp_filesystem;
		if ( ! is_dir( dirname( $abs ) ) && ! wp_mkdir_p( dirname( $abs ) ) ) { return false; }
		return $wp_filesystem && $wp_filesystem->put_contents( $abs, $code, FS_CHMOD_FILE );
	}

	/**
	 * $mode: 'strip' (remove only the blocks that look malicious) or 'restore' (put the whole clean copy back).
	 * Returns array( ok, message ). The version that was on disk is kept so the repair can be undone.
	 */
	public static function repair( $rel, $mode ) {
		$rel = ltrim( (string) $rel, '/' ); $abs = self::target( $rel );
		if ( '' === $abs ) { return array( false, __( 'This file cannot be repaired from here.', 'sidcraft-botvanguard' ) ); }
		$src = self::source( $rel ); if ( ! $src ) { return array( false, __( 'There is no clean copy of this file to repair it from.', 'sidcraft-botvanguard' ) ); }
		$cur = is_file( $abs ) ? (string) file_get_contents( $abs ) : null; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- a code file of this site.
		if ( 'strip' === $mode ) {
			if ( null === $cur ) { return array( false, __( 'The file is missing. Use "Restore the clean copy".', 'sidcraft-botvanguard' ) ); }
			$ops = self::analyse( $src[0], $cur, self::kind( $rel ) );
			if ( null === $ops ) { return array( false, __( 'The file is too long to compare line by line. Use "Restore the clean copy".', 'sidcraft-botvanguard' ) ); }
			$new = self::rebuild( $ops );
			if ( $new === $cur ) { return array( false, __( 'No suspicious lines were found, so nothing was changed. Use "Restore the clean copy" to undo every change.', 'sidcraft-botvanguard' ) ); }
		} else { $new = $src[0]; if ( $new === $cur ) { return array( false, __( 'The file already matches the clean copy.', 'sidcraft-botvanguard' ) ); } }
		if ( ! self::parses( $rel, $new ) ) { return array( false, __( 'The repaired file would not be valid PHP, so nothing was changed. Restore the whole clean copy instead.', 'sidcraft-botvanguard' ) ); }
		$undo = '';
		if ( null !== $cur && self::gz_ok() ) {
			wp_mkdir_p( self::udir() ); $undo = strtolower( wp_generate_password( 12, false ) );
			if ( false === file_put_contents( self::udir() . $undo . '.gz', gzencode( $cur, 6 ) ) ) { return array( false, __( 'The undo copy could not be saved (permissions), so nothing was changed.', 'sidcraft-botvanguard' ) ); } // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- our own data file.
			$u = self::undo_list(); $u[ $undo ] = array( 'rel' => $rel, 'time' => time(), 'mode' => $mode );
			foreach ( array_slice( array_keys( $u ), 0, max( 0, count( $u ) - 20 ) ) as $old ) { wp_delete_file( self::udir() . sanitize_key( $old ) . '.gz' ); unset( $u[ $old ] ); }
			update_option( self::UNDO, $u, false );
		}
		if ( ! self::write( $abs, $new ) || (string) file_get_contents( $abs ) !== $new ) { return array( false, __( 'The file could not be written (permissions).', 'sidcraft-botvanguard' ) ); } // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- verifying our own write.
		Botvanguard_Activity::log( 'file_repair', $rel . ' (' . ( 'strip' === $mode ? 'suspicious lines removed' : 'clean copy restored' ) . ')' );
		Botvanguard_Incident::note_cleanup( $rel, md5( $new ) );
		return array( true, 'strip' === $mode ? __( 'The suspicious lines were removed. You can undo this below.', 'sidcraft-botvanguard' ) : __( 'The clean copy was restored. You can undo this below.', 'sidcraft-botvanguard' ) );
	}

	public static function undo_list() { $u = get_option( self::UNDO, array() ); return is_array( $u ) ? $u : array(); }

	public static function undo( $id ) {
		$id = sanitize_key( $id ); $u = self::undo_list(); if ( ! isset( $u[ $id ] ) || ! is_file( self::udir() . $id . '.gz' ) ) { return array( false, __( 'That undo copy is gone.', 'sidcraft-botvanguard' ) ); }
		$abs = self::target( $u[ $id ]['rel'] ); if ( '' === $abs ) { return array( false, __( 'This file cannot be written from here.', 'sidcraft-botvanguard' ) ); }
		$c = gzdecode( (string) file_get_contents( self::udir() . $id . '.gz' ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- our own data file.
		if ( ! is_string( $c ) || ! self::write( $abs, $c ) ) { return array( false, __( 'The file could not be written (permissions).', 'sidcraft-botvanguard' ) ); }
		$rel = (string) $u[ $id ]['rel']; wp_delete_file( self::udir() . $id . '.gz' ); unset( $u[ $id ] ); update_option( self::UNDO, $u, false );
		Botvanguard_Activity::log( 'file_repair', $rel . ' (earlier version put back)' );
		return array( true, __( 'The earlier version of the file was put back.', 'sidcraft-botvanguard' ) );
	}

	// ============================================================ screen
	private static function show_lines( $ops ) {
		$html = ''; $shown = 0; $n = count( $ops );
		foreach ( $ops as $i => $op ) {
			if ( 'copy' === $op[0] ) { // a few lines of context around each change.
				$l = $op[1]; $c = count( $l ); if ( $c <= 6 ) { $keep = $l; $pre = ''; } else { $keep = array_merge( 0 === $i ? array() : array_slice( $l, 0, 3 ), $i === $n - 1 ? array() : array_slice( $l, -3 ) ); $pre = ''; }
				if ( $c > 6 ) { $html .= '<div style="color:#999">…</div>'; }
				foreach ( $keep as $x ) { $html .= '<div style="color:#666;white-space:pre-wrap;word-break:break-all">  ' . esc_html( rtrim( $x, "\r\n" ) ) . '</div>'; }
				continue;
			}
			$bad = ! empty( $op[3] );
			if ( $bad ) { $html .= '<div style="background:#fcf0f1;color:#8a1f11;padding:2px 6px;margin-top:6px"><strong>' . esc_html__( 'Looks malicious:', 'sidcraft-botvanguard' ) . '</strong> ' . esc_html( implode( '; ', $op[3] ) ) . '</div>'; }
			foreach ( $op[1] as $x ) { if ( ++$shown < 400 ) { $html .= '<div style="background:#ffeaea;white-space:pre-wrap;word-break:break-all">- ' . esc_html( rtrim( $x, "\r\n" ) ) . '</div>'; } }
			foreach ( $op[2] as $x ) { if ( ++$shown < 400 ) { $html .= '<div style="background:' . ( $bad ? '#ffd0d0' : '#e6ffed' ) . ';white-space:pre-wrap;word-break:break-all">+ ' . esc_html( rtrim( strlen( $x ) > 600 ? substr( $x, 0, 600 ) . ' …(cut)' : $x, "\r\n" ) ) . '</div>'; } }
		}
		if ( $shown >= 400 ) { $html .= '<div style="color:#999">' . esc_html__( '… more lines not shown.', 'sidcraft-botvanguard' ) . '</div>'; }
		return $html;
	}

	/** The change view for one file, with the repair buttons. $btn( do, label, class, confirm, extra ) draws a button. */
	public static function view( $rel, $btn, $back ) {
		$rel = ltrim( (string) $rel, '/' ); $abs = self::target( $rel );
		echo '<p><a href="' . esc_url( $back ) . '">&larr; ' . esc_html__( 'Back to the file changes', 'sidcraft-botvanguard' ) . '</a></p>';
		echo '<h2 style="margin-top:0"><code>' . esc_html( $rel ) . '</code></h2>';
		if ( '' === $abs ) { echo '<p>' . esc_html__( 'This file cannot be shown or repaired from here.', 'sidcraft-botvanguard' ) . '</p>'; return; }
		$cur = is_file( $abs ) ? (string) file_get_contents( $abs ) : null; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- a code file of this site.
		$src = self::source( $rel );
		if ( ! $src ) {
			echo '<p>' . esc_html__( 'There is no clean copy of this file to compare with: it is not from WordPress.org and BotVanguard has no saved copy from before it changed. The scan can still show lines that look malicious:', 'sidcraft-botvanguard' ) . '</p>';
			if ( null === $cur ) { echo '<p>' . esc_html__( 'The file is missing.', 'sidcraft-botvanguard' ) . '</p>'; return; }
			$hits = Botvanguard_Scanner::quick_hits( $cur, self::kind( $rel ) );
			if ( ! $hits ) { echo '<p style="color:#007a5a"><strong>' . esc_html__( 'Nothing that looks malicious was found.', 'sidcraft-botvanguard' ) . '</strong></p>'; }
			foreach ( $hits as $h ) { echo '<p><strong>' . esc_html__( 'Line', 'sidcraft-botvanguard' ) . ' ' . (int) $h[3] . ':</strong> ' . esc_html( $h[2] ) . '<br><code style="word-break:break-all">' . esc_html( $h[4] ) . '</code></p>'; }
			echo '<p class="description">' . esc_html__( 'Edit the file by hand or restore it from a backup of your site.', 'sidcraft-botvanguard' ) . '</p>';
			return;
		}
		echo '<p class="description">' . esc_html( sprintf( /* translators: %s: where the clean version comes from */ __( 'Compared with %s.', 'sidcraft-botvanguard' ), $src[1] ) ) . ( 'copy' === $src[2] ? ' ' . esc_html__( 'If the file was already infected when it was first recorded, the copy is not clean either.', 'sidcraft-botvanguard' ) : '' ) . '</p>';
		if ( null === $cur ) { echo '<p><strong>' . esc_html__( 'The file is missing.', 'sidcraft-botvanguard' ) . '</strong></p>'; $btn( 'base_restore', __( 'Restore the clean copy', 'sidcraft-botvanguard' ), 'button button-primary', '', array( 'rel' => $rel ) ); return; }
		$ops = self::analyse( $src[0], $cur, self::kind( $rel ) );
		if ( null === $ops ) { echo '<p>' . esc_html__( 'The file is too long to show line by line.', 'sidcraft-botvanguard' ) . '</p>'; $btn( 'base_restore', __( 'Restore the clean copy', 'sidcraft-botvanguard' ), 'button', __( 'Replace this file with the clean copy? The present version is kept so you can undo it.', 'sidcraft-botvanguard' ), array( 'rel' => $rel ) ); return; }
		$chg = 0; $bad = 0; foreach ( $ops as $op ) { if ( 'chg' === $op[0] ) { $chg++; if ( ! empty( $op[3] ) ) { $bad++; } } }
		if ( ! $chg ) { echo '<p style="color:#007a5a"><strong>' . esc_html__( 'The file is the same as the clean copy.', 'sidcraft-botvanguard' ) . '</strong></p>'; return; }
		/* translators: 1: number of changed blocks 2: number that look malicious */
		echo '<p><strong>' . esc_html( sprintf( _n( '%1$d changed block, %2$d looks malicious.', '%1$d changed blocks, %2$d look malicious.', $chg, 'sidcraft-botvanguard' ), $chg, $bad ) ) . '</strong> <span class="description">' . esc_html__( 'Red lines were in the clean version, green lines are new.', 'sidcraft-botvanguard' ) . '</span></p>';
		echo '<div style="font:12px/1.55 monospace;background:#f6f7f7;border:1px solid #dcdcde;padding:8px;max-height:480px;overflow:auto">' . self::show_lines( $ops ) . '</div>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- every line is escaped in show_lines().
		echo '<p style="margin-top:12px">';
		if ( $bad ) { $btn( 'base_strip', sprintf( /* translators: %d: number of blocks */ _n( 'Remove only the %d suspicious block', 'Remove only the %d suspicious blocks', $bad, 'sidcraft-botvanguard' ), $bad ), 'button button-primary', __( 'Remove the suspicious lines and keep every other change? The present version is kept so you can undo it.', 'sidcraft-botvanguard' ), array( 'rel' => $rel ) ); }
		$btn( 'base_restore', __( 'Restore the whole clean copy', 'sidcraft-botvanguard' ), $bad ? 'button' : 'button button-primary', __( 'Replace this file with the clean copy? Your own edits to it are lost. The present version is kept so you can undo it.', 'sidcraft-botvanguard' ), array( 'rel' => $rel ) );
		echo '</p>';
	}

	public static function undo_box( $btn ) {
		$u = self::undo_list(); if ( ! $u ) { return; }
		echo '<h3>' . esc_html__( 'Undo a repair', 'sidcraft-botvanguard' ) . '</h3><table class="widefat striped"><tbody>';
		foreach ( array_reverse( $u, true ) as $id => $e ) {
			echo '<tr><td><code>' . esc_html( $e['rel'] ) . '</code></td><td>' . esc_html( human_time_diff( (int) $e['time'] ) . ' ' . __( 'ago', 'sidcraft-botvanguard' ) ) . '</td><td>'; $btn( 'base_undo', __( 'Put the earlier version back', 'sidcraft-botvanguard' ), 'button', __( 'Put the version from before the repair back?', 'sidcraft-botvanguard' ), array( 'id' => $id ) ); echo '</td></tr>';
		}
		echo '</tbody></table>';
	}

	/** Called by uninstall: remove copies. */
	public static function purge() {
		$d = self::dir(); if ( is_dir( $d ) ) { foreach ( (array) glob( $d . '*.gz' ) as $f ) { wp_delete_file( $f ); } foreach ( (array) glob( self::udir() . '*.gz' ) as $f ) { wp_delete_file( $f ); } }
		wp_delete_file( self::mfile() );
	}
}
