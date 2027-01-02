<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

/** Downloaded address lists (Tor exit nodes, VPN and hosting ranges) and the optional country database. */
class Botvanguard_Lists {
	const STATUS = 'sidcraft_botshield_lists';
	const CRON   = 'sidcraft_botshield_update_lists';

	public static function sources() {
		$raw = 'https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/'; // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- plain-text address lists fetched by the server and disclosed in readme.txt; no scripts, styles or images are loaded on the site.
		return array(
			'tor'        => array( 'label' => 'Tor exit nodes', 'urls' => array( 'https://check.torproject.org/torbulkexitlist' ) ),
			'vpn'        => array( 'label' => 'VPN services', 'urls' => array( $raw . 'vpn/ipv4.txt', $raw . 'vpn/ipv6.txt' ) ),
			'datacenter' => array( 'label' => 'Hosting / data centres', 'urls' => array( $raw . 'datacenter/ipv4.txt', $raw . 'datacenter/ipv6.txt' ) ),
		);
	}

	public static function dir() {
		$u = wp_upload_dir( null, false );
		return trailingslashit( $u['basedir'] ) . 'sidcraft-bot-shield/';
	}

	/** A secret of this site, made once. It makes the names of files kept in the protected folder impossible to guess, in addition to the rule that denies direct access. */
	private static function key() {
		$k = get_option( 'botvanguard_fskey', '' );
		if ( ! is_string( $k ) || strlen( $k ) < 32 ) { $k = wp_generate_password( 48, false ); update_option( 'botvanguard_fskey', $k, false ); }
		return $k;
	}

	/** Short unguessable token that goes into private file names. */
	public static function token() { return substr( hash_hmac( 'sha256', 'files', self::key() ), 0, 32 ); }

	/** "scan-files.txt" => "scan-files-<token>.txt" */
	public static function private_name( $name ) {
		$name = (string) $name; $dot = strrpos( $name, '.' );
		return false === $dot ? $name . '-' . self::token() : substr( $name, 0, $dot ) . '-' . self::token() . substr( $name, $dot );
	}

	/** Unguessable name for the copy of one file (keyed hash of its path, not a plain md5 of it). */
	public static function private_hash( $text ) { return hash_hmac( 'sha256', (string) $text, self::key() ); }

	public static function ensure_dir() {
		$d = self::dir();
		if ( ! is_dir( $d ) ) {
			wp_mkdir_p( $d );
			file_put_contents( $d . 'index.php', "<?php\n// Silence is golden.\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
			file_put_contents( $d . '.htaccess', "Require all denied\n<IfModule !mod_authz_core.c>\nDeny from all\n</IfModule>\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
		}
		return is_dir( $d ) && wp_is_writable( $d );
	}

	public static function status() { $s = get_option( self::STATUS, array() ); return is_array( $s ) ? $s : array(); }

	/** Which list files does an IP belong to? Fails open (false) if a list was never downloaded. */
	public static function listed( $key, $ip ) {
		$p = Botvanguard_Ranges::pack( $ip );
		if ( '' === $p ) { return false; }
		return Botvanguard_Ranges::file_contains( self::dir() . $key . ( 4 === strlen( $p ) ? '4' : '6' ) . '.bin', $p );
	}

	/** Download the lists that the owner switched on and rebuild the binary files. */
	public static function update( $only = null ) {
		$s = Botvanguard_Settings::all();
		$want = array( 'tor' => ! empty( $s['block_tor'] ), 'vpn' => ! empty( $s['block_vpn'] ), 'datacenter' => ! empty( $s['block_datacenter'] ) );
		$st = self::status(); $msgs = array();
		if ( ! self::ensure_dir() ) { $st['error'] = 'The folder wp-content/uploads/sidcraft-bot-shield is not writable.'; update_option( self::STATUS, $st, false ); return $st; }
		foreach ( self::sources() as $key => $src ) {
			if ( ( $only && $only !== $key ) || ( ! $only && empty( $want[ $key ] ) ) ) { continue; }
			$p4 = array(); $p6 = array(); $ok = false;
			foreach ( $src['urls'] as $url ) {
				$res = wp_safe_remote_get( $url, array( 'timeout' => 25, 'limit_response_size' => 6 * MB_IN_BYTES, 'user-agent' => 'Sidcraft-Bot-Shield/' . BOTVANGUARD_VERSION . '; ' . home_url() ) );
				if ( is_wp_error( $res ) || 200 !== (int) wp_remote_retrieve_response_code( $res ) ) { $msgs[] = $src['label'] . ': ' . ( is_wp_error( $res ) ? $res->get_error_message() : 'HTTP ' . wp_remote_retrieve_response_code( $res ) ); continue; }
				foreach ( preg_split( '/\R/', (string) wp_remote_retrieve_body( $res ) ) as $line ) {
					$line = trim( preg_replace( '/[#;].*$/', '', $line ) );
					$pr = Botvanguard_Ranges::parse( $line );
					if ( ! $pr ) { continue; }
					if ( 4 === strlen( $pr[0] ) ) { $p4[] = $pr; } else { $p6[] = $pr; }
					$ok = true;
				}
			}
			if ( $ok ) {
				$n4 = Botvanguard_Ranges::write( self::dir() . $key . '4.bin', $p4 );
				$n6 = Botvanguard_Ranges::write( self::dir() . $key . '6.bin', $p6 );
				$st['lists'][ $key ] = array( 'time' => time(), 'v4' => $n4, 'v6' => $n6 );
			}
		}
		$st['error'] = implode( ' | ', $msgs );
		update_option( self::STATUS, $st, false );
		return $st;
	}

	public static function schedule() {
		$s = Botvanguard_Settings::all();
		$need = ! empty( $s['block_tor'] ) || ! empty( $s['block_vpn'] ) || ! empty( $s['block_datacenter'] );
		$next = wp_next_scheduled( self::CRON );
		if ( $need && ! $next ) { wp_schedule_event( time() + 60, 'daily', self::CRON ); }
		if ( ! $need && $next ) { wp_clear_scheduled_hook( self::CRON ); }
	}

	// ---- Country database (user supplied .mmdb) ----
	public static function mmdb_path() { return self::dir() . 'geo.mmdb'; }
	public static function mmdb_exists() { return is_readable( self::mmdb_path() ); }

	public static function remove_all() {
		self::delete_dir( self::dir() );
		delete_option( self::STATUS );
	}

	/** Delete the data folder with the WordPress filesystem API. */
	public static function delete_dir( $d ) {
		if ( ! is_dir( $d ) ) { return; }
		require_once ABSPATH . 'wp-admin/includes/file.php';
		WP_Filesystem();
		global $wp_filesystem;
		if ( $wp_filesystem ) { $wp_filesystem->rmdir( $d, true ); }
	}
}
