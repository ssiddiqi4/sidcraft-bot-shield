<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

/** Encrypts small secrets (authenticator-app keys) before they go into the database. The key comes from the WordPress salts in wp-config.php, which are not stored in the database. */
class Botvanguard_Crypt {
	private static function key() { return hash_hmac( 'sha256', 'botvanguard-secret-v1', wp_salt( 'auth' ) . wp_salt( 'secure_auth' ), true ); }

	public static function is_encrypted( $v ) { return is_string( $v ) && ( 0 === strpos( $v, 'enc1:' ) || 0 === strpos( $v, 'enc2:' ) ); }

	public static function encrypt( $plain ) {
		$plain = (string) $plain; if ( '' === $plain || self::is_encrypted( $plain ) ) { return $plain; }
		if ( function_exists( 'sodium_crypto_secretbox' ) ) {
			$n = random_bytes( SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );
			return 'enc1:' . base64_encode( $n . sodium_crypto_secretbox( $plain, $n, self::key() ) );
		}
		if ( function_exists( 'openssl_encrypt' ) && in_array( 'aes-256-gcm', openssl_get_cipher_methods(), true ) ) {
			$iv = random_bytes( 12 ); $tag = '';
			$ct = openssl_encrypt( $plain, 'aes-256-gcm', self::key(), OPENSSL_RAW_DATA, $iv, $tag );
			if ( false !== $ct ) { return 'enc2:' . base64_encode( $iv . $tag . $ct ); }
		}
		return $plain; // no encryption available on this server.
	}

	/** Plain text again. Values stored by older versions (not encrypted) come back unchanged; a value that cannot be decrypted gives ''. */
	public static function decrypt( $v ) {
		$v = (string) $v;
		if ( ! self::is_encrypted( $v ) ) { return $v; }
		$raw = base64_decode( substr( $v, 5 ), true ); if ( false === $raw ) { return ''; }
		if ( 0 === strpos( $v, 'enc1:' ) && function_exists( 'sodium_crypto_secretbox_open' ) && strlen( $raw ) > SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ) {
			$p = sodium_crypto_secretbox_open( substr( $raw, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ), substr( $raw, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ), self::key() );
			return false === $p ? '' : $p;
		}
		if ( 0 === strpos( $v, 'enc2:' ) && function_exists( 'openssl_decrypt' ) && strlen( $raw ) > 28 ) {
			$p = openssl_decrypt( substr( $raw, 28 ), 'aes-256-gcm', self::key(), OPENSSL_RAW_DATA, substr( $raw, 0, 12 ), substr( $raw, 12, 16 ) );
			return false === $p ? '' : $p;
		}
		return '';
	}

	/** Encrypt every authenticator-app key that older versions stored as plain text. */
	public static function migrate_totp() {
		global $wpdb;
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT umeta_id, meta_value FROM {$wpdb->usermeta} WHERE meta_key IN (%s, %s) AND meta_value NOT LIKE %s AND meta_value NOT LIKE %s", 'sbs2fa_totp', 'sbs2fa_totp_pending', 'enc1:%', 'enc2:%' ), ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- one-time upgrade of our own meta.
		foreach ( (array) $rows as $r ) {
			$e = self::encrypt( $r['meta_value'] );
			if ( $e !== $r['meta_value'] ) { $wpdb->update( $wpdb->usermeta, array( 'meta_value' => $e ), array( 'umeta_id' => $r['umeta_id'] ) ); } // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- updating our own rows by their primary key.
		}
		if ( function_exists( 'wp_cache_flush_group' ) ) { wp_cache_flush_group( 'user_meta' ); }
	}
}
