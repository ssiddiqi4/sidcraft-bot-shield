<?php
if ( ! defined( 'ABSPATH' ) ) {
	// Outside WordPress this file is only loaded by the firewall bootstrap, which defines this constant first.
	if ( ! defined( 'SIDCRAFT_BOTSHIELD_WAF' ) ) {
		exit;
	}
}

/**
 * IPv4 / IPv6 helpers: single addresses, CIDR (10.0.0.0/8, 2001:db8::/32) and dash ranges (1.2.3.4 - 1.2.3.99),
 * plus sorted binary range files that are searched without loading them into memory.
 */
class Botvanguard_Ranges {
	/** Address as packed bytes (4 or 16). IPv4-mapped IPv6 becomes plain IPv4. */
	public static function pack( $ip ) {
		$ip = trim( (string) $ip );
		if ( '' === $ip || ! filter_var( $ip, FILTER_VALIDATE_IP ) ) { return ''; }
		$b = @inet_pton( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( false === $b ) { return ''; }
		if ( 16 === strlen( $b ) && "\0\0\0\0\0\0\0\0\0\0\xff\xff" === substr( $b, 0, 12 ) ) { $b = substr( $b, 12 ); }
		return $b;
	}

	/** One line to array( low, high ) packed addresses, or null if it is not valid. */
	public static function parse( $line ) {
		$line = trim( (string) $line );
		if ( '' === $line ) { return null; }
		if ( false !== strpos( $line, '/' ) ) {
			list( $net, $bits ) = array_pad( explode( '/', $line, 2 ), 2, '' );
			if ( ! ctype_digit( $bits ) ) { return null; }
			$a = self::pack( trim( $net ) ); if ( '' === $a ) { return null; }
			$len = strlen( $a ); $bits = (int) $bits;
			if ( 16 === $len && false !== strpos( $net, '.' ) && false !== strpos( $net, ':' ) ) { $bits = max( 0, $bits - 96 ); } // ::ffff:1.2.3.0/120
			if ( $bits > $len * 8 ) { return null; }
			$full = intdiv( $bits, 8 ); $rest = $bits % 8;
			$mask = str_repeat( "\xff", $full ) . ( $rest ? chr( ( 0xFF << ( 8 - $rest ) ) & 0xFF ) : '' );
			$mask = str_pad( $mask, $len, "\0" );
			return array( $a & $mask, $a | ~$mask );
		}
		if ( preg_match( '/^(\S+)\s*[-–]\s*(\S+)$/u', $line, $m ) ) {
			$a = self::pack( $m[1] ); $b = self::pack( $m[2] );
			if ( '' === $a || '' === $b || strlen( $a ) !== strlen( $b ) || strcmp( $a, $b ) > 0 ) { return null; }
			return array( $a, $b );
		}
		$a = self::pack( $line );
		return '' === $a ? null : array( $a, $a );
	}

	/** Cloudflare's published proxy ranges (cloudflare.com/ips). A request that did not come from one of these did not pass through Cloudflare. */
	public static function cloudflare() {
		return array( '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
			'2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32' );
	}

	/** Private and loopback addresses: a proxy running on the same server or network. */
	public static function private_ranges() {
		return array( '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8', '100.64.0.0/10', '169.254.0.0/16', '::1/128', 'fc00::/7', 'fe80::/10' );
	}

	/**
	 * The visitor's address. A proxy header is only believed when the connection itself comes from a proxy we trust, so a visitor
	 * who reaches the server directly cannot pick their own address by sending the header.
	 *
	 * @param string $remote  REMOTE_ADDR.
	 * @param string $mode    none | cloudflare | xff.
	 * @param array  $headers cf (CF-Connecting-IP) and xff (X-Forwarded-For) values.
	 * @param array  $trusted Proxy addresses or ranges the owner trusts (one per entry). Empty: private addresses and, for Cloudflare, Cloudflare's ranges.
	 */
	public static function resolve_ip( $remote, $mode, array $headers, array $trusted = array() ) {
		$remote = trim( (string) $remote );
		$remote = filter_var( $remote, FILTER_VALIDATE_IP ) ? $remote : '';
		if ( '' === $remote || ! in_array( $mode, array( 'cloudflare', 'xff' ), true ) ) { return $remote; }
		$cf     = self::cloudflare();
		$trust  = $trusted ? $trusted : array_merge( 'cloudflare' === $mode ? $cf : array(), self::private_ranges() );
		if ( ! self::in_list( $remote, $trust ) && ! ( 'cloudflare' === $mode && self::in_list( $remote, $cf ) ) ) { return $remote; } // not from a proxy we trust: the headers are the visitor's own words.
		$valid = function ( $v ) { $v = trim( (string) $v ); return filter_var( $v, FILTER_VALIDATE_IP ) ? $v : ''; };
		if ( 'cloudflare' === $mode ) { $ip = $valid( $headers['cf'] ?? '' ); if ( '' !== $ip ) { return $ip; } }
		// X-Forwarded-For lists the client first and every proxy after it, and a client can write anything into its own part.
		// Walk it from the right (the proxy nearest to us) and stop at the first address that is not one of our proxies.
		$all  = array_merge( $trust, 'cloudflare' === $mode || $trusted ? $cf : array() );
		$hops = array_reverse( array_map( 'trim', explode( ',', (string) ( $headers['xff'] ?? '' ) ) ) );
		foreach ( $hops as $h ) {
			$h = $valid( $h ); if ( '' === $h ) { continue; }
			if ( ! self::in_list( $h, $all ) ) { return $h; }
		}
		return $remote;
	}

	/** Did this request really come through a proxy we trust? Only then are the proxy's headers (visitor address, country) believed. */
	public static function is_trusted_proxy( $remote, $mode, array $trusted = array() ) {
		$remote = trim( (string) $remote );
		if ( ! filter_var( $remote, FILTER_VALIDATE_IP ) || ! in_array( $mode, array( 'cloudflare', 'xff' ), true ) ) { return false; }
		$cf    = self::cloudflare();
		$trust = $trusted ? $trusted : array_merge( 'cloudflare' === $mode ? $cf : array(), self::private_ranges() );
		return self::in_list( $remote, $trust ) || ( 'cloudflare' === $mode && self::in_list( $remote, $cf ) );
	}

	/** Is $ip inside any entry of a list of text lines? */
	public static function in_list( $ip, array $lines ) {
		$a = self::pack( $ip );
		if ( '' === $a ) { return false; }
		foreach ( $lines as $l ) {
			$p = self::parse( $l );
			if ( $p && strlen( $p[0] ) === strlen( $a ) && strcmp( $a, $p[0] ) >= 0 && strcmp( $a, $p[1] ) <= 0 ) { return true; }
		}
		return false;
	}

	/** Sort and merge overlapping ranges. */
	public static function merge( array $pairs ) {
		usort( $pairs, function ( $x, $y ) { return strcmp( $x[0], $y[0] ); } );
		$out = array();
		foreach ( $pairs as $p ) {
			$n = count( $out );
			if ( $n && strcmp( $p[0], $out[ $n - 1 ][1] ) <= 0 ) { if ( strcmp( $p[1], $out[ $n - 1 ][1] ) > 0 ) { $out[ $n - 1 ][1] = $p[1]; } }
			else { $out[] = $p; }
		}
		return $out;
	}

	/** Write ranges (all the same family) to a binary file of fixed-size records. Returns the number of ranges. */
	public static function write( $path, array $pairs ) {
		$pairs = self::merge( $pairs ); $data = '';
		foreach ( $pairs as $p ) { $data .= $p[0] . $p[1]; }
		$tmp = $path . '.tmp';
		if ( false === file_put_contents( $tmp, $data ) ) { return 0; } // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
		if ( ! @rename( $tmp, $path ) ) { return 0; } // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.rename_rename
		return count( $pairs );
	}

	/** Binary search in a file written by write(). $len is 4 (IPv4) or 16 (IPv6). */
	public static function file_contains( $path, $packed ) {
		$len = strlen( $packed ); $rec = $len * 2;
		if ( ( 4 !== $len && 16 !== $len ) || ! is_readable( $path ) ) { return false; }
		$size = filesize( $path ); $n = intdiv( $size, $rec );
		if ( $n < 1 ) { return false; }
		$f = fopen( $path, 'rb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
		if ( ! $f ) { return false; }
		$lo = 0; $hi = $n - 1; $hit = false;
		while ( $lo <= $hi ) {
			$mid = intdiv( $lo + $hi, 2 );
			fseek( $f, $mid * $rec );
			$r = fread( $f, $rec ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
			if ( strlen( $r ) !== $rec ) { break; }
			if ( strcmp( $packed, substr( $r, 0, $len ) ) < 0 ) { $hi = $mid - 1; }
			elseif ( strcmp( $packed, substr( $r, $len ) ) > 0 ) { $lo = $mid + 1; }
			else { $hit = true; break; }
		}
		fclose( $f ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		return $hit;
	}
}
