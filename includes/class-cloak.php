<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

/**
 * Cloaking check. Hacked sites often show clean pages to the owner and to scanners and spam or a redirect to search bots and to visitors
 * who come from Google. This opens a few of your own pages the way a browser, a visitor from Google, a phone, Googlebot and an AI crawler
 * would, and compares what comes back: redirects, outside links, frames and scripts, hidden links, the page title and how much text there is.
 */
class Botvanguard_Cloak {
	const CRON   = 'botvanguard_cloak';
	const RESULT = 'botvanguard_cloak_result';
	const STATE  = 'botvanguard_cloak_state';
	const BUDGET = 25; // seconds per step.

	public static function init() {
		add_action( self::CRON, array( __CLASS__, 'step' ) );
		add_action( 'init', array( __CLASS__, 'plan' ) );
	}

	public static function plan() {
		if ( Botvanguard_Hardening::get( 'cloak_on' ) ) { if ( ! wp_next_scheduled( self::CRON ) ) { wp_schedule_event( time() + 1800, 'daily', self::CRON ); } }
		else { wp_clear_scheduled_hook( self::CRON ); }
	}

	public static function profiles() {
		$chrome = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36';
		return array(
			'browser'   => array( __( 'a normal browser', 'sidcraft-botvanguard' ), $chrome, '' ),
			'google'    => array( __( 'a visitor from Google', 'sidcraft-botvanguard' ), $chrome, 'https://www.google.com/' ),
			'mobile'    => array( __( 'a phone visitor from Google', 'sidcraft-botvanguard' ), 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1', 'https://www.google.com/' ),
			'googlebot' => array( 'Googlebot', 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)', '' ),
			'ai'        => array( __( 'an AI crawler', 'sidcraft-botvanguard' ), 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)', '' ),
		);
	}

	/** Pages to check: the home page, the newest posts and pages and one older page picked at random. */
	public static function urls() {
		$u = array( home_url( '/' ) );
		$ids = get_posts( array( 'numberposts' => 4, 'post_type' => array( 'post', 'page' ), 'post_status' => 'publish', 'orderby' => 'date', 'order' => 'DESC', 'fields' => 'ids' ) );
		$rnd = get_posts( array( 'numberposts' => 1, 'post_type' => array( 'post', 'page' ), 'post_status' => 'publish', 'orderby' => 'rand', 'fields' => 'ids' ) );
		foreach ( array_merge( (array) $ids, (array) $rnd ) as $id ) { $l = get_permalink( $id ); if ( $l ) { $u[] = $l; } }
		return array_slice( array_values( array_unique( $u ) ), 0, 6 );
	}

	/** A short-lived secret that proves a request comes from this plugin's own check (so the bot rules do not block the pretend Googlebot). */
	private static function token( $back = 0 ) { return substr( hash_hmac( 'sha256', 'cloak|' . ( (int) floor( time() / 300 ) - $back ), wp_salt( 'auth' ) ), 0, 32 ); }

	public static function is_self() {
		if ( empty( $_SERVER['HTTP_X_BV_CLOAK'] ) || ! function_exists( 'wp_salt' ) ) { return false; }
		$t = sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_BV_CLOAK'] ) );
		return hash_equals( self::token( 0 ), $t ) || hash_equals( self::token( 1 ), $t );
	}

	private static function fetch( $url, $p ) {
		$h = array( 'Accept-Language' => 'en-US,en;q=0.9', 'Accept' => 'text/html,application/xhtml+xml', 'X-BV-Cloak' => self::token( 0 ) );
		if ( '' !== $p[2] ) { $h['Referer'] = $p[2]; }
		$r = wp_remote_get( add_query_arg( 'bvc', strtolower( wp_generate_password( 6, false ) ), $url ), array( 'timeout' => 15, 'redirection' => 0, 'user-agent' => $p[1], 'headers' => $h, 'limit_response_size' => 700000, 'sslverify' => (bool) apply_filters( 'https_local_ssl_verify', false ) ) ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- WordPress core hook.
		if ( is_wp_error( $r ) ) { return array( 'err' => $r->get_error_message() ); }
		return array( 'code' => (int) wp_remote_retrieve_response_code( $r ), 'loc' => (string) wp_remote_retrieve_header( $r, 'location' ), 'body' => (string) wp_remote_retrieve_body( $r ) );
	}

	private static function own_host( $host ) {
		$me = strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) ); $host = strtolower( $host );
		$strip = function ( $h ) { return preg_replace( '/^www\./', '', $h ); };
		$a = $strip( $host ); $b = $strip( $me );
		return $a === $b || ( strlen( $a ) > strlen( $b ) && substr( $a, -strlen( $b ) - 1 ) === '.' . $b );
	}

	/** What a page contains that matters here. */
	public static function summarize( $res ) {
		$o = array( 'code' => (int) ( $res['code'] ?? 0 ), 'redirect' => '', 'hosts' => array(), 'hidden' => 0, 'jsredir' => array(), 'title' => '', 'text' => 0, 'err' => (string) ( $res['err'] ?? '' ) );
		if ( $o['err'] ) { return $o; }
		$loc = (string) ( $res['loc'] ?? '' );
		if ( $o['code'] >= 300 && $o['code'] < 400 && '' !== $loc ) { $h = wp_parse_url( $loc, PHP_URL_HOST ); $o['redirect'] = $h ? strtolower( (string) $h ) : '(own site)'; }
		$html = (string) ( $res['body'] ?? '' );
		if ( preg_match( '#<title[^>]*>(.*?)</title>#is', $html, $m ) ) { $o['title'] = trim( html_entity_decode( wp_strip_all_tags( $m[1] ), ENT_QUOTES ) ); }
		if ( preg_match_all( '#<(a|iframe|script|form)\b[^>]*?\b(?:href|src|action)\s*=\s*["\']?(?:https?:)?//([^/"\'\s>?\#:]+)#i', $html, $mm, PREG_SET_ORDER ) ) {
			foreach ( $mm as $x ) { $host = strtolower( $x[2] ); if ( ! self::own_host( $host ) ) { $o['hosts'][ strtolower( $x[1] ) ][ $host ] = 1; } }
		}
		if ( preg_match( '#<meta[^>]+http-equiv\s*=\s*["\']refresh["\'][^>]+url\s*=\s*["\']?https?://([^/"\'\s>]+)#i', $html, $m ) && ! self::own_host( $m[1] ) ) { $o['jsredir'][ strtolower( $m[1] ) ] = 1; }
		if ( preg_match_all( '#(?:window|document|top|self)\.location(?:\.href)?\s*=\s*["\']https?://([^/"\'\s]+)#i', $html, $mm ) ) { foreach ( $mm[1] as $host ) { if ( ! self::own_host( $host ) ) { $o['jsredir'][ strtolower( $host ) ] = 1; } } }
		if ( preg_match_all( '#<(div|span|p|ul|section|font)\b[^>]*style\s*=\s*["\'][^"\']*(?:display\s*:\s*none|visibility\s*:\s*hidden|text-indent\s*:\s*-\d{3,}|(?:left|top)\s*:\s*-\d{3,}px|font-size\s*:\s*0)[^"\']*["\'][^>]*>(.*?)</\1>#is', $html, $mm ) ) {
			foreach ( $mm[2] as $inner ) { if ( preg_match_all( '#<a\b[^>]*href\s*=\s*["\']?https?://([^/"\'\s>]+)#i', $inner, $ll ) ) { foreach ( $ll[1] as $host ) { if ( ! self::own_host( $host ) ) { $o['hidden']++; } } } }
		}
		$vis = preg_replace( '#<(script|style|noscript)\b.*?</\1>#is', ' ', $html ); $o['text'] = strlen( trim( preg_replace( '/\s+/', ' ', wp_strip_all_tags( (string) $vis ) ) ) );
		return $o;
	}

	/** Differences between what the reference (a normal browser) got and what another visitor type got. */
	public static function compare( $ref, $p, $pkey, $label ) {
		$bad = array();
		if ( $p['err'] || $ref['err'] ) { return $bad; }
		if ( $p['redirect'] !== $ref['redirect'] && ( '' !== $p['redirect'] || '' !== $ref['redirect'] ) ) {
			$to = '' !== $p['redirect'] ? $p['redirect'] : $ref['redirect'];
			if ( '(own site)' !== $to ) { /* translators: 1: visitor type 2: host */ $bad[] = array( 'high', sprintf( __( 'Sent to another site (%2$s) as %1$s, but not as a normal browser.', 'sidcraft-botvanguard' ), $label, $to ) ); }
		}
		if ( $p['code'] !== $ref['code'] && ( $p['code'] >= 400 || $ref['code'] >= 400 ) && '' === $p['redirect'] && '' === $ref['redirect'] ) { /* translators: 1: visitor type 2: code 3: code */ $bad[] = array( 'medium', sprintf( __( 'Answer for %1$s is %2$d, for a normal browser %3$d. A firewall or cache rule can cause this too.', 'sidcraft-botvanguard' ), $label, $p['code'], $ref['code'] ) ); }
		foreach ( array( 'a' => __( 'links', 'sidcraft-botvanguard' ), 'iframe' => __( 'frames', 'sidcraft-botvanguard' ), 'script' => __( 'scripts', 'sidcraft-botvanguard' ), 'form' => __( 'forms', 'sidcraft-botvanguard' ) ) as $t => $name ) {
			$extra = array_diff( array_keys( $p['hosts'][ $t ] ?? array() ), array_keys( $ref['hosts'][ $t ] ?? array() ) );
			if ( $extra ) { /* translators: 1: visitor type 2: kind of item 3: hosts */ $bad[] = array( in_array( $t, array( 'iframe', 'script' ), true ) || count( $extra ) >= 3 ? 'high' : 'medium', sprintf( __( 'As %1$s the page has %2$s to sites a normal browser does not get: %3$s.', 'sidcraft-botvanguard' ), $label, $name, implode( ', ', array_slice( $extra, 0, 5 ) ) ) ); }
		}
		$jr = array_diff( array_keys( $p['jsredir'] ), array_keys( $ref['jsredir'] ) );
		if ( $jr ) { /* translators: 1: visitor type 2: hosts */ $bad[] = array( 'high', sprintf( __( 'As %1$s the page redirects with a script to: %2$s.', 'sidcraft-botvanguard' ), $label, implode( ', ', array_slice( $jr, 0, 3 ) ) ) ); }
		$jr2 = array_diff( array_keys( $ref['jsredir'] ), array_keys( $p['jsredir'] ) );
		if ( $jr2 && in_array( $pkey, array( 'googlebot', 'ai' ), true ) ) { /* translators: 1: hosts 2: visitor type */ $bad[] = array( 'high', sprintf( __( 'Normal visitors are redirected with a script to %1$s, but %2$s is not. That hides it from search engines.', 'sidcraft-botvanguard' ), implode( ', ', array_slice( $jr2, 0, 3 ) ), $label ) ); }
		if ( $p['title'] !== $ref['title'] && '' !== $p['title'] && '' !== $ref['title'] && in_array( $pkey, array( 'googlebot', 'ai' ), true ) ) { /* translators: 1: visitor type 2: title */ $bad[] = array( 'high', sprintf( __( 'The page title for %1$s is different from the one visitors see: “%2$s”.', 'sidcraft-botvanguard' ), $label, function_exists( 'mb_substr' ) ? mb_substr( $p['title'], 0, 80 ) : substr( $p['title'], 0, 80 ) ) ); }
		$a = max( 1, $ref['text'] ); $b = max( 1, $p['text'] );
		if ( abs( $a - $b ) > 2500 && min( $a, $b ) / max( $a, $b ) < 0.5 ) { /* translators: 1: visitor type 2: characters 3: characters */ $bad[] = array( 'medium', sprintf( __( 'As %1$s the page has %2$d characters of text, as a normal browser %3$d.', 'sidcraft-botvanguard' ), $label, $b, $a ) ); }
		return $bad;
	}

	/** Check one page as every visitor type. Returns array( issues, errors ). */
	public static function check_url( $url ) {
		$prof = self::profiles(); $sum = array(); $issues = array(); $err = '';
		foreach ( $prof as $k => $p ) { $sum[ $k ] = self::summarize( self::fetch( $url, $p ) ); if ( $sum[ $k ]['err'] ) { $err = $sum[ $k ]['err']; } }
		if ( $sum['browser']['err'] ) { return array( array(), $sum['browser']['err'] ); }
		foreach ( $sum as $k => $s ) {
			if ( $s['hidden'] >= 3 ) { /* translators: 1: visitor type 2: number */ $issues[] = array( 'high', sprintf( __( 'As %1$s the page has %2$d links to other sites inside hidden elements.', 'sidcraft-botvanguard' ), $prof[ $k ][0], $s['hidden'] ) ); }
			if ( 'browser' !== $k ) { foreach ( self::compare( $sum['browser'], $s, $k, $prof[ $k ][0] ) as $i ) { $issues[] = $i; } }
		}
		$seen = array(); $out = array(); foreach ( $issues as $i ) { if ( ! isset( $seen[ $i[1] ] ) ) { $seen[ $i[1] ] = 1; $out[] = $i; } }
		return array( $out, $err );
	}

	// ---------- run ----------
	public static function start() {
		update_option( self::STATE, array( 'queue' => self::urls(), 'res' => array(), 'started' => time() ), false );
		self::step();
	}

	public static function running() { $s = get_option( self::STATE, array() ); return is_array( $s ) && ! empty( $s['queue'] ); }

	public static function step() {
		$st = get_option( self::STATE, array() );
		if ( ! is_array( $st ) || empty( $st['queue'] ) ) { if ( ! is_array( $st ) || empty( $st ) ) { self::start(); } return; }
		$t0 = microtime( true );
		while ( ! empty( $st['queue'] ) && microtime( true ) - $t0 < self::BUDGET ) {
			$url = array_shift( $st['queue'] ); list( $iss, $err ) = self::check_url( $url ); $st['res'][ $url ] = array( 'issues' => $iss, 'err' => $err );
		}
		if ( ! empty( $st['queue'] ) ) { update_option( self::STATE, $st, false ); wp_schedule_single_event( time() + 20, self::CRON ); return; }
		delete_option( self::STATE );
		self::finish( $st['res'] );
	}

	private static function finish( $res ) {
		$n = 0; $high = 0; $lines = array();
		foreach ( $res as $url => $r ) { foreach ( $r['issues'] as $i ) { $n++; if ( 'high' === $i[0] ) { $high++; } $lines[] = $url . "\n   " . strtoupper( $i[0] ) . ': ' . $i[1]; } }
		update_option( self::RESULT, array( 'time' => time(), 'res' => $res, 'n' => $n, 'high' => $high ), false );
		if ( $n ) { Botvanguard_Activity::log( 'cloak', sprintf( /* translators: 1: number of differences 2: number of serious ones */ __( '%1$d differences, %2$d serious', 'sidcraft-botvanguard' ), $n, $high ) ); }
		if ( $n && Botvanguard_Hardening::get( 'cloak_alert' ) ) {
			$sig = md5( implode( '|', $lines ) ); if ( (string) get_option( 'botvanguard_cloak_sent', '' ) === $sig ) { return; }
			update_option( 'botvanguard_cloak_sent', $sig, false );
			Botvanguard_Alert::send( '[' . wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ) . '] ' . __( 'Your pages look different to visitors, search engines or crawlers', 'sidcraft-botvanguard' ),
				__( "Sidcraft BotVanguard opened some of your pages as a normal browser, as a visitor from Google, on a phone, as Googlebot and as an AI crawler, and the answers were not the same. A hacked site often does this to hide spam and redirects from you.\n\n", 'sidcraft-botvanguard' ) . implode( "\n", array_slice( $lines, 0, 15 ) ) . "\n\n" . admin_url( 'admin.php?page=botvanguard-response' ) );
		}
		if ( ! $n ) { delete_option( 'botvanguard_cloak_sent' ); }
	}

	public static function result() { $r = get_option( self::RESULT, array() ); return is_array( $r ) ? $r : array(); }

	/** The box on the Response screen. $btn draws a button. */
	public static function box( $btn ) {
		$r = self::result(); $on = (bool) Botvanguard_Hardening::get( 'cloak_on' );
		echo '<p>' . esc_html__( 'Opens your home page and a few posts and pages as a normal browser, as a visitor from Google, on a phone, as Googlebot and as an AI crawler, and compares the answers. Cloaked spam and redirects show up as differences. It cannot see what only search engines are shown from other places on the web, and a cache or firewall can cause a few harmless differences.', 'sidcraft-botvanguard' ) . '</p>';
		if ( ! $on ) { echo '<p><em>' . esc_html__( 'The daily check is off. You can turn it on in the Hardening tab, or run it by hand here.', 'sidcraft-botvanguard' ) . '</em></p>'; }
		if ( self::running() ) { echo '<p>' . esc_html__( 'A check is running in the background. Refresh in a minute.', 'sidcraft-botvanguard' ) . '</p>'; }
		if ( ! $r ) { echo '<p>' . esc_html__( 'No check has finished yet.', 'sidcraft-botvanguard' ) . '</p>'; }
		else {
			/* translators: %s: time ago */
			echo '<p class="description">' . esc_html( sprintf( __( 'Last check %s ago.', 'sidcraft-botvanguard' ), human_time_diff( (int) $r['time'] ) ) ) . '</p>';
			if ( empty( $r['n'] ) ) { echo '<p style="color:#007a5a"><strong>' . esc_html__( 'Every visitor type got the same page.', 'sidcraft-botvanguard' ) . '</strong></p>'; }
			foreach ( (array) $r['res'] as $url => $x ) {
				if ( ! $x['issues'] && ! $x['err'] ) { continue; }
				echo '<p style="margin-bottom:2px"><strong>' . esc_html( preg_replace( '#^https?://#', '', $url ) ) . '</strong></p>';
				if ( $x['err'] ) { echo '<p style="margin:0 0 6px" class="description">' . esc_html( sprintf( /* translators: %s: error */ __( 'Could not be opened: %s', 'sidcraft-botvanguard' ), $x['err'] ) ) . '</p>'; }
				foreach ( $x['issues'] as $i ) { echo '<p style="margin:0 0 4px;padding-left:10px;border-left:4px solid ' . ( 'high' === $i[0] ? '#d63638' : '#dba617' ) . '">' . esc_html( $i[1] ) . '</p>'; }
			}
		}
		$btn( 'cloak_run', __( 'Check now', 'sidcraft-botvanguard' ) );
	}
}
