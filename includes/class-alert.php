<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

/**
 * One place that sends security alerts. They go to the alert address, to an optional second address and to an optional webhook
 * (Slack, Discord, Microsoft Teams or any service that accepts a JSON post), so an alert does not sit in a single inbox.
 */
class Botvanguard_Alert {

	public static function primary() {
		$e = (string) Botvanguard_Hardening::get( 'alert_email' );
		return is_email( $e ) ? $e : (string) get_option( 'admin_email' );
	}

	/** Every address that gets an alert. */
	public static function recipients() {
		$out = array( self::primary() ); $e2 = (string) Botvanguard_Hardening::get( 'alert_email2' );
		if ( is_email( $e2 ) ) { $out[] = $e2; }
		return array_values( array_unique( array_filter( $out ) ) );
	}

	public static function webhook() {
		$u = (string) Botvanguard_Hardening::get( 'alert_webhook' );
		return ( '' !== $u && 0 === strpos( $u, 'https://' ) ) ? $u : '';
	}

	/** Email (every address) and webhook. Returns true when at least one email was handed to the mailer. */
	public static function send( $subject, $body ) {
		$sent = false;
		foreach ( self::recipients() as $to ) { if ( Botvanguard_Mailer::send( $to, $subject, $body ) ) { $sent = true; } }
		self::hook( $subject, $body );
		return $sent;
	}

	private static function hook( $subject, $body ) {
		$u = self::webhook(); if ( '' === $u ) { return; }
		$text = $subject . "\n" . $body;
		// "text" is read by Slack, Teams and many others; "content" by Discord (2,000 characters at most).
		wp_safe_remote_post( $u, array( 'timeout' => 8, 'blocking' => false, 'headers' => array( 'Content-Type' => 'application/json' ), 'body' => wp_json_encode( array( 'text' => $text, 'content' => function_exists( 'mb_substr' ) ? mb_substr( $text, 0, 1900 ) : substr( $text, 0, 1900 ) ) ) ) );
	}

	/** Send a test message to every channel. Returns a short report for the screen. */
	public static function test() {
		$site = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		$ok = self::send( '[' . $site . '] ' . __( 'Test alert', 'sidcraft-botvanguard' ), __( 'This is a test alert from Sidcraft BotVanguard. If you can read it, this channel works.', 'sidcraft-botvanguard' ) );
		$parts = array();
		/* translators: %s: email addresses */
		$parts[] = sprintf( __( 'Email sent to: %s', 'sidcraft-botvanguard' ), implode( ', ', self::recipients() ) ) . ( $ok ? '' : ' ' . __( '(the mail system reported a problem)', 'sidcraft-botvanguard' ) );
		if ( '' !== self::webhook() ) { $parts[] = __( 'Webhook post sent.', 'sidcraft-botvanguard' ); }
		return implode( ' ', $parts );
	}
}
