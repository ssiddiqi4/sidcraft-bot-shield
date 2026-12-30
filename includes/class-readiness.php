<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

/**
 * Security readiness card (what is switched off) and Holiday mode: one switch that turns on blocking, the file watch, clean copies,
 * the cloaking check, a daily scan and instant alerts for a busy or thinly staffed period, and puts every setting back afterwards.
 */
class Botvanguard_Readiness {
	const HOLIDAY = 'botvanguard_holiday';
	const END     = 'botvanguard_holiday_end';

	public static function init() {
		add_action( self::END, array( __CLASS__, 'end_cron' ) );
		add_action( 'admin_post_botvanguard_ready', array( __CLASS__, 'action' ) );
	}

	// ============================================================ readiness
	/** Checks: array of array( label, state ok|warn|off, how to fix, link ). */
	public static function items( $base ) {
		$h = Botvanguard_Hardening::all(); $scan = Botvanguard_ScanSettings::all(); $fw = Botvanguard_FwSettings::all(); $bots = Botvanguard_Settings::all(); $lg = Botvanguard_LoginSettings::all();
		$mode = Botvanguard_FwSettings::effective_mode();
		return array(
			array( __( 'Bot blocking is on (not only watching)', 'sidcraft-botvanguard' ), 'block' === $bots['mode'] ? 'ok' : 'off', __( 'In “Monitor only” nothing is blocked yet. Check the list of what would be blocked, then switch to blocking.', 'sidcraft-botvanguard' ), $base . '-settings' ),
			array( __( 'Firewall is enforcing', 'sidcraft-botvanguard' ), 'enabled' === $mode ? 'ok' : ( 'learning' === $mode ? 'warn' : 'off' ), __( 'The firewall only logs while it learns. It turns on by itself after the learning days.', 'sidcraft-botvanguard' ), $base . '-firewall' ),
			array( __( 'Firewall runs before WordPress loads', 'sidcraft-botvanguard' ), Botvanguard_Firewall::ext_on() ? 'ok' : 'warn', __( 'Turn on “Extended protection” in the Firewall tab so attacks are stopped before other plugins load.', 'sidcraft-botvanguard' ), $base . '-firewall' ),
			array( __( 'Login lockout for password guessing', 'sidcraft-botvanguard' ), $fw['bf_on'] ? 'ok' : 'off', __( 'Turn on the login brute-force protection.', 'sidcraft-botvanguard' ), $base . '-firewall' ),
			array( __( 'Two-factor login', 'sidcraft-botvanguard' ), $lg['tfa_on'] ? 'ok' : 'off', __( 'A stolen password is not enough to sign in when two-factor login is on.', 'sidcraft-botvanguard' ), $base . '-login' ),
			array( __( 'Malware scan runs on a schedule', 'sidcraft-botvanguard' ), 'off' !== $scan['schedule'] ? 'ok' : 'off', __( 'Schedule a daily scan.', 'sidcraft-botvanguard' ), $base . '-scan' ),
			array( __( 'Scan results are emailed', 'sidcraft-botvanguard' ), ! empty( $scan['email_on'] ) ? 'ok' : 'off', __( 'Turn on the scan email so a problem is not found days later.', 'sidcraft-botvanguard' ), $base . '-scan' ),
			array( __( 'Code files are watched for changes', 'sidcraft-botvanguard' ), $h['int_on'] ? 'ok' : 'off', __( 'Turn on “Watch code files for changes”.', 'sidcraft-botvanguard' ), $base . '-hardening' ),
			array( __( 'Clean copies are kept (line-by-line comparison)', 'sidcraft-botvanguard' ), $h['int_on'] && $h['base_on'] ? 'ok' : 'off', __( 'Needs the file watch. The copies let you see exactly which lines of a changed file are new.', 'sidcraft-botvanguard' ), $base . '-hardening' ),
			array( __( 'Pages are compared as browser and Googlebot', 'sidcraft-botvanguard' ), $h['cloak_on'] ? 'ok' : 'off', __( 'Turn on the daily cloaking check.', 'sidcraft-botvanguard' ), $base . '-hardening' ),
			array( __( 'Activity log and security alerts', 'sidcraft-botvanguard' ), $h['activity_on'] && $h['alert_admin'] ? 'ok' : 'off', __( 'Turn on the activity log and the alert emails.', 'sidcraft-botvanguard' ), $base . '-hardening' ),
			array( __( 'A second way to receive alerts', 'sidcraft-botvanguard' ), ( is_email( $h['alert_email2'] ) || '' !== $h['alert_webhook'] ) ? 'ok' : 'warn', __( 'Add a second address or a Slack or Discord web address, so an alert is not left in one inbox.', 'sidcraft-botvanguard' ), $base . '-hardening' ),
			array( __( 'Known vulnerabilities are looked up', 'sidcraft-botvanguard' ), ( $h['vuln_on'] && '' !== $h['vuln_key'] ) ? 'ok' : 'warn', __( 'Add a WPScan API token (free plan available).', 'sidcraft-botvanguard' ), $base . '-hardening' ),
			array( __( 'Dashboard file editors are off', 'sidcraft-botvanguard' ), $h['no_file_edit'] ? 'ok' : 'warn', __( 'Switch off the theme and plugin editors: an attacker with a login cannot then change code from the dashboard.', 'sidcraft-botvanguard' ), $base . '-hardening' ),
		);
	}

	public static function score( $items ) { $ok = 0; foreach ( $items as $i ) { if ( 'ok' === $i[1] ) { $ok++; } } return array( $ok, count( $items ) ); }

	private static function btn( $do, $label, $class = 'button', $confirm = '', $extra = array() ) {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" style="display:inline-block;margin:0 8px 8px 0"' . ( '' !== $confirm ? ' onsubmit="return confirm(' . esc_attr( wp_json_encode( $confirm ) ) . ')"' : '' ) . '>';
		wp_nonce_field( 'botvanguard_ready' ); echo '<input type="hidden" name="action" value="botvanguard_ready"><input type="hidden" name="do" value="' . esc_attr( $do ) . '">';
		foreach ( $extra as $k => $v ) { echo '<input type="hidden" name="' . esc_attr( $k ) . '" value="' . esc_attr( $v ) . '">'; }
		echo '<button class="' . esc_attr( $class ) . '">' . esc_html( $label ) . '</button></form>';
	}

	/** The card and the Holiday box, for the top of the Dashboard. */
	public static function dashboard( $base ) {
		$m = get_transient( 'botvanguard_ready_msg' ); if ( $m ) { delete_transient( 'botvanguard_ready_msg' ); echo '<div class="notice notice-success is-dismissible"><p>' . esc_html( $m ) . '</p></div>'; }
		$items = self::items( $base ); list( $ok, $all ) = self::score( $items ); $hol = self::state();
		$col = $ok === $all ? '#007a5a' : ( $ok >= $all - 3 ? '#996800' : '#b32d2e' );
		echo '<div style="background:#fff;border:1px solid #c3c4c7;border-radius:6px;padding:14px 18px;margin:14px 0;max-width:980px"><h2 style="margin-top:0">' . esc_html__( 'Security readiness', 'sidcraft-botvanguard' ) . ' <span style="color:' . esc_attr( $col ) . '">' . (int) $ok . ' / ' . (int) $all . '</span></h2>';
		$todo = array_filter( $items, function ( $i ) { return 'ok' !== $i[1]; } );
		if ( ! $todo ) { echo '<p style="color:#007a5a"><strong>' . esc_html__( 'Everything on the list is switched on.', 'sidcraft-botvanguard' ) . '</strong></p>'; }
		else {
			echo '<table class="widefat striped"><tbody>';
			foreach ( $todo as $i ) { echo '<tr><td style="width:24px">' . ( 'off' === $i[1] ? '<span style="color:#b32d2e">●</span>' : '<span style="color:#dba617">●</span>' ) . '</td><td><strong>' . esc_html( $i[0] ) . '</strong><br><span class="description">' . esc_html( $i[2] ) . '</span></td><td style="text-align:right;white-space:nowrap"><a href="' . esc_url( $i[3] ) . '">' . esc_html__( 'Change', 'sidcraft-botvanguard' ) . '</a></td></tr>'; }
			echo '</tbody></table>';
		}
		echo '<h3>' . esc_html__( 'Holiday mode', 'sidcraft-botvanguard' ) . '</h3>';
		if ( ! empty( $hol['on'] ) ) {
			/* translators: 1: time ago */
			echo '<p><strong style="color:#996800">' . esc_html( sprintf( __( 'On since %s ago.', 'sidcraft-botvanguard' ), human_time_diff( (int) $hol['since'] ) ) ) . '</strong>' . ( ! empty( $hol['until'] ) ? ' ' . esc_html( sprintf( /* translators: %s: date */ __( 'It turns off by itself on %s.', 'sidcraft-botvanguard' ), wp_date( get_option( 'date_format' ), (int) $hol['until'] ) ) ) : '' ) . '</p>';
			echo '<p class="description">' . esc_html__( 'Turning it off puts every setting it changed back the way it was.', 'sidcraft-botvanguard' ) . '</p>';
			self::btn( 'holiday_off', __( 'Turn holiday mode off', 'sidcraft-botvanguard' ), 'button', __( 'Turn holiday mode off and put the earlier settings back?', 'sidcraft-botvanguard' ) );
		} else {
			echo '<p>' . esc_html__( 'For a busy or thinly staffed period (a sale, the holidays, a vacation). One switch turns on bot blocking, the enforcing firewall, the file watch with clean copies, the cloaking check, a daily scan with email and instant alerts. It never turns anything off, and “Turn off” puts back what it changed.', 'sidcraft-botvanguard' ) . '</p>';
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" onsubmit="return confirm(' . esc_attr( wp_json_encode( __( 'Turn holiday mode on? Bot blocking will start blocking instead of only logging. Check the Bots tab first if you have not looked at the monitor list.', 'sidcraft-botvanguard' ) ) ) . ')">';
			wp_nonce_field( 'botvanguard_ready' ); echo '<input type="hidden" name="action" value="botvanguard_ready"><input type="hidden" name="do" value="holiday_on">';
			echo '<label>' . esc_html__( 'Turn off by itself after', 'sidcraft-botvanguard' ) . ' <select name="days"><option value="0">' . esc_html__( 'never (I will turn it off)', 'sidcraft-botvanguard' ) . '</option><option value="7">7 ' . esc_html__( 'days', 'sidcraft-botvanguard' ) . '</option><option value="14" selected>14 ' . esc_html__( 'days', 'sidcraft-botvanguard' ) . '</option><option value="30">30 ' . esc_html__( 'days', 'sidcraft-botvanguard' ) . '</option><option value="45">45 ' . esc_html__( 'days', 'sidcraft-botvanguard' ) . '</option></select></label> ';
			echo '<button class="button button-primary">' . esc_html__( 'Turn holiday mode on', 'sidcraft-botvanguard' ) . '</button></form>';
		}
		echo '</div>';
	}

	// ============================================================ holiday mode
	public static function state() { $s = get_option( self::HOLIDAY, array() ); return is_array( $s ) ? $s : array(); }

	/** Write an option without its sanitize filter (the value is already complete). */
	private static function put( $opt, $arr ) { remove_all_filters( 'sanitize_option_' . $opt ); update_option( $opt, $arr ); }

	private static function changes() {
		$dd = Botvanguard_Ddos::all();
		return array(
			array( Botvanguard_Settings::OPTION, 'mode', 'block' ),
			array( Botvanguard_FwSettings::OPTION, 'waf_mode', 'enabled' ),
			array( Botvanguard_FwSettings::OPTION, 'bf_on', 1 ),
			array( Botvanguard_FwSettings::OPTION, 'nf_on', 1 ),
			array( Botvanguard_Hardening::OPTION, 'int_on', 1 ),
			array( Botvanguard_Hardening::OPTION, 'int_alert', 1 ),
			array( Botvanguard_Hardening::OPTION, 'base_on', 1 ),
			array( Botvanguard_Hardening::OPTION, 'cloak_on', 1 ),
			array( Botvanguard_Hardening::OPTION, 'cloak_alert', 1 ),
			array( Botvanguard_Hardening::OPTION, 'activity_on', 1 ),
			array( Botvanguard_Hardening::OPTION, 'alert_admin', 1 ),
			array( Botvanguard_Hardening::OPTION, 'alert_country', 1 ),
			array( Botvanguard_ScanSettings::OPTION, 'schedule', 'daily' ),
			array( Botvanguard_ScanSettings::OPTION, 'email_on', 1 ),
			array( Botvanguard_Ddos::OPTION, 'mode', 'off' === $dd['mode'] ? 'auto' : $dd['mode'] ),
		);
	}

	private static function current( $opt, $key ) {
		switch ( $opt ) {
			case Botvanguard_Settings::OPTION: return Botvanguard_Settings::get( $key );
			case Botvanguard_FwSettings::OPTION: return Botvanguard_FwSettings::get( $key );
			case Botvanguard_Hardening::OPTION: return Botvanguard_Hardening::get( $key );
			case Botvanguard_ScanSettings::OPTION: return Botvanguard_ScanSettings::get( $key );
			case Botvanguard_Ddos::OPTION: return Botvanguard_Ddos::all()[ $key ] ?? null;
		}
		return null;
	}

	private static function set_value( $opt, $key, $val ) {
		$o = get_option( $opt, array() ); $o = is_array( $o ) ? $o : array();
		if ( Botvanguard_Settings::OPTION === $opt ) { $o = Botvanguard_Settings::all(); } elseif ( Botvanguard_FwSettings::OPTION === $opt ) { $o = Botvanguard_FwSettings::all(); } elseif ( Botvanguard_Hardening::OPTION === $opt ) { $o = Botvanguard_Hardening::all(); } elseif ( Botvanguard_ScanSettings::OPTION === $opt ) { $o = Botvanguard_ScanSettings::all(); } elseif ( Botvanguard_Ddos::OPTION === $opt ) { $o = Botvanguard_Ddos::all(); }
		$o[ $key ] = $val;
		if ( Botvanguard_FwSettings::OPTION === $opt && 'waf_mode' === $key && 'enabled' === $val && empty( $o['waf_since'] ) ) { $o['waf_since'] = time(); }
		if ( Botvanguard_ScanSettings::OPTION === $opt && 'schedule' === $key ) { $o['preset'] = $o['preset'] ?? 'standard'; }
		self::put( $opt, $o );
	}

	public static function enable( $days = 14 ) {
		$st = self::state(); if ( ! empty( $st['on'] ) ) { return; }
		$prev = array();
		foreach ( self::changes() as $c ) {
			$cur = self::current( $c[0], $c[1] );
			if ( $cur !== $c[2] ) { $prev[] = array( $c[0], $c[1], $cur ); self::set_value( $c[0], $c[1], $c[2] ); }
		}
		$until = $days > 0 ? time() + (int) $days * DAY_IN_SECONDS : 0;
		update_option( self::HOLIDAY, array( 'on' => 1, 'since' => time(), 'until' => $until, 'prev' => $prev ), false );
		if ( $until ) { wp_clear_scheduled_hook( self::END ); wp_schedule_single_event( $until, self::END ); }
		Botvanguard_Scanner::schedule( true );
		Botvanguard_Baseline::schedule();
		Botvanguard_Activity::log( 'holiday', 'on' );
		Botvanguard_Alert::send( '[' . wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ) . '] ' . __( 'Holiday mode is on', 'sidcraft-botvanguard' ), sprintf( /* translators: %d: number of settings */ _n( 'Holiday mode turned %d setting on.', 'Holiday mode turned %d settings on.', count( $prev ), 'sidcraft-botvanguard' ), count( $prev ) ) . ( $until ? ' ' . sprintf( /* translators: %s: date */ __( 'It turns off by itself on %s.', 'sidcraft-botvanguard' ), wp_date( 'Y-m-d', $until ) ) : '' ) );
		return count( $prev );
	}

	public static function disable() {
		$st = self::state(); if ( empty( $st['on'] ) ) { return; }
		foreach ( array_reverse( (array) $st['prev'] ) as $p ) { self::set_value( $p[0], $p[1], $p[2] ); }
		delete_option( self::HOLIDAY ); wp_clear_scheduled_hook( self::END );
		Botvanguard_Scanner::schedule( true );
		Botvanguard_Activity::log( 'holiday', 'off' );
	}

	public static function end_cron() { self::disable(); }

	public static function action() {
		if ( ! current_user_can( botvanguard_cap() ) ) { wp_die( esc_html__( 'Not allowed.', 'sidcraft-botvanguard' ), 403 ); }
		check_admin_referer( 'botvanguard_ready' );
		$do = isset( $_POST['do'] ) ? sanitize_key( wp_unslash( $_POST['do'] ) ) : ''; $msg = '';
		if ( 'holiday_on' === $do ) { $d = isset( $_POST['days'] ) ? max( 0, min( 90, (int) $_POST['days'] ) ) : 14; $n = (int) self::enable( $d ); /* translators: %d: number of settings */ $msg = sprintf( _n( 'Holiday mode is on. %d setting was changed.', 'Holiday mode is on. %d settings were changed.', $n, 'sidcraft-botvanguard' ), $n ); }
		if ( 'holiday_off' === $do ) { self::disable(); $msg = __( 'Holiday mode is off and the earlier settings are back.', 'sidcraft-botvanguard' ); }
		set_transient( 'botvanguard_ready_msg', $msg, 60 );
		wp_safe_redirect( admin_url( 'admin.php?page=botvanguard' ) ); exit;
	}
}
