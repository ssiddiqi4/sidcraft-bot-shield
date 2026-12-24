<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

/**
 * After a break-in: where the attacker probably came from, what to do after the clean-up, and a 30-day watch that catches the files
 * being infected again. Also the "Response" screen that holds these together with the cloaking check and the repair undo list.
 */
class Botvanguard_Incident {
	const STATE = 'botvanguard_incident';
	const CRON  = 'botvanguard_reinf_tick';
	const DAYS  = 30;

	public static function init() {
		add_filter( 'cron_schedules', function ( $s ) { $s['botvanguard_5min'] = array( 'interval' => 300, 'display' => 'Every five minutes (Sidcraft BotVanguard)' ); return $s; } );
		add_action( self::CRON, array( __CLASS__, 'tick' ) );
		add_action( 'init', array( __CLASS__, 'plan' ) );
		add_action( 'admin_post_botvanguard_resp', array( __CLASS__, 'action' ) );
	}

	public static function state() { $s = get_option( self::STATE, array() ); return is_array( $s ) ? array_merge( array( 'opened' => 0, 'until' => 0, 'steps' => array(), 'watch' => array(), 'seen' => array(), 'restores' => array(), 'persistent' => array(), 'log' => array() ), $s ) : array( 'opened' => 0, 'until' => 0, 'steps' => array(), 'watch' => array(), 'seen' => array(), 'restores' => array(), 'persistent' => array(), 'log' => array() ); }
	private static function save( $s ) { update_option( self::STATE, $s, false ); }
	public static function watching() { $s = self::state(); return $s['until'] > time() && $s['watch']; }

	public static function plan() {
		if ( self::watching() ) { if ( ! wp_next_scheduled( self::CRON ) ) { wp_schedule_event( time() + 300, 'botvanguard_5min', self::CRON ); } }
		else { wp_clear_scheduled_hook( self::CRON ); }
	}

	// ============================================================ the watch
	private static function wp_config_path() { $p = ABSPATH . 'wp-config.php'; return is_file( $p ) ? $p : ( is_file( dirname( ABSPATH ) . '/wp-config.php' ) ? dirname( ABSPATH ) . '/wp-config.php' : '' ); }

	/** Absolute path of a watched file ('' when it may not be touched). wp-config.php is read-only here. */
	private static function path( $rel ) {
		if ( 'wp-config.php' === $rel ) { return self::wp_config_path(); }
		return Botvanguard_Baseline::target( $rel );
	}

	private static function hash( $rel ) { $p = self::path( $rel ); return ( '' !== $p && is_file( $p ) ) ? (string) md5_file( $p ) : ''; }

	/** The extra files watched during an incident: the ones attackers rewrite to come back. */
	private static function usual() {
		$l = array( 'index.php', '.htaccess', 'wp-config.php', 'wp-load.php', 'wp-blog-header.php' );
		$t = wp_get_theme(); $dir = trailingslashit( $t->get_stylesheet_directory() ); $root = trailingslashit( wp_normalize_path( ABSPATH ) );
		foreach ( array( 'functions.php', 'header.php', 'footer.php', 'index.php' ) as $f ) { $p = wp_normalize_path( $dir . $f ); if ( is_file( $p ) && 0 === strpos( $p, $root ) ) { $l[] = substr( $p, strlen( $root ) ); } }
		if ( defined( 'WPMU_PLUGIN_DIR' ) && is_dir( WPMU_PLUGIN_DIR ) ) { foreach ( (array) glob( trailingslashit( WPMU_PLUGIN_DIR ) . '*.php' ) as $p ) { $p = wp_normalize_path( $p ); if ( 0 === strpos( $p, $root ) ) { $l[] = substr( $p, strlen( $root ) ); } } }
		return array_values( array_unique( $l ) );
	}

	/**
	 * A clean-up happened (a repair, a quarantine, a core file restored): remember the clean state of that file and start or extend the
	 * 30-day watch. $hash is '' for a file that was taken away.
	 */
	public static function note_cleanup( $rel, $hash = null ) {
		$rel = ltrim( (string) $rel, '/' ); if ( '' === $rel ) { return; }
		$s = self::state(); $first = ! $s['opened'];
		if ( $first ) { $s['opened'] = time(); foreach ( self::usual() as $u ) { if ( ! isset( $s['watch'][ $u ] ) ) { $s['watch'][ $u ] = self::hash( $u ); } } }
		$s['watch'][ $rel ] = null === $hash ? self::hash( $rel ) : $hash;
		$s['until'] = time() + self::DAYS * DAY_IN_SECONDS; $s['seen'] = array_diff_key( $s['seen'], array( $rel => 1 ) );
		if ( count( $s['watch'] ) > 300 ) { $s['watch'] = array_slice( $s['watch'], -300, null, true ); }
		self::save( $s ); self::plan();
	}

	private static function log_line( &$s, $msg ) { $s['log'][] = array( time(), $msg ); $s['log'] = array_slice( $s['log'], -40 ); }

	/** Every five minutes: has a watched file changed since the clean-up? */
	public static function tick() {
		$s = self::state();
		if ( $s['until'] <= time() ) { self::plan(); return; }
		$alerts = array(); $now = time();
		foreach ( $s['watch'] as $rel => $h ) {
			$cur = self::hash( $rel ); if ( $cur === $h ) { continue; }
			if ( ( $s['seen'][ $rel ] ?? '' ) === $cur ) { continue; } // already reported this state.
			$s['restores'][ $rel ] = array_values( array_filter( (array) ( $s['restores'][ $rel ] ?? array() ), function ( $t ) use ( $now ) { return $t > $now - DAY_IN_SECONDS; } ) );
			$did = '';
			if ( 'wp-config.php' === $rel ) { $did = __( 'It cannot be repaired from here: check it and restore it from a backup if the change is not yours.', 'sidcraft-botvanguard' ); }
			elseif ( '.htaccess' === $rel && '' !== $cur ) {
				$txt = (string) file_get_contents( self::path( $rel ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- a site file.
				if ( ! Botvanguard_Scanner::quick_hits( $txt, 'ht' ) ) { $s['watch'][ $rel ] = $cur; continue; } // a plugin or you changed the rules: nothing wrong with them.
				$did = self::try_repair( $s, $rel, 'strip' );
			} elseif ( '' === $h ) { $did = __( 'The file was taken away on purpose and is back. It was not removed again.', 'sidcraft-botvanguard' ); }
			else { $did = self::try_repair( $s, $rel, 'restore' ); }
			$s['seen'][ $rel ] = self::hash( $rel );
			$alerts[] = $rel . "\n   " . $did;
			self::log_line( $s, $rel . ': ' . $did );
			Botvanguard_Activity::log( 'reinfection', $rel );
		}
		self::save( $s );
		if ( $alerts ) {
			Botvanguard_Alert::send( '[' . wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ) . '] ' . __( 'A cleaned file changed again', 'sidcraft-botvanguard' ),
				__( "Sidcraft BotVanguard is watching the files it cleaned. These changed again, which can mean the attacker still has a way in:\n\n", 'sidcraft-botvanguard' ) . implode( "\n", array_slice( $alerts, 0, 15 ) ) . "\n\n" . admin_url( 'admin.php?page=botvanguard-response' ) );
		}
	}

	/** Put a changed file back, unless that has already happened three times today (then something else is rewriting it). Returns a sentence. */
	private static function try_repair( &$s, $rel, $mode ) {
		if ( ! Botvanguard_Hardening::get( 'reinf_restore' ) ) { return __( 'It was not restored because automatic restoring is off (Hardening tab).', 'sidcraft-botvanguard' ); }
		$r = $s['restores'][ $rel ] ?? array();
		if ( count( $r ) >= 3 ) {
			$s['persistent'][ $rel ] = time();
			return __( 'It was put back three times today and was changed again each time. Something outside WordPress, such as a process on the server, keeps rewriting it. Ask your host to scan the server.', 'sidcraft-botvanguard' );
		}
		$res = Botvanguard_Baseline::repair( $rel, $mode );
		if ( ! $res[0] ) { return sprintf( /* translators: %s: reason */ __( 'It could not be restored: %s', 'sidcraft-botvanguard' ), $res[1] ); }
		$s2 = self::state(); $s['watch'][ $rel ] = $s2['watch'][ $rel ] ?? self::hash( $rel ); // repair() updated the saved state; take it over.
		$s['restores'][ $rel ][] = time();
		return __( 'It was changed back to the clean version.', 'sidcraft-botvanguard' );
	}

	// ============================================================ where did they come from
	private static function suspects() {
		$out = array(); $types = array( 'malware', 'upload_php', 'image_php', 'core_unknown', 'plugin_unknown', 'core_modified', 'plugin_modified' );
		foreach ( Botvanguard_Scanner::findings() as $f ) {
			if ( ! in_array( $f['type'], $types, true ) || '' === (string) $f['rel'] ) { continue; }
			$abs = Botvanguard_Scanner::safe_path( $f['rel'] ); $out[ $f['rel'] ] = $abs ? (int) filemtime( $abs ) : (int) $f['time'];
		}
		$r = Botvanguard_Integrity::result();
		foreach ( array_merge( (array) ( $r['new'] ?? array() ), (array) ( $r['changed'] ?? array() ) ) as $rel ) { $abs = Botvanguard_Scanner::safe_path( $rel ); if ( $abs ) { $out[ $rel ] = (int) filemtime( $abs ); } }
		asort( $out ); return $out;
	}

	/** A ranked list of the probable ways in. Each item: array( likely|possible, title, detail ). */
	public static function analyse() {
		global $wpdb; $items = array(); $sus = self::suspects();
		if ( ! $sus ) { return array( 'items' => array(), 'files' => 0, 'first' => 0 ); }
		$first = (int) reset( $sus );
		if ( ! function_exists( 'get_plugins' ) ) { require_once ABSPATH . 'wp-admin/includes/plugin.php'; }
		$plugins = get_plugins(); $upd = get_site_transient( 'update_plugins' ); $vul = Botvanguard_Vuln::open();
		// 1. Where the bad files sit.
		$by = array(); $up = 0;
		foreach ( $sus as $rel => $t ) {
			$abs = wp_normalize_path( ABSPATH ) . $rel; $pd = trailingslashit( wp_normalize_path( WP_PLUGIN_DIR ) ); $td = trailingslashit( wp_normalize_path( get_theme_root() ) );
			if ( 0 === strpos( $abs, $pd ) ) { $slug = strstr( substr( $abs, strlen( $pd ) ), '/', true ); if ( $slug ) { $by[ 'plugin|' . $slug ][] = $rel; } }
			elseif ( 0 === strpos( $abs, $td ) ) { $slug = strstr( substr( $abs, strlen( $td ) ), '/', true ); if ( $slug ) { $by[ 'theme|' . $slug ][] = $rel; } }
			elseif ( false !== strpos( $rel, '/uploads/' ) ) { $up++; }
		}
		foreach ( $by as $k => $files ) {
			list( $type, $slug ) = explode( '|', $k, 2 ); $name = $slug; $ver = ''; $upd_to = ''; $v = array();
			if ( 'plugin' === $type ) { foreach ( $plugins as $file => $p ) { if ( dirname( $file ) === $slug ) { $name = $p['Name']; $ver = $p['Version']; if ( isset( $upd->response[ $file ] ) ) { $upd_to = (string) $upd->response[ $file ]->new_version; } } } $v = (array) ( $vul[ 'plugins/' . $slug ]['vulns'] ?? array() ); }
			else { $t = wp_get_theme( $slug ); $name = $t->get( 'Name' ) ?: $slug; $ver = (string) $t->get( 'Version' ); $v = (array) ( $vul[ 'themes/' . $slug ]['vulns'] ?? array() ); }
			$why = array( sprintf( /* translators: 1: number of files 2: name and version */ _n( '%1$d suspicious file is inside %2$s.', '%1$d suspicious files are inside %2$s.', count( $files ), 'sidcraft-botvanguard' ), count( $files ), trim( $name . ' ' . $ver ) ) );
			if ( $v ) { $why[] = sprintf( /* translators: %s: problem */ __( 'It has a known vulnerability: %s.', 'sidcraft-botvanguard' ), $v[0]['title'] ); }
			if ( '' !== $upd_to ) { $why[] = sprintf( /* translators: %s: version */ __( 'It is out of date (version %s is available).', 'sidcraft-botvanguard' ), $upd_to ); }
			$items[] = array( ( $v || '' !== $upd_to ) ? 'likely' : 'possible', sprintf( /* translators: %s: plugin or theme name */ __( 'Through %s', 'sidcraft-botvanguard' ), $name ), implode( ' ', $why ) );
		}
		if ( $up ) { $items[] = array( 'likely', __( 'Through an upload form or a stolen login', 'sidcraft-botvanguard' ), sprintf( /* translators: %d: number of files */ _n( '%d PHP file sits in the uploads folder, where PHP never belongs. It was put there by an upload that was not checked (a vulnerable form or plugin) or by someone who was logged in.', '%d PHP files sit in the uploads folder, where PHP never belongs. They were put there by an upload that was not checked (a vulnerable form or plugin) or by someone who was logged in.', $up, 'sidcraft-botvanguard' ), $up ) ); }
		// 2. What happened around the first bad file.
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT t, ev, user, detail, ip FROM %i WHERE t BETWEEN %d AND %d ORDER BY t ASC LIMIT 300', Botvanguard_Db::t( 'activity' ), $first - 3 * DAY_IN_SECONDS, $first + 6 * HOUR_IN_SECONDS ), ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$lab = Botvanguard_Activity::labels(); $near = array(); $fails = array();
		foreach ( (array) $rows as $r ) {
			if ( 'login_failed' === $r['ev'] ) { $fails[ $r['ip'] ] = ( $fails[ $r['ip'] ] ?? 0 ) + 1; continue; }
			if ( in_array( $r['ev'], array( 'user_created', 'role', 'plugin_install', 'plugin_on', 'theme_install', 'theme_switch', 'file_edit', 'app_password', 'new_country', 'password_reset', 'email_changed', 'plugin_deleted' ), true ) ) { $near[] = $r; }
		}
		arsort( $fails ); $top = key( $fails ); if ( $fails && reset( $fails ) >= 20 ) { $items[] = array( 'likely', __( 'Through a guessed or stolen password', 'sidcraft-botvanguard' ), sprintf( /* translators: 1: number 2: address 3: date */ __( '%1$d failed sign-ins from %2$s in the days before the first bad file (%3$s).', 'sidcraft-botvanguard' ), reset( $fails ), $top, wp_date( 'Y-m-d H:i', $first ) ) ); }
		foreach ( array_slice( $near, -10 ) as $r ) { $items[] = array( in_array( $r['ev'], array( 'user_created', 'role', 'app_password', 'new_country', 'file_edit' ), true ) ? 'likely' : 'possible', ( $lab[ $r['ev'] ] ?? $r['ev'] ) . ': ' . wp_date( 'Y-m-d H:i', (int) $r['t'] ), trim( $r['user'] . ' ' . $r['detail'] . ( '' !== $r['ip'] ? ' (' . $r['ip'] . ')' : '' ) ) ); }
		// 3. Weak spots that make any of this easier.
		foreach ( Botvanguard_Scanner::findings() as $f ) {
			if ( 'weak_password' === $f['type'] ) { $items[] = array( 'possible', __( 'A weak administrator password', 'sidcraft-botvanguard' ), (string) $f['title'] ); break; }
		}
		foreach ( Botvanguard_Scanner::findings() as $f ) { if ( in_array( $f['type'], array( 'plugin_abandoned', 'plugin_removed' ), true ) ) { $items[] = array( 'possible', __( 'An abandoned plugin', 'sidcraft-botvanguard' ), (string) $f['title'] ); break; } }
		if ( ! Botvanguard_Hardening::get( 'no_file_edit' ) && ! ( defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT ) ) { $items[] = array( 'possible', __( 'The dashboard file editor is on', 'sidcraft-botvanguard' ), __( 'Anyone who signs in as an administrator can change plugin code from the dashboard.', 'sidcraft-botvanguard' ) ); }
		if ( ! Botvanguard_LoginSettings::get( 'tfa_on' ) ) { $items[] = array( 'possible', __( 'No two-factor login', 'sidcraft-botvanguard' ), __( 'A stolen or guessed password is enough to sign in.', 'sidcraft-botvanguard' ) ); }
		$rank = array( 'likely' => 0, 'possible' => 1 ); usort( $items, function ( $a, $b ) use ( $rank ) { return $rank[ $a[0] ] <=> $rank[ $b[0] ]; } );
		return array( 'items' => $items, 'files' => count( $sus ), 'first' => $first );
	}

	// ============================================================ after the clean-up
	public static function steps() {
		return array(
			'update'   => array( __( 'Update everything that is out of date', 'sidcraft-botvanguard' ), __( 'The hole the attacker used is usually an old plugin or theme. Update them all and delete the ones you do not use.', 'sidcraft-botvanguard' ), admin_url( 'update-core.php' ), '' ),
			'admins'   => array( __( 'Check the list of administrators', 'sidcraft-botvanguard' ), __( 'Delete any administrator you do not know. Attackers add one to come back.', 'sidcraft-botvanguard' ), admin_url( 'users.php?role=administrator' ), '' ),
			'passwords'=> array( __( 'Change the password of every administrator and editor', 'sidcraft-botvanguard' ), __( 'Also the database, hosting, FTP and email passwords if the same one was used.', 'sidcraft-botvanguard' ), admin_url( 'users.php' ), '' ),
			'logout'   => array( __( 'Log everyone out', 'sidcraft-botvanguard' ), __( 'Ends every login on the site, except yours.', 'sidcraft-botvanguard' ), '', 'logout_all' ),
			'apppw'    => array( __( 'Delete all application passwords', 'sidcraft-botvanguard' ), __( 'An application password gives access to the REST API without the normal login and survives a password change.', 'sidcraft-botvanguard' ), '', 'apppw_all' ),
			'keys'     => array( __( 'Change the secret keys in wp-config.php', 'sidcraft-botvanguard' ), __( 'Open the WordPress key generator (api.wordpress.org/secret-key/1.1/salt/) and replace the eight lines in wp-config.php. This logs everyone out. Authenticator-app keys and passkeys saved by BotVanguard depend on these keys, so each person has to set them up again afterwards. It is not done by a button here because a mistake in wp-config.php takes the site down.', 'sidcraft-botvanguard' ), 'https://api.wordpress.org/secret-key/1.1/salt/', '' ),
			'host'     => array( __( 'Ask your host to scan the server', 'sidcraft-botvanguard' ), __( 'Malware that lives in server memory or outside your site folder cannot be seen from a plugin. Send them the text below.', 'sidcraft-botvanguard' ), '', '' ),
		);
	}

	public static function revoke_app_passwords() {
		if ( ! class_exists( 'WP_Application_Passwords' ) ) { return 0; }
		$n = 0; foreach ( get_users( array( 'fields' => 'ID', 'number' => 1000 ) ) as $id ) { $n += (int) WP_Application_Passwords::delete_all_application_passwords( (int) $id ); } return $n;
	}

	public static function host_note() {
		$p = array();
		foreach ( (array) self::state()['persistent'] as $rel => $t ) { $p[] = $rel; }
		return sprintf( /* translators: 1: site 2: files */ __( "Hello, my website %1\$s was hacked. I cleaned the files, but I want to be sure nothing is left on the server. Please scan my whole account and the server for malware, including processes that run in memory and cron jobs, and tell me what you find.%2\$s Please also check whether another site on the same account is infected, and send me the access log for the day the problem started. Thank you.", 'sidcraft-botvanguard' ), home_url(), $p ? "\n\n" . sprintf( /* translators: %s: files */ __( 'These files were rewritten again right after I restored them: %s.', 'sidcraft-botvanguard' ), implode( ', ', $p ) ) : '' );
	}

	// ============================================================ screen
	private static function btn( $do, $label, $class = 'button', $confirm = '', $extra = array() ) {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" style="display:inline-block;margin:0 8px 8px 0"' . ( '' !== $confirm ? ' onsubmit="return confirm(' . esc_attr( wp_json_encode( $confirm ) ) . ')"' : '' ) . '>';
		wp_nonce_field( 'botvanguard_resp' ); echo '<input type="hidden" name="action" value="botvanguard_resp"><input type="hidden" name="do" value="' . esc_attr( $do ) . '">';
		foreach ( $extra as $k => $v ) { echo '<input type="hidden" name="' . esc_attr( $k ) . '" value="' . esc_attr( $v ) . '">'; }
		echo '<button class="' . esc_attr( $class ) . '">' . esc_html( $label ) . '</button></form>';
	}

	private static function box( $title, $cb ) {
		echo '<div style="background:#fff;border:1px solid #c3c4c7;border-radius:6px;padding:14px 18px;margin:14px 0;max-width:980px"><h2 style="margin-top:0">' . esc_html( $title ) . '</h2>'; $cb(); echo '</div>';
	}

	/** The Response screen. */
	public static function tab( $base ) {
		$m = get_transient( 'botvanguard_resp_msg' ); if ( $m ) { delete_transient( 'botvanguard_resp_msg' ); echo '<div class="notice notice-' . ( 0 === strpos( $m, '!' ) ? 'error' : 'success' ) . ' is-dismissible"><p>' . esc_html( ltrim( $m, '!' ) ) . '</p></div>'; }
		$btn = function ( $do, $label, $class = 'button', $confirm = '', $extra = array() ) { self::btn( $do, $label, $class, $confirm, $extra ); };
		$rel = isset( $_GET['bv_diff'] ) ? sanitize_text_field( wp_unslash( $_GET['bv_diff'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only view.
		if ( '' !== $rel ) { self::box( __( 'File changes', 'sidcraft-botvanguard' ), function () use ( $rel, $btn, $base ) { Botvanguard_Baseline::view( $rel, $btn, $base . '-response' ); } ); return; }
		echo '<p class="description" style="max-width:980px">' . esc_html__( 'Tools for when you suspect a site was hacked, or want to catch it early: cloaked spam, the likely way in, what to do after the clean-up and a watch for the files being infected again. BotVanguard works inside WordPress and the site folder. Malware that runs in server memory needs your host.', 'sidcraft-botvanguard' ) . '</p>';
		self::box( __( 'Cloaking check', 'sidcraft-botvanguard' ), function () use ( $btn ) { Botvanguard_Cloak::box( $btn ); } );

		self::box( __( 'Changed code files', 'sidcraft-botvanguard' ), function () use ( $btn, $base ) {
			$r = Botvanguard_Integrity::result(); $st = Botvanguard_Baseline::stats();
			if ( ! Botvanguard_Hardening::get( 'int_on' ) ) { echo '<p>' . esc_html__( 'Off. Turn on “Watch code files for changes” in the Hardening tab.', 'sidcraft-botvanguard' ) . '</p>'; return; }
			/* translators: 1: number of files 2: size in MB */
			echo '<p class="description">' . esc_html( sprintf( __( 'Clean copies saved for %1$d files (%2$s MB).', 'sidcraft-botvanguard' ), $st['files'], number_format_i18n( $st['bytes'] / 1048576, 1 ) ) ) . '</p>';
			$list = array_merge( (array) ( $r['changed'] ?? array() ), (array) ( $r['new'] ?? array() ), (array) ( $r['deleted'] ?? array() ) );
			if ( ! $list ) { echo '<p style="color:#007a5a"><strong>' . esc_html__( 'No code files changed since the last check.', 'sidcraft-botvanguard' ) . '</strong></p>'; }
			else {
				echo '<p>' . esc_html__( 'Open a file to see exactly which lines changed and repair it.', 'sidcraft-botvanguard' ) . '</p><table class="widefat striped"><tbody>';
				foreach ( array_slice( $list, 0, 60 ) as $f ) { echo '<tr><td><code>' . esc_html( $f ) . '</code></td><td style="text-align:right"><a class="button" href="' . esc_url( add_query_arg( 'bv_diff', rawurlencode( $f ), $base . '-response' ) ) . '">' . esc_html__( 'Show changes', 'sidcraft-botvanguard' ) . '</a></td></tr>'; }
				echo '</tbody></table>';
			}
			Botvanguard_Baseline::undo_box( $btn );
		} );

		self::box( __( 'Where did they come from?', 'sidcraft-botvanguard' ), function () use ( $btn ) {
			$a = get_transient( 'botvanguard_way_in' );
			echo '<p>' . esc_html__( 'Looks at the files the scan and the file watch flagged, when they appeared, which plugin or theme they sit in, what happened in your activity log just before, and which weak spots exist. It gives probable ways in, not proof.', 'sidcraft-botvanguard' ) . '</p>';
			if ( is_array( $a ) ) {
				if ( ! $a['files'] ) { echo '<p>' . esc_html__( 'No suspicious files are listed right now. Run a scan first, or open the file changes above.', 'sidcraft-botvanguard' ) . '</p>'; }
				else {
					/* translators: 1: number of files 2: date */
					echo '<p class="description">' . esc_html( sprintf( __( '%1$d suspicious files; the oldest was written %2$s.', 'sidcraft-botvanguard' ), $a['files'], wp_date( 'Y-m-d H:i', (int) $a['first'] ) ) ) . '</p>';
					echo '<table class="widefat striped"><tbody>';
					foreach ( $a['items'] as $i ) { echo '<tr><td style="width:90px"><span style="color:#fff;background:' . ( 'likely' === $i[0] ? '#d63638' : '#8c8f94' ) . ';padding:1px 8px;border-radius:9px">' . esc_html( 'likely' === $i[0] ? __( 'likely', 'sidcraft-botvanguard' ) : __( 'possible', 'sidcraft-botvanguard' ) ) . '</span></td><td><strong>' . esc_html( $i[1] ) . '</strong><br>' . esc_html( $i[2] ) . '</td></tr>'; }
					echo '</tbody></table>';
				}
			}
			$btn( 'way_in', __( 'Find the likely way in', 'sidcraft-botvanguard' ) );
		} );

		self::box( __( 'After the clean-up', 'sidcraft-botvanguard' ), function () use ( $btn ) {
			$s = self::state(); $steps = self::steps();
			echo '<p>' . esc_html__( 'Cleaning the files is not enough: the attacker usually left more than one way back. Work through these, then start the watch.', 'sidcraft-botvanguard' ) . '</p><table class="widefat striped"><tbody>';
			foreach ( $steps as $k => $st ) {
				$done = ! empty( $s['steps'][ $k ] );
				echo '<tr><td style="width:30px">' . ( $done ? '<span style="color:#00a32a">✔</span>' : '<span style="color:#b32d2e">○</span>' ) . '</td><td><strong>' . esc_html( $st[0] ) . '</strong><br><span class="description">' . esc_html( $st[1] ) . '</span></td><td style="text-align:right;white-space:nowrap">';
				if ( '' !== $st[2] ) { echo '<a class="button" target="_blank" rel="noopener" href="' . esc_url( $st[2] ) . '">' . esc_html__( 'Open', 'sidcraft-botvanguard' ) . '</a> '; }
				if ( '' !== $st[3] ) { $btn( $st[3], $done ? __( 'Do it again', 'sidcraft-botvanguard' ) : __( 'Do it now', 'sidcraft-botvanguard' ), 'button', 'logout_all' === $st[3] ? __( 'Log out every other user now?', 'sidcraft-botvanguard' ) : __( 'Delete every application password of every user?', 'sidcraft-botvanguard' ) ); }
				else { $btn( $done ? 'step_undo' : 'step_done', $done ? __( 'Undo', 'sidcraft-botvanguard' ) : __( 'Mark as done', 'sidcraft-botvanguard' ), 'button', '', array( 'step' => $k ) ); }
				echo '</td></tr>';
			}
			echo '</tbody></table><p><strong>' . esc_html__( 'Text to send to your host:', 'sidcraft-botvanguard' ) . '</strong></p><textarea readonly rows="5" class="large-text" onclick="this.select()">' . esc_textarea( self::host_note() ) . '</textarea>';
		} );

		self::box( __( 'Reinfection watch (30 days)', 'sidcraft-botvanguard' ), function () use ( $btn ) {
			$s = self::state();
			if ( self::watching() ) {
				/* translators: 1: days left 2: number of files */
				echo '<p style="color:#996800"><strong>' . esc_html( sprintf( __( 'Watching %2$d files for %1$d more days.', 'sidcraft-botvanguard' ), (int) ceil( ( $s['until'] - time() ) / DAY_IN_SECONDS ), count( $s['watch'] ) ) ) . '</strong> ' . esc_html__( 'Every five minutes (when the site gets visitors) the cleaned files and the files attackers rewrite to come back are compared with their clean state.', 'sidcraft-botvanguard' ) . '</p>';
				if ( Botvanguard_Hardening::get( 'reinf_restore' ) ) { echo '<p class="description">' . esc_html__( 'A file that changes again is put back by itself. If that happens three times in a day, something outside WordPress is rewriting it, and you are told to call your host.', 'sidcraft-botvanguard' ) . '</p>'; }
				foreach ( (array) $s['persistent'] as $rel => $t ) { echo '<p style="color:#b32d2e"><strong>' . esc_html( sprintf( /* translators: %s: file */ __( '%s keeps being rewritten from outside WordPress. Send the text above to your host.', 'sidcraft-botvanguard' ), $rel ) ) . '</strong></p>'; }
				if ( $s['log'] ) { echo '<table class="widefat striped"><tbody>'; foreach ( array_reverse( $s['log'] ) as $l ) { echo '<tr><td style="width:150px">' . esc_html( wp_date( 'Y-m-d H:i', (int) $l[0] ) ) . '</td><td>' . esc_html( $l[1] ) . '</td></tr>'; } echo '</tbody></table>'; }
				$btn( 'watch_stop', __( 'Stop the watch', 'sidcraft-botvanguard' ), 'button', __( 'Stop watching?', 'sidcraft-botvanguard' ) );
			} else {
				echo '<p>' . esc_html__( 'Starts by itself when you repair or quarantine a file here or in the Scan tab. You can also start it now: it records the present files as the clean state.', 'sidcraft-botvanguard' ) . '</p>';
				$btn( 'watch_start', __( 'I cleaned up: start the 30-day watch', 'sidcraft-botvanguard' ), 'button button-primary', __( 'Start watching? The files as they are now count as clean.', 'sidcraft-botvanguard' ) );
			}
		} );

		self::box( __( 'Alert channels', 'sidcraft-botvanguard' ), function () use ( $btn ) {
			/* translators: %s: email addresses */
			echo '<p>' . esc_html( sprintf( __( 'Alerts go to: %s.', 'sidcraft-botvanguard' ), implode( ', ', Botvanguard_Alert::recipients() ) ) ) . ' ' . ( '' !== Botvanguard_Alert::webhook() ? esc_html__( 'A web address also receives them.', 'sidcraft-botvanguard' ) : esc_html__( 'No web address is set.', 'sidcraft-botvanguard' ) ) . ' <a href="' . esc_url( admin_url( 'admin.php?page=botvanguard-hardening' ) ) . '">' . esc_html__( 'Change', 'sidcraft-botvanguard' ) . '</a></p>';
			$btn( 'alert_test', __( 'Send a test alert', 'sidcraft-botvanguard' ) );
		} );
	}

	public static function action() {
		if ( ! current_user_can( 'manage_options' ) ) { wp_die( esc_html__( 'Not allowed.', 'sidcraft-botvanguard' ), 403 ); }
		check_admin_referer( 'botvanguard_resp' );
		$do = isset( $_POST['do'] ) ? sanitize_key( wp_unslash( $_POST['do'] ) ) : ''; $msg = ''; $rel = isset( $_POST['rel'] ) ? sanitize_text_field( wp_unslash( $_POST['rel'] ) ) : ''; $step = isset( $_POST['step'] ) ? sanitize_key( wp_unslash( $_POST['step'] ) ) : ''; $back = admin_url( 'admin.php?page=botvanguard-response' );
		switch ( $do ) {
			case 'cloak_run': Botvanguard_Cloak::start(); $msg = Botvanguard_Cloak::running() ? __( 'The check started and continues in the background.', 'sidcraft-botvanguard' ) : __( 'The check finished.', 'sidcraft-botvanguard' ); break;
			case 'way_in': set_transient( 'botvanguard_way_in', self::analyse(), DAY_IN_SECONDS ); $msg = __( 'Done. The probable ways in are listed below.', 'sidcraft-botvanguard' ); break;
			case 'base_strip': case 'base_restore':
				$r = Botvanguard_Baseline::repair( $rel, 'base_strip' === $do ? 'strip' : 'restore' ); $msg = ( $r[0] ? '' : '!' ) . $r[1]; if ( $r[0] ) { delete_option( 'botvanguard_integrity_sent' ); } $back = add_query_arg( 'bv_diff', rawurlencode( $rel ), $back ); break;
			case 'base_undo': $id = isset( $_POST['id'] ) ? sanitize_key( wp_unslash( $_POST['id'] ) ) : ''; $r = Botvanguard_Baseline::undo( $id ); $msg = ( $r[0] ? '' : '!' ) . $r[1]; break;
			case 'step_done': case 'step_undo': if ( isset( self::steps()[ $step ] ) ) { $s = self::state(); if ( 'step_done' === $do ) { $s['steps'][ $step ] = time(); } else { unset( $s['steps'][ $step ] ); } self::save( $s ); } break;
			case 'logout_all': $n = Botvanguard_Hardening::logout_everyone_else(); $s = self::state(); $s['steps']['logout'] = time(); self::save( $s ); Botvanguard_Activity::log( 'sessions_ended', (string) $n ); /* translators: %d: number of users */ $msg = sprintf( _n( '%d user was logged out.', '%d users were logged out.', $n, 'sidcraft-botvanguard' ), $n ); break;
			case 'apppw_all': $n = self::revoke_app_passwords(); $s = self::state(); $s['steps']['apppw'] = time(); self::save( $s ); /* translators: %d: number */ $msg = sprintf( _n( '%d application password was deleted.', '%d application passwords were deleted.', $n, 'sidcraft-botvanguard' ), $n ); break;
			case 'watch_start': $s = self::state(); $s['opened'] = $s['opened'] ?: time(); foreach ( self::usual() as $u ) { $s['watch'][ $u ] = self::hash( $u ); } $s['until'] = time() + self::DAYS * DAY_IN_SECONDS; $s['seen'] = array(); self::save( $s ); self::plan(); $msg = __( 'The watch started. It lasts 30 days.', 'sidcraft-botvanguard' ); break;
			case 'watch_stop': $s = self::state(); $s['until'] = 0; self::save( $s ); self::plan(); $msg = __( 'The watch stopped.', 'sidcraft-botvanguard' ); break;
			case 'alert_test': $msg = Botvanguard_Alert::test(); break;
		}
		set_transient( 'botvanguard_resp_msg', $msg, 60 );
		wp_safe_redirect( $back ); exit;
	}
}
