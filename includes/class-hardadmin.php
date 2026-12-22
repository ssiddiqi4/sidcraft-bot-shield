<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

/** Screens: Hardening (settings) and Activity (audit log, file changes, known vulnerabilities). */
class Botvanguard_HardAdmin {

	public static function init() {
		add_action( 'admin_init', array( __CLASS__, 'register' ) );
		add_action( 'admin_post_botvanguard_hard', array( __CLASS__, 'action' ) );
	}

	public static function register() {
		register_setting( 'sidcraft_botshield_hard_group', Botvanguard_Hardening::OPTION, array( 'type' => 'array', 'sanitize_callback' => array( 'Botvanguard_Hardening', 'sanitize' ), 'default' => Botvanguard_Hardening::defaults() ) );
	}

	private static function box( $title, $cb ) {
		echo '<div style="background:#fff;border:1px solid #c3c4c7;border-radius:6px;padding:14px 18px;margin:14px 0;max-width:980px"><h2 style="margin-top:0">' . esc_html( $title ) . '</h2>'; $cb(); echo '</div>';
	}

	private static function btn( $do, $label, $class = 'button', $confirm = '', $extra = array() ) {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" style="display:inline-block;margin:0 8px 8px 0"' . ( '' !== $confirm ? ' onsubmit="return confirm(' . esc_attr( wp_json_encode( $confirm ) ) . ')"' : '' ) . '>';
		wp_nonce_field( 'botvanguard_hard' ); echo '<input type="hidden" name="action" value="botvanguard_hard"><input type="hidden" name="do" value="' . esc_attr( $do ) . '">';
		foreach ( $extra as $k => $v ) { echo '<input type="hidden" name="' . esc_attr( $k ) . '" value="' . esc_attr( $v ) . '">'; }
		echo '<button class="' . esc_attr( $class ) . '">' . esc_html( $label ) . '</button></form>';
	}

	private static function notice() {
		$m = get_transient( 'botvanguard_hard_msg' ); if ( $m ) { delete_transient( 'botvanguard_hard_msg' ); echo '<div class="notice notice-success is-dismissible"><p>' . esc_html( $m ) . '</p></div>'; }
		settings_errors( 'botvanguard_hard' );
	}

	// ============================================================ Hardening
	public static function hardening_tab() {
		self::notice();
		$s = Botvanguard_Hardening::all(); $O = Botvanguard_Hardening::OPTION; $n = esc_attr( $O );
		$chk = function ( $k, $label ) use ( $s, $n ) { return '<label style="display:block;margin:4px 0"><input type="checkbox" name="' . $n . '[' . esc_attr( $k ) . ']" value="1" ' . checked( ! empty( $s[ $k ] ), true, false ) . '> ' . esc_html( $label ) . '</label>'; };
		$kses = array( 'label' => array( 'style' => array() ), 'input' => array( 'type' => array(), 'name' => array(), 'value' => array(), 'checked' => array() ) );
		echo '<form method="post" action="options.php">'; settings_fields( 'sidcraft_botshield_hard_group' );

		self::box( __( 'Visitor address behind a proxy', 'botvanguard' ), function () use ( $s, $n ) {
			echo '<p>' . esc_html__( 'The setting “Is your site behind Cloudflare or another proxy?” (Bots tab) tells the plugin which header carries the visitor’s address. A header is only believed when the connection really comes from your proxy; anyone else who sends it is ignored, so nobody can pick their own address.', 'botvanguard' ) . '</p>';
			echo '<p><strong>' . esc_html__( 'Your proxy addresses (one per line, optional)', 'botvanguard' ) . '</strong><br><textarea name="' . $n . '[proxy_trusted]" rows="4" class="large-text code" placeholder="203.0.113.10&#10;198.51.100.0/24">' . esc_textarea( $s['proxy_trusted'] ) . '</textarea><br><span class="description">' . esc_html__( 'Leave empty to trust Cloudflare’s published ranges (when Cloudflare is chosen) and proxies on the same server or private network. Fill it in when you use another CDN or load balancer.', 'botvanguard' ) . '</span></p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- $n is escaped.
			echo '<p class="description">' . esc_html( sprintf( /* translators: %s: IP */ __( 'Your address as the plugin sees it right now: %s', 'botvanguard' ), Botvanguard_Guard::client_ip() ) ) . '</p>';
		} );

		self::box( __( 'Firewall learning', 'botvanguard' ), function () use ( $s, $n, $chk, $kses ) {
			echo '<p>' . esc_html__( 'A new firewall only records for a while and learns from what administrators do.', 'botvanguard' ) . '</p>';
			echo '<p>' . esc_html__( 'Learning lasts', 'botvanguard' ) . ' <input type="number" class="small-text" min="0" max="30" name="' . $n . '[learn_days]" value="' . (int) $s['learn_days'] . '"> ' . esc_html__( 'days (0 = block from the start).', 'botvanguard' ) . '</p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped.
			echo wp_kses( $chk( 'learn_critical', __( 'Even while learning, block the most specific attacks (UNION SELECT, time-delay SQL, Log4Shell, Shellshock, PHP object injection, PHP stream wrappers, system files, PHP uploads)', 'botvanguard' ) ), $kses );
		} );

		self::box( __( 'Response headers', 'botvanguard' ), function () use ( $s, $n, $chk, $kses ) {
			echo '<p>' . esc_html__( 'Headers that make browsers safer. Test your site after changing them.', 'botvanguard' ) . '</p>';
			echo wp_kses( $chk( 'hdr_nosniff', __( 'X-Content-Type-Options: nosniff', 'botvanguard' ) ), $kses );
			echo '<p>X-Frame-Options <select name="' . $n . '[hdr_xfo]">'; foreach ( array( 'off' => __( 'Off', 'botvanguard' ), 'SAMEORIGIN' => 'SAMEORIGIN', 'DENY' => 'DENY' ) as $v => $l ) { echo '<option value="' . esc_attr( $v ) . '" ' . selected( $s['hdr_xfo'], $v, false ) . '>' . esc_html( $l ) . '</option>'; } echo '</select> <span class="description">' . esc_html__( 'stops other sites from showing yours in a frame (clickjacking).', 'botvanguard' ) . '</span></p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
			echo '<p>Referrer-Policy <select name="' . $n . '[hdr_referrer]">'; foreach ( array( 'off', 'no-referrer', 'same-origin', 'strict-origin', 'strict-origin-when-cross-origin', 'origin-when-cross-origin' ) as $v ) { echo '<option value="' . esc_attr( $v ) . '" ' . selected( $s['hdr_referrer'], $v, false ) . '>' . esc_html( $v ) . '</option>'; } echo '</select></p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
			echo wp_kses( $chk( 'hdr_hsts', __( 'Strict-Transport-Security (HTTPS only; browsers then refuse plain HTTP for your site)', 'botvanguard' ) ), $kses );
			echo '<p style="margin-left:24px">' . esc_html__( 'for', 'botvanguard' ) . ' <input type="number" class="small-text" min="1" max="730" name="' . $n . '[hdr_hsts_days]" value="' . (int) $s['hdr_hsts_days'] . '"> ' . esc_html__( 'days', 'botvanguard' ) . '</p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
			echo wp_kses( str_replace( 'style="display:block;margin:4px 0"', 'style="display:block;margin:4px 0 4px 24px"', $chk( 'hdr_hsts_sub', __( 'Include subdomains', 'botvanguard' ) ) ), $kses );
			echo '<p>Permissions-Policy<br><input type="text" class="large-text code" name="' . $n . '[hdr_perms]" value="' . esc_attr( $s['hdr_perms'] ) . '" placeholder="camera=(), microphone=(), geolocation=()"></p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
			echo '<p>Content-Security-Policy<br><textarea name="' . $n . '[hdr_csp]" rows="3" class="large-text code" placeholder="default-src \'self\'; img-src * data:; script-src \'self\' \'unsafe-inline\'">' . esc_textarea( $s['hdr_csp'] ) . '</textarea></p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
			echo wp_kses( $chk( 'hdr_csp_report', __( 'Send the policy as Report-Only first (the browser lists problems in its console but blocks nothing). Untick only after testing.', 'botvanguard' ) ), $kses );
		} );

		self::box( __( 'Dashboard hardening', 'botvanguard' ), function () use ( $s, $n, $chk, $kses ) {
			echo wp_kses( $chk( 'no_file_edit', __( 'Switch off the theme and plugin file editors in the dashboard (an attacker who gets in cannot edit code there)', 'botvanguard' ) ), $kses );
			if ( defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT && empty( $s['no_file_edit'] ) ) { echo '<p class="description">' . esc_html__( 'It is already switched off in wp-config.php.', 'botvanguard' ) . '</p>'; }
			echo '<p><strong>' . esc_html__( 'Only these addresses may open the login page and the dashboard (one per line, optional)', 'botvanguard' ) . '</strong><br><textarea name="' . $n . '[admin_ips]" rows="3" class="large-text code" placeholder="203.0.113.7&#10;198.51.100.0/24">' . esc_textarea( $s['admin_ips'] ) . '</textarea><br><span class="description">' . esc_html__( 'Leave empty to allow everyone. The list is refused if it does not include your own address. Visitors, admin-ajax.php and the REST API are not affected. The wp-config.php emergency switch lifts it.', 'botvanguard' ) . '</span></p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
			echo '<p>' . esc_html__( 'Logins one user may hold at once', 'botvanguard' ) . ' <input type="number" class="small-text" min="0" max="20" name="' . $n . '[max_sessions]" value="' . (int) $s['max_sessions'] . '"> ' . esc_html__( '(0 = no limit; the oldest login is ended when a new one starts)', 'botvanguard' ) . '</p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
			echo '<p><strong>' . esc_html__( 'REST API routes limited to roles (one per line)', 'botvanguard' ) . '</strong><br><textarea name="' . $n . '[rest_roles]" rows="3" class="large-text code" placeholder="/wp/v2/users administrator&#10;/wc/v3 administrator,shop_manager">' . esc_textarea( $s['rest_roles'] ) . '</textarea><br><span class="description">' . esc_html__( 'Format: route start, a space, then the allowed roles separated by commas. Everyone else (including visitors) gets an error.', 'botvanguard' ) . '</span></p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
		} );

		self::box( __( 'Two-factor login and passkeys', 'botvanguard' ), function () use ( $s, $n, $chk, $kses ) {
			echo '<p>' . esc_html__( 'Application passwords and the REST API have no second step. This is usual and useful for apps.', 'botvanguard' ) . '</p>';
			echo '<p><label><input type="radio" name="' . $n . '[tfa_api]" value="allow" ' . checked( $s['tfa_api'], 'allow', false ) . '> ' . esc_html__( 'Allow application passwords for users who use two-factor login', 'botvanguard' ) . '</label><br><label><input type="radio" name="' . $n . '[tfa_api]" value="block" ' . checked( $s['tfa_api'], 'block', false ) . '> ' . esc_html__( 'Switch application passwords off for those users', 'botvanguard' ) . '</label></p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
			echo wp_kses( $chk( 'pk_login', __( 'Let users sign in with a passkey instead of a password (fingerprint, face or PIN is required; turn on “Passkey” in the Login tab first)', 'botvanguard' ) ), $kses );
			echo '<p><strong>' . esc_html__( 'These roles must register a passkey', 'botvanguard' ) . '</strong><br>';
			foreach ( wp_roles()->get_names() as $rk => $rn ) { echo '<label style="display:inline-block;margin:0 14px 4px 0"><input type="checkbox" name="' . $n . '[pk_roles][]" value="' . esc_attr( $rk ) . '" ' . checked( in_array( $rk, (array) $s['pk_roles'], true ), true, false ) . '> ' . esc_html( translate_user_role( $rn ) ) . '</label>'; } // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
			echo '</p>';
		} );

		self::box( __( 'CAPTCHA', 'botvanguard' ), function () use ( $s, $n ) {
			echo '<p>' . esc_html__( 'Adds a “not a robot” check with your own keys from the provider.', 'botvanguard' ) . '</p>';
			echo '<p><select name="' . $n . '[captcha]">'; foreach ( array( 'off' => __( 'Off', 'botvanguard' ), 'turnstile' => 'Cloudflare Turnstile', 'hcaptcha' => 'hCaptcha', 'recaptcha' => 'Google reCAPTCHA v2 (checkbox)' ) as $v => $l ) { echo '<option value="' . esc_attr( $v ) . '" ' . selected( $s['captcha'], $v, false ) . '>' . esc_html( $l ) . '</option>'; } echo '</select></p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
			echo '<p>' . esc_html__( 'Site key', 'botvanguard' ) . ' <input type="text" class="regular-text code" name="' . $n . '[captcha_site]" value="' . esc_attr( $s['captcha_site'] ) . '"><br>' . esc_html__( 'Secret key', 'botvanguard' ) . ' <input type="password" autocomplete="new-password" class="regular-text code" name="' . $n . '[captcha_secret]" value="" placeholder="' . esc_attr( '' !== $s['captcha_secret'] ? __( 'saved (leave blank to keep)', 'botvanguard' ) : '' ) . '"> <label><input type="checkbox" name="' . $n . '[captcha_secret_clear]" value="1"> ' . esc_html__( 'remove', 'botvanguard' ) . '</label></p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
			echo '<p>'; foreach ( array( 'login' => __( 'Login', 'botvanguard' ), 'register' => __( 'Register', 'botvanguard' ), 'lost' => __( 'Lost password', 'botvanguard' ), 'comment' => __( 'Comments (visitors)', 'botvanguard' ) ) as $k => $l ) { echo '<label style="margin-right:14px"><input type="checkbox" name="' . $n . '[captcha_where][' . esc_attr( $k ) . ']" value="1" ' . checked( ! empty( $s['captcha_where'][ $k ] ), true, false ) . '> ' . esc_html( $l ) . '</label>'; } echo '</p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
			echo '<p><label><input type="checkbox" name="' . $n . '[captcha_open]" value="1" ' . checked( ! empty( $s['captcha_open'] ), true, false ) . '> ' . esc_html__( 'If the CAPTCHA service cannot be reached, let people through (recommended; otherwise nobody can log in during an outage)', 'botvanguard' ) . '</label></p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
		} );

		self::box( __( 'Activity log, alerts, file watch and vulnerabilities', 'botvanguard' ), function () use ( $s, $n, $chk, $kses ) {
			echo wp_kses( $chk( 'activity_on', __( 'Keep an activity log (sign-ins, new users, role changes, plugin and theme changes, file edits)', 'botvanguard' ) ), $kses );
			echo '<p>' . esc_html__( 'Keep it for', 'botvanguard' ) . ' <input type="number" class="small-text" min="7" max="730" name="' . $n . '[activity_days]" value="' . (int) $s['activity_days'] . '"> ' . esc_html__( 'days', 'botvanguard' ) . '</p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
			echo wp_kses( $chk( 'alert_admin', __( 'Email me when an administrator is created, someone becomes one, or a file is edited in the dashboard', 'botvanguard' ) ), $kses );
			echo wp_kses( $chk( 'alert_country', __( 'Email me when an administrator signs in from a country not seen before', 'botvanguard' ) ), $kses );
			echo '<p>' . esc_html__( 'Send these emails to', 'botvanguard' ) . ' <input type="email" class="regular-text" name="' . $n . '[alert_email]" value="' . esc_attr( $s['alert_email'] ) . '" placeholder="' . esc_attr( get_option( 'admin_email' ) ) . '"></p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
			echo '<p>' . esc_html__( 'and also to', 'botvanguard' ) . ' <input type="email" class="regular-text" name="' . $n . '[alert_email2]" value="' . esc_attr( $s['alert_email2'] ) . '" placeholder="' . esc_attr__( 'a second address (optional)', 'botvanguard' ) . '"></p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
			echo '<p>' . esc_html__( 'and post every alert to this web address (Slack, Discord, Teams)', 'botvanguard' ) . ' <input type="url" class="large-text code" name="' . $n . '[alert_webhook]" value="' . esc_attr( $s['alert_webhook'] ) . '" placeholder="https://hooks.slack.com/services/..."></p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
			echo wp_kses( $chk( 'int_on', __( 'Watch code files for changes (plugins, themes, WordPress folders, uploads) once a day', 'botvanguard' ) ), $kses );
			echo wp_kses( $chk( 'base_on', __( 'Keep a compressed clean copy of watched plugin and theme code files, so a changed file can be compared and repaired line by line', 'botvanguard' ) ), $kses );
			echo wp_kses( $chk( 'cloak_on', __( 'Once a day, open your pages as a browser, Googlebot, a phone and a visitor from Google and compare them (finds cloaked spam and redirects)', 'botvanguard' ) ), $kses );
			echo wp_kses( $chk( 'cloak_alert', __( 'Email me when the cloaking check finds a difference', 'botvanguard' ) ), $kses );
			echo wp_kses( $chk( 'reinf_restore', __( 'After a clean-up, put a repaired file back by itself when it changes again', 'botvanguard' ) ), $kses );
			echo wp_kses( $chk( 'int_alert', __( 'Email me when files changed and no WordPress update explains it', 'botvanguard' ) ), $kses );
			echo wp_kses( $chk( 'vuln_on', __( 'Look up known vulnerabilities in WordPress, plugins and themes (WPScan)', 'botvanguard' ) ), $kses );
			echo '<p>' . esc_html__( 'WPScan API token', 'botvanguard' ) . ' <input type="password" autocomplete="new-password" class="regular-text code" name="' . $n . '[vuln_key]" value="" placeholder="' . esc_attr( '' !== $s['vuln_key'] ? __( 'saved (leave blank to keep)', 'botvanguard' ) : '' ) . '"> <label><input type="checkbox" name="' . $n . '[vuln_key_clear]" value="1"> ' . esc_html__( 'remove', 'botvanguard' ) . '</label><br><span class="description">' . esc_html__( 'A free token (wpscan.com/api) allows about 25 lookups a day; the plugin uses at most 20 and remembers answers for a week. Plugin names and versions are sent to wpscan.com.', 'botvanguard' ) . '</span></p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
		} );

		submit_button();
		echo '</form>';

		self::box( __( 'Sessions', 'botvanguard' ), function () {
			echo '<p>' . esc_html__( 'End every login on the site except yours. Use it after a suspected break-in or when an administrator’s device is lost. Everyone else has to sign in again.', 'botvanguard' ) . '</p>';
			self::btn( 'logout_all', __( 'Log out everyone else', 'botvanguard' ), 'button', __( 'Log out every other user now?', 'botvanguard' ) );
		} );
	}

	// ============================================================ Activity
	public static function activity_tab( $base ) {
		self::notice();
		$ev = isset( $_GET['ev'] ) ? sanitize_key( wp_unslash( $_GET['ev'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only filter.
		$pg = max( 1, isset( $_GET['paged'] ) ? (int) $_GET['paged'] : 1 ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$here = $base . '-activity';

		// Known vulnerabilities
		self::box( __( 'Known vulnerabilities', 'botvanguard' ), function () {
			if ( ! Botvanguard_Hardening::get( 'vuln_on' ) || '' === Botvanguard_Hardening::get( 'vuln_key' ) ) { echo '<p>' . esc_html__( 'Off. Add a WPScan API token in the Hardening tab to look up known vulnerabilities in WordPress, your plugins and themes.', 'botvanguard' ) . '</p>'; return; }
			$data = Botvanguard_Vuln::data(); $open = Botvanguard_Vuln::open();
			if ( ! $data ) { echo '<p>' . esc_html__( 'Nothing checked yet.', 'botvanguard' ) . '</p>'; }
			elseif ( ! $open ) { echo '<p style="color:#007a5a"><strong>' . esc_html( sprintf( /* translators: %d: number of items */ __( 'No known vulnerabilities in the %d items checked.', 'botvanguard' ), count( $data ) ) ) . '</strong></p>'; }
			else {
				echo '<table class="widefat striped"><thead><tr><th>' . esc_html__( 'Item', 'botvanguard' ) . '</th><th>' . esc_html__( 'Problem', 'botvanguard' ) . '</th><th>' . esc_html__( 'Fixed in', 'botvanguard' ) . '</th></tr></thead><tbody>';
				foreach ( $open as $c ) { foreach ( $c['vulns'] as $v ) { echo '<tr><td>' . esc_html( $c['name'] . ' ' . $c['ver'] ) . '</td><td>' . esc_html( $v['title'] ) . ( '' !== $v['cvss'] ? ' <span class="description">CVSS ' . esc_html( $v['cvss'] ) . '</span>' : '' ) . '</td><td>' . esc_html( '' !== $v['fixed_in'] ? $v['fixed_in'] : __( 'no fix yet', 'botvanguard' ) ) . '</td></tr>'; } }
				echo '</tbody></table>';
			}
			$unk = count( array_filter( $data, function ( $c ) { return ! empty( $c['unknown'] ); } ) );
			if ( $unk ) { echo '<p class="description">' . esc_html( sprintf( /* translators: %d: number */ __( '%d items are not in the WPScan database (premium or custom code).', 'botvanguard' ), $unk ) ) . '</p>'; }
			self::btn( 'vuln_check', __( 'Check now', 'botvanguard' ) );
		} );

		// File changes
		self::box( __( 'File changes', 'botvanguard' ), function () {
			if ( ! Botvanguard_Hardening::get( 'int_on' ) ) { echo '<p>' . esc_html__( 'Off. Turn on “Watch code files for changes” in the Hardening tab.', 'botvanguard' ) . '</p>'; return; }
			$r = Botvanguard_Integrity::result();
			if ( Botvanguard_Integrity::running() ) { echo '<p>' . esc_html__( 'A check is running in the background. Refresh in a minute.', 'botvanguard' ) . '</p>'; }
			if ( ! $r ) { echo '<p>' . esc_html__( 'No check has finished yet. The first one records the starting point.', 'botvanguard' ) . '</p>'; }
			else {
				/* translators: 1: time ago, 2: number of files */
				echo '<p class="description">' . esc_html( sprintf( __( 'Last check %1$s ago, %2$d files watched.', 'botvanguard' ), human_time_diff( (int) $r['time'] ), (int) $r['total'] ) ) . ( ! empty( $r['updated'] ) ? ' ' . esc_html( sprintf( /* translators: %d: number of files */ __( '%d files changed because of a WordPress update and were accepted.', 'botvanguard' ), (int) $r['updated'] ) ) : '' ) . '</p>';
				if ( ! empty( $r['first'] ) ) { echo '<p style="color:#007a5a"><strong>' . esc_html__( 'Starting point recorded. Later checks list what changes.', 'botvanguard' ) . '</strong></p>'; }
				elseif ( ! $r['new'] && ! $r['changed'] && ! $r['deleted'] ) { echo '<p style="color:#007a5a"><strong>' . esc_html__( 'No code files changed.', 'botvanguard' ) . '</strong></p>'; }
				else {
					foreach ( array( 'new' => __( 'New', 'botvanguard' ), 'changed' => __( 'Changed', 'botvanguard' ), 'deleted' => __( 'Deleted', 'botvanguard' ) ) as $k => $l ) {
						if ( empty( $r[ $k ] ) ) { continue; }
						echo '<p><strong>' . esc_html( $l ) . ' (' . count( $r[ $k ] ) . ')</strong></p><div style="max-height:200px;overflow:auto;background:#f6f7f7;padding:6px 10px;font:12px/1.6 monospace">' . implode( '<br>', array_map( function ( $f ) { return '<a href="' . esc_url( add_query_arg( 'bv_diff', rawurlencode( $f ), admin_url( 'admin.php?page=botvanguard-response' ) ) ) . '">' . esc_html( $f ) . '</a>'; }, $r[ $k ] ) ) . '</div>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- every line escaped above.
					}
				}
			}
			self::btn( 'int_scan', __( 'Check now', 'botvanguard' ) );
			if ( $r && empty( $r['first'] ) && ( $r['new'] || $r['changed'] || $r['deleted'] ) ) { self::btn( 'int_accept', __( 'I checked them: accept as the new starting point', 'botvanguard' ), 'button', __( 'Treat today’s files as normal?', 'botvanguard' ) ); }
		} );

		// Activity log
		self::box( __( 'Activity log', 'botvanguard' ), function () use ( $ev, $pg, $here ) {
			if ( ! Botvanguard_Hardening::get( 'activity_on' ) ) { echo '<p>' . esc_html__( 'The log is off (Hardening tab).', 'botvanguard' ) . '</p>'; return; }
			$labels = Botvanguard_Activity::labels(); $res = Botvanguard_Activity::query( $ev, $pg, 50 );
			echo '<form method="get" style="margin-bottom:8px"><input type="hidden" name="page" value="botvanguard-activity"><select name="ev"><option value="">' . esc_html__( 'All events', 'botvanguard' ) . '</option>';
			foreach ( $labels as $k => $l ) { echo '<option value="' . esc_attr( $k ) . '" ' . selected( $ev, $k, false ) . '>' . esc_html( $l ) . '</option>'; }
			echo '</select> <button class="button">' . esc_html__( 'Filter', 'botvanguard' ) . '</button></form>';
			echo '<table class="widefat striped"><thead><tr><th style="width:150px">' . esc_html__( 'When', 'botvanguard' ) . '</th><th>' . esc_html__( 'Event', 'botvanguard' ) . '</th><th>' . esc_html__( 'User', 'botvanguard' ) . '</th><th>' . esc_html__( 'Detail', 'botvanguard' ) . '</th><th>' . esc_html__( 'Address', 'botvanguard' ) . '</th></tr></thead><tbody>';
			foreach ( $res['rows'] as $r ) { echo '<tr><td>' . esc_html( wp_date( 'Y-m-d H:i', (int) $r['t'] ) ) . '</td><td>' . esc_html( $labels[ $r['ev'] ] ?? $r['ev'] ) . '</td><td>' . esc_html( $r['user'] ) . '</td><td style="word-break:break-word">' . esc_html( $r['detail'] ) . '</td><td>' . esc_html( $r['ip'] ) . '</td></tr>'; }
			if ( ! $res['rows'] ) { echo '<tr><td colspan="5">' . esc_html__( 'Nothing recorded yet.', 'botvanguard' ) . '</td></tr>'; }
			echo '</tbody></table>';
			$pages = (int) ceil( $res['total'] / 50 );
			if ( $pages > 1 ) { echo '<p>' . wp_kses_post( paginate_links( array( 'base' => add_query_arg( 'paged', '%#%', $here . ( '' !== $ev ? '&ev=' . $ev : '' ) ), 'format' => '', 'current' => $pg, 'total' => $pages ) ) ) . '</p>'; }
			echo '<p style="margin-top:10px">'; self::btn( 'activity_clear', __( 'Clear the log', 'botvanguard' ), 'button', __( 'Delete the whole activity log?', 'botvanguard' ) ); echo '</p>';
		} );
	}

	public static function action() {
		if ( ! current_user_can( 'manage_options' ) ) { wp_die( esc_html__( 'Not allowed.', 'botvanguard' ), 403 ); }
		check_admin_referer( 'botvanguard_hard' );
		$do = isset( $_POST['do'] ) ? sanitize_key( wp_unslash( $_POST['do'] ) ) : ''; $msg = ''; $tab = 'activity';
		switch ( $do ) {
			case 'logout_all': $tab = 'hardening'; $n = Botvanguard_Hardening::logout_everyone_else(); /* translators: %d: number of users */ $msg = sprintf( _n( '%d user was logged out.', '%d users were logged out.', $n, 'botvanguard' ), $n ); Botvanguard_Activity::log( 'sessions_ended', (string) $n ); break;
			case 'int_scan': Botvanguard_Integrity::start(); $msg = Botvanguard_Integrity::running() ? __( 'The check started and continues in the background.', 'botvanguard' ) : __( 'The check finished.', 'botvanguard' ); break;
			case 'int_accept': Botvanguard_Integrity::accept_all(); $msg = __( 'The current files are now the starting point.', 'botvanguard' ); break;
			case 'vuln_check': $n = Botvanguard_Vuln::run( true ); /* translators: %d: number of lookups */ $msg = sprintf( _n( '%d lookup made.', '%d lookups made.', $n, 'botvanguard' ), $n ); break;
			case 'activity_clear': Botvanguard_Activity::clear(); $msg = __( 'The log was cleared.', 'botvanguard' ); break;
		}
		set_transient( 'botvanguard_hard_msg', $msg, 60 );
		wp_safe_redirect( admin_url( 'admin.php?page=botvanguard-' . $tab ) ); exit;
	}
}
