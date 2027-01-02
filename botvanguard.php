<?php
/**
 * Plugin Name:       Sidcraft BotVanguard
 * Plugin URI:        https://github.com/ssiddiqi4/sidcraft-bot-shield
 * Description:       Lets search engines and AI assistants (Google, Bing, Apple, ChatGPT, Claude, Perplexity, Copilot and more) in, and blocks scrapers, scripts, scanners and fake bots. Also blocks countries, IP ranges, VPNs and Tor, with a web application firewall, two-factor login, a custom login address and a malware scanner.
 * Version:           1.14.6
 * Requires at least: 6.2
 * Requires PHP:      7.4
 * Author:            Suhaib Siddiqi
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       sidcraft-botvanguard
 *
 * @package Sidcraft_BotShield
 */

if ( ! defined( 'ABSPATH' ) ) { exit; }

// Another copy of this plugin (for example the old "botvanguard" folder next to the new "sidcraft-botvanguard" one) is already running:
// stay dormant instead of loading the same classes twice, which would be a fatal error.
if ( defined( 'BOTVANGUARD_VERSION' ) || function_exists( 'botvanguard_old_plugins' ) ) {
	add_action( 'admin_notices', function () {
		if ( current_user_can( 'activate_plugins' ) ) { echo '<div class="notice notice-warning"><p><strong>Sidcraft BotVanguard</strong> ' . esc_html__( 'is installed twice. This copy stays switched off. Deactivate and delete the older copy, then activate this one. Your settings are kept.', 'sidcraft-botvanguard' ) . '</p></div>'; }
	} );
	return;
}

// Moving from the old "Sidcraft Bot Shield" plugin: Sidcraft BotVanguard keeps its settings. The old plugin can sit in any folder
// (sidcraft-bot-shield, sidcraft-bot-shield-main, ...), so it is found by its file name. Activating Sidcraft BotVanguard switches it off.
if ( ! function_exists( 'botvanguard_old_plugins' ) ) {
function botvanguard_old_plugins() {
	$found = array();
	foreach ( (array) get_option( 'active_plugins', array() ) as $f ) { if ( in_array( basename( (string) $f ), array( 'sidcraft-bot-shield.php', 'botvaguard.php' ), true ) ) { $found[ $f ] = false; } }
	if ( is_multisite() ) { foreach ( array_keys( (array) get_site_option( 'active_sitewide_plugins', array() ) ) as $f ) { if ( in_array( basename( (string) $f ), array( 'sidcraft-bot-shield.php', 'botvaguard.php' ), true ) ) { $found[ $f ] = true; } } }
	return $found; // plugin file => network wide.
}
}
register_activation_hook( __FILE__, function () {
	if ( ! function_exists( 'deactivate_plugins' ) ) { require_once ABSPATH . 'wp-admin/includes/plugin.php'; }
	foreach ( botvanguard_old_plugins() as $f => $network ) { deactivate_plugins( $f, true, $network ); } // silent: its protection lines in .htaccess stay for Sidcraft BotVanguard to use.
} );
if ( botvanguard_old_plugins() ) {
	// The old plugin is still on: stay dormant (nothing is loaded, so nothing can clash) and say so.
	add_action( 'admin_notices', function () {
		if ( current_user_can( 'activate_plugins' ) ) { echo '<div class="notice notice-warning"><p><strong>Sidcraft BotVanguard</strong> ' . esc_html__( 'is waiting: the old “Sidcraft Bot Shield” plugin is still active. Deactivate and delete it, then deactivate and activate Sidcraft BotVanguard once. Your settings are kept.', 'sidcraft-botvanguard' ) . '</p></div>'; }
	} );
	return;
}

define( 'BOTVANGUARD_VERSION', '1.14.6' );
define( 'BOTVANGUARD_FILE', __FILE__ );
define( 'BOTVANGUARD_DIR', plugin_dir_path( __FILE__ ) );

/** The capability needed to change settings or touch files: administrators on a single site, super administrators on a network (these settings and actions reach shared files and every site). */
function botvanguard_cap() { return is_multisite() ? 'manage_network_options' : 'manage_options'; }
/** Notices are shown only where they matter: this plugin's own screens, the Dashboard, the Plugins page and the user's profile. Never on every dashboard page. */
function botvanguard_notice_screen() {
	$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
	if ( ! $screen ) { return false; }
	return in_array( $screen->id, array( 'dashboard', 'plugins', 'profile', 'plugins-network', 'dashboard-network' ), true ) || false !== strpos( $screen->id, 'botvanguard' );
}
foreach ( array( 'botvanguard_ddos_group', 'sidcraft_botshield_fw_group', 'sidcraft_botshield_group', 'sidcraft_botshield_hard_group', 'sidcraft_botshield_login_group', 'sidcraft_botshield_scan_group' ) as $botvanguard_group ) {
	add_filter( 'option_page_capability_' . $botvanguard_group, 'botvanguard_cap' );
}
unset( $botvanguard_group );

require_once __DIR__ . '/includes/class-catalog.php';
require_once __DIR__ . '/includes/class-countries.php';
require_once __DIR__ . '/includes/class-ranges.php';
require_once __DIR__ . '/includes/class-mmdb.php';
require_once __DIR__ . '/includes/class-lists.php';
require_once __DIR__ . '/includes/class-geo.php';
require_once __DIR__ . '/includes/class-api.php';
require_once __DIR__ . '/includes/class-settings.php';
require_once __DIR__ . '/includes/class-paths.php';
require_once __DIR__ . '/includes/class-verify.php';
require_once __DIR__ . '/includes/class-log.php';
require_once __DIR__ . '/includes/class-qr.php';
require_once __DIR__ . '/includes/class-webauthn.php';
require_once __DIR__ . '/includes/class-loginsettings.php';
require_once __DIR__ . '/includes/class-notify.php';
require_once __DIR__ . '/includes/class-bans.php';
require_once __DIR__ . '/includes/class-waf.php';
require_once __DIR__ . '/includes/class-fwsettings.php';
require_once __DIR__ . '/includes/class-guard.php';
require_once __DIR__ . '/includes/class-firewall.php';
require_once __DIR__ . '/includes/class-assets.php';
require_once __DIR__ . '/includes/class-ddos.php';
require_once __DIR__ . '/includes/class-scansettings.php';
require_once __DIR__ . '/includes/class-scanner.php';
require_once __DIR__ . '/includes/class-mailer.php';
require_once __DIR__ . '/includes/class-twofa.php';
require_once __DIR__ . '/includes/class-loginurl.php';
require_once __DIR__ . '/includes/class-db.php';
require_once __DIR__ . '/includes/class-crypt.php';
require_once __DIR__ . '/includes/class-hardening.php';
require_once __DIR__ . '/includes/class-activity.php';
require_once __DIR__ . '/includes/class-alert.php';
require_once __DIR__ . '/includes/class-integrity.php';
require_once __DIR__ . '/includes/class-baseline.php';
require_once __DIR__ . '/includes/class-cloak.php';
require_once __DIR__ . '/includes/class-readiness.php';
require_once __DIR__ . '/includes/class-incident.php';
require_once __DIR__ . '/includes/class-vuln.php';
require_once __DIR__ . '/includes/class-captcha.php';
require_once __DIR__ . '/includes/class-pklogin.php';

Botvanguard_Db::init(); // own tables for counters, the blocked log, bans and the activity log (created and filled from the old options on first run).

// Emergency switch: add define( 'SIDCRAFT_BOTSHIELD_OFF', true ); to wp-config.php to stop all blocking if you are locked out.
if ( ! ( defined( 'SIDCRAFT_BOTSHIELD_OFF' ) && SIDCRAFT_BOTSHIELD_OFF ) ) {
	Botvanguard_Guard::init();
	Botvanguard_Firewall::init();
	Botvanguard_Ddos::init();
	Botvanguard_Hardening::init();
	Botvanguard_Captcha::init();
	Botvanguard_PkLogin::init();
}
Botvanguard_Scanner::init();
Botvanguard_Activity::init();
Botvanguard_Integrity::init();
Botvanguard_Baseline::init();
Botvanguard_Cloak::init();
Botvanguard_Incident::init();
Botvanguard_Readiness::init();
Botvanguard_Vuln::init();
add_action( 'admin_init', function () { if ( ! get_option( 'botvanguard_totp_enc' ) ) { Botvanguard_Crypt::migrate_totp(); update_option( 'botvanguard_totp_enc', 1, true ); } } ); // authenticator-app keys of older versions were stored as plain text.
Botvanguard_Mailer::init();
Botvanguard_TwoFa::init();
if ( ! ( defined( 'SIDCRAFT_BOTSHIELD_OFF' ) && SIDCRAFT_BOTSHIELD_OFF ) ) { Botvanguard_LoginUrl::init(); }
add_action( 'admin_init', array( 'Botvanguard_Firewall', 'ext_refresh' ) );
add_action( Botvanguard_Lists::CRON, array( 'Botvanguard_Lists', 'update' ) );
add_action( 'init', array( 'Botvanguard_Lists', 'schedule' ) );
register_deactivation_hook( __FILE__, function () { wp_clear_scheduled_hook( Botvanguard_Lists::CRON ); foreach ( array( 'botvanguard_db_prune', 'botvanguard_integrity', 'botvanguard_vuln', 'botvanguard_baseline', 'botvanguard_cloak', 'botvanguard_reinf_tick', 'botvanguard_holiday_end' ) as $h ) { wp_clear_scheduled_hook( $h ); } Botvanguard_Firewall::ext_disable( true ); Botvanguard_Firewall::core_remove(); } );
register_activation_hook( __FILE__, function () { if ( Botvanguard_Firewall::ext_on() ) { Botvanguard_Firewall::ext_enable(); } if ( Botvanguard_Firewall::core_files() ) { Botvanguard_Firewall::core_sync(); } } );
if ( is_admin() ) {
	require_once __DIR__ . '/includes/class-secure-admin.php';
	require_once __DIR__ . '/includes/class-config.php';
	require_once __DIR__ . '/includes/class-other.php';
	require_once __DIR__ . '/includes/class-admin.php';
	Botvanguard_Config::init();
	Botvanguard_Admin::init();
	require_once __DIR__ . '/includes/class-hardadmin.php';
	Botvanguard_HardAdmin::init();
}
