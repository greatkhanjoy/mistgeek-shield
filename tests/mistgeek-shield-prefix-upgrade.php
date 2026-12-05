<?php
/**
 * Run with WP-CLI eval-file before and after upgrading an isolated installation from 1.0.1 to 1.0.2.
 * Disable automatic WP-Cron spawning on the test site while comparing the active job.
 */

use MistGeek\Shield\Advisories;
use MistGeek\Shield\Directory_Checks;
use MistGeek\Shield\Plugin;
use MistGeek\Shield\Scanner;
use MistGeek\Shield\Store;

if ( ! defined( 'WP_CLI' ) || ! WP_CLI ) {
	exit;
}

global $wpdb;
if ( ! str_starts_with( $wpdb->prefix, 'mistshqa_' ) || ! WP_DEBUG || ! class_exists( Scanner::class ) ) {
	WP_CLI::error( 'Use an isolated WordPress installation with WP_DEBUG enabled and a mistshqa_ table prefix.' );
}
if ( ! defined( 'DISABLE_WP_CRON' ) || ! DISABLE_WP_CRON ) {
	WP_CLI::error( 'Disable automatic WP-Cron spawning on the isolated test site before checking the in-progress scan.' );
}

$verify = static function ( bool $condition, string $message ): void {
	if ( ! $condition ) {
		WP_CLI::error( $message );
	}
};

$user = get_user_by( 'login', 'mistshfixture' );
$verify( $user instanceof WP_User, 'The test administrator is missing.' );

if ( defined( 'MGS_VERSION' ) && '1.0.1' === constant( 'MGS_VERSION' ) ) {
	$verify( Scanner::start( 'manual' ), 'The previous release could not start its fixture scan.' );
	for ( $step = 0; $step < 12; ++$step ) {
		Scanner::step();
	}
	$report = Store::report();
	$verify( ! empty( $report['id'] ), 'The previous release did not save a scan report.' );
	$verify( Scanner::start( 'manual' ), 'Could not seed an active scan for the upgrade.' );
	$state = Scanner::state();
	$settings = array_merge( Store::defaults(), array( 'daily' => false, 'login' => true, 'checksums' => true ) );
	update_option( Store::SETTINGS, $settings, false );
	$timestamp = time() - 30;
	update_user_meta( $user->ID, Store::LAST_LOGIN, $timestamp );
	Store::event( 'admin_login' );
	$fingerprint = hash( 'sha256', 'mistshqa fixture' );
	$verify( 1 === $wpdb->insert( Store::table( 'limits' ), array( 'fingerprint' => $fingerprint, 'bucket' => time(), 'failures' => 4 ) ), 'Could not seed the prior login counter.' );
	update_option( Advisories::LAST_PACKAGE, 'plugin:fixture', false );
	update_option( Directory_Checks::LAST_PACKAGE, 'theme:fixture', false );
	wp_clear_scheduled_hook( Scanner::DAILY_HOOK );
	$daily = time() + 5400;
	$verify( wp_schedule_event( $daily, 'daily', Scanner::DAILY_HOOK ), 'Could not seed the daily schedule.' );
	update_option( 'mistshqa_prefix_fixture', array(
		'id'          => get_option( Store::INSTALLATION ),
		'timestamp'   => $timestamp,
		'report'      => $report,
		'state'       => $state,
		'settings'    => $settings,
		'daily'       => $daily,
		'fingerprint' => $fingerprint,
	), false );
	WP_CLI::success( 'Seeded genuine 1.0.1 data and an active scan for the prefix upgrade.' );
	return;
}

$fixture = get_option( 'mistshqa_prefix_fixture' );
$verify( defined( 'MISTSH_VERSION' ) && Store::ready() && is_array( $fixture ), 'The test upgrade or legacy fixture is missing.' );
$verify( Store::settings() === $fixture['settings'] && get_option( Store::INSTALLATION ) === $fixture['id'], 'Settings or installation identity changed.' );
$verify( Store::report() === $fixture['report'] && Scanner::state() === $fixture['state'], 'Scan history or the in-progress job changed.' );
$verify( (int) get_user_meta( $user->ID, Store::LAST_LOGIN, true ) === $fixture['timestamp'] && ! metadata_exists( 'user', $user->ID, '_mgs_last_login' ), 'The sign-in timestamp did not migrate cleanly.' );
$verify( is_protected_meta( Store::LAST_LOGIN, 'user' ), 'The sign-in timestamp must stay protected.' );
$verify( 'admin_login' === Store::activity( 'admin_login' )[0]['kind'], 'The security activity was lost.' );
$counter = $wpdb->get_var( $wpdb->prepare( 'SELECT failures FROM %i WHERE fingerprint = %s', Store::table( 'limits' ), $fixture['fingerprint'] ) );
$verify( 4 === (int) $counter, 'The active login counter was lost.' );
$verify( get_option( Advisories::LAST_PACKAGE ) === 'plugin:fixture' && get_option( Directory_Checks::LAST_PACKAGE ) === 'theme:fixture', 'The external lookup positions were lost.' );
$verify( $fixture['daily'] === wp_next_scheduled( Scanner::DAILY_HOOK ) && false !== wp_next_scheduled( Scanner::STEP_HOOK ), 'The daily or in-progress scan schedule was lost.' );
foreach ( array( 'mgs_daily_scan', 'mgs_scan_step' ) as $hook ) {
	$verify( false === wp_next_scheduled( $hook ), 'A previous cron hook remains scheduled.' );
}
foreach ( Store::TABLES as $suffix ) {
	$verify( ! Store::table_exists( $wpdb->prefix . 'mgs_' . $suffix ), 'A previous database table was left behind.' );
}
foreach ( array( 'mgs_schema', 'mgs_installation', 'mgs_settings', 'mgs_scan_state', 'mgs_nvd_last_package', 'mgs_directory_last_package' ) as $option ) {
	$verify( false === get_option( $option ), 'A previous option was left behind.' );
}
$verify( Plugin::upgrade() && Store::report() === $fixture['report'], 'Repeating the upgrade changed an existing report.' );
$verify( Scanner::cancel( $fixture['state']['id'] ), 'The migrated scan could not be cancelled.' );
delete_option( 'mistshqa_prefix_fixture' );
WP_CLI::success( 'Verified the prefix migration, stored data, privacy, new schedules, and retry safety.' );
