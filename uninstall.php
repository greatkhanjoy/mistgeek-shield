<?php
/**
 * Remove MistGeek Shield's site-local data when the plugin is deleted.
 *
 * @package MistGeekShield
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

// Multisite activation is blocked. If a single site was converted, clean its main site's previous installation.
if ( is_multisite() && ! is_main_site() ) {
	return;
}

global $wpdb;
require_once __DIR__ . '/includes/class-store.php';
require_once __DIR__ . '/includes/class-legacy-storage.php';
require_once __DIR__ . '/includes/class-scanner.php';
require_once __DIR__ . '/includes/class-advisories.php';
require_once __DIR__ . '/includes/class-directory-checks.php';

MistGeek\Shield\Legacy_Storage::uninstall();
wp_clear_scheduled_hook( MistGeek\Shield\Scanner::STEP_HOOK );
wp_clear_scheduled_hook( MistGeek\Shield\Scanner::DAILY_HOOK );
delete_metadata( 'user', 0, MistGeek\Shield\Store::LAST_LOGIN, '', true );
foreach ( array( MistGeek\Shield\Store::SCHEMA, MistGeek\Shield\Store::SETTINGS, MistGeek\Shield\Store::INSTALLATION, MistGeek\Shield\Store::STATE, MistGeek\Shield\Store::INTEGRITY_CACHE, MistGeek\Shield\Store::ADVISORY_CACHE, MistGeek\Shield\Store::LOCK, MistGeek\Shield\Store::LOGIN_LOCK, MistGeek\Shield\Store::LEGACY_LOCK, MistGeek\Shield\Advisories::NEXT_REQUEST, MistGeek\Shield\Advisories::LAST_PACKAGE, MistGeek\Shield\Directory_Checks::CACHE, MistGeek\Shield\Directory_Checks::LAST_PACKAGE ) as $mistgeek_shield_option ) {
	delete_option( $mistgeek_shield_option );
}
foreach ( MistGeek\Shield\Store::TABLES as $mistgeek_shield_suffix ) {
	// Only the fixed MistGeek Shield tables for this installation are removed.
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange
	$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', MistGeek\Shield\Store::table( $mistgeek_shield_suffix ) ) );
}
