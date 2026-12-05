<?php
/**
 * Run with WP-CLI eval-file on an isolated WordPress site using an mistshqa_ table prefix.
 */

use MistGeek\Shield\Advisories;
use MistGeek\Shield\Advisory_Provider;
use MistGeek\Shield\Core_Integrity;
use MistGeek\Shield\Directory_Checks;
use MistGeek\Shield\Inventory;
use MistGeek\Shield\Login;
use MistGeek\Shield\Nvd_Provider;
use MistGeek\Shield\Privacy;
use MistGeek\Shield\Scanner;
use MistGeek\Shield\Store;

if ( ! defined( 'WP_CLI' ) || ! WP_CLI ) {
	exit;
}

global $wpdb;
if ( ! str_starts_with( $wpdb->prefix, 'mistshqa_' ) || ! class_exists( Scanner::class ) ) {
	WP_CLI::error( 'Activate MistGeek Shield on an isolated test installation with an mistshqa_ table prefix.' );
}

$assert = static function ( bool $condition, string $message ): void {
	if ( ! $condition ) {
		WP_CLI::error( $message );
	}
};

$assert( Scanner::start( 'manual' ), 'A manual scan must start.' );
$first = Scanner::public_state()['id'];
$assert( Scanner::cancel( $first ), 'The first scan must cancel.' );
$assert( Scanner::start( 'manual' ), 'A fresh scan must start after cancellation.' );
$second = Scanner::public_state()['id'];
$assert( $first !== $second && ! Scanner::cancel( $first ), 'A stale cancel must leave the fresh scan alone.' );
$stage = Scanner::public_state()['progress'];
Scanner::step( $first );
$assert( Scanner::public_state()['progress'] === $stage, 'A stale advance must leave the fresh scan alone.' );
wp_clear_scheduled_hook( Scanner::STEP_HOOK );
$assert( ! Scanner::start( 'scheduled' ) && false !== wp_next_scheduled( Scanner::STEP_HOOK ), 'The next scheduled step must be restored for an existing scan.' );
$assert( Scanner::cancel( $second ), 'The fresh scan must still be cancellable.' );

$version = get_bloginfo( 'version' );
$parts   = explode( '.', $version );
$series  = $parts[0] . '.' . $parts[1];
$minor   = $series . '.' . ( (int) ( $parts[2] ?? 0 ) + 1 );
$major   = ( (int) $parts[0] + 1 ) . '.0';
$offers  = (object) array(
	'last_checked'    => time(),
	'version_checked' => $version,
	'updates'         => array(
		(object) array( 'response' => 'upgrade', 'current' => $major ),
		(object) array( 'response' => 'autoupdate', 'current' => $minor ),
	),
);
$core_updates = static fn() => $offers;
add_filter( 'pre_site_transient_update_core', $core_updates );
$finding = Inventory::core();
remove_filter( 'pre_site_transient_update_core', $core_updates );
$assert( 'high' === $finding['status'] && str_contains( $finding['detail'], $minor ), 'The maintenance update must appear ahead of the major update.' );

$mu = array( 'type' => 'plugin', 'kind' => 'must-use', 'slug' => '', 'name' => 'Fixture MU', 'version' => '2.0', 'latest' => '', 'active' => true );
$findings = Inventory::summarize( array( $mu ), 'plugin' );
$assert( str_contains( $findings[0]['items'][0] ?? '', 'Fixture MU' ) && str_contains( $findings[0]['items'][0] ?? '', '2.0' ), 'Unversioned update support must still leave an installed inventory entry.' );

$response = static function ( array $data ): array {
	return array( 'headers' => array(), 'body' => wp_json_encode( $data ), 'response' => array( 'code' => 200, 'message' => 'OK' ), 'cookies' => array() );
};
$package = array( 'type' => 'plugin', 'slug' => 'sample-package', 'version' => '1.4', 'name' => 'Sample Package' );
$cve = array(
	'id'             => 'CVE-2099-10000',
	'configurations' => array( array( 'nodes' => array( array( 'operator' => 'OR', 'cpeMatch' => array( array( 'vulnerable' => true, 'criteria' => 'cpe:2.3:a:sample:sample-package:*:*:*:*:free:wordpress:*:*', 'versionEndExcluding' => '2.0' ) ) ) ) ) ),
);
$provider = new Nvd_Provider();
$lookup_fixture = static function ( array $entry ) use ( $provider, $package, $response ): array {
	$stub = static fn() => $response( array( 'totalResults' => 1, 'startIndex' => 0, 'vulnerabilities' => array( array( 'cve' => $entry ) ) ) );
	add_filter( 'pre_http_request', $stub );
	try {
		return $provider->lookup( $package );
	} finally {
		remove_filter( 'pre_http_request', $stub );
	}
};
$match = $lookup_fixture( $cve );
$assert( $match['complete'] && isset( $match['matches']['CVE-2099-10000'] ), 'A valid matching range must produce an advisory.' );
$other_type = $cve;
$other_type['references'] = array( array( 'url' => 'https://wordpress.org/themes/sample-package/' ) );
$match = $lookup_fixture( $other_type );
$assert( $match['complete'] && ! $match['matches'], 'A theme-only reference must not be attributed to the same slug in the plugin directory.' );
$and = $cve;
$and['configurations'][0]['operator'] = 'AND';
$match = $lookup_fixture( $and );
$assert( ! $match['complete'] && ! $match['matches'], 'Unverified applicability conditions must reduce coverage.' );
$malformed = $cve;
$malformed['configurations'][0]['nodes'][0]['cpeMatch'][0]['versionEndExcluding'] = null;
$match = $lookup_fixture( $malformed );
$assert( ! $match['complete'] && ! $match['matches'], 'Missing range data must reduce coverage.' );

delete_option( Store::INTEGRITY_CACHE );
$bad_digest = static fn() => $response( array( 'checksums' => array( 'wp-admin/admin.php' => str_repeat( '0', 32 ), 'wp-includes/version.php' => str_repeat( '0', 32 ), 'wp-includes/functions.php' => 'unavailable' ) ) );
add_filter( 'pre_http_request', $bad_digest );
$assert( array() === Core_Integrity::start(), 'A broken digest for a core file must reject the manifest.' );
remove_filter( 'pre_http_request', $bad_digest );

$inventory = array();
foreach ( range( 1, 25 ) as $index ) {
	$inventory[] = array_merge( $package, array( 'slug' => 'sample-' . $index ) );
}
$fixture = new class() implements Advisory_Provider {
	public array $seen = array();
	public function lookup( array $package ): array {
		$this->seen[] = $package['slug'];
		return array( 'matches' => array(), 'complete' => false, 'retry' => 0 );
	}
};
delete_option( Advisories::LAST_PACKAGE );
for ( $round = 0; $round < 2; ++$round ) {
	$job = array( 'inventory' => $inventory, 'cursor' => 0, 'findings' => array() );
	Advisories::prepare( $job );
	for ( $step = 0; $step < 25; ++$step ) {
		delete_option( Advisories::NEXT_REQUEST );
		if ( null === Advisories::batch( $job, $fixture ) ) {
			break;
		}
	}
}
$assert( 40 === count( $fixture->seen ) && 26 === count( array_unique( $fixture->seen ) ), 'Two scans must cover all fixture packages without exceeding the request budget.' );

$directory_seen = array();
$catalog_stub = static function ( $pre, $args, string $url ) use ( &$directory_seen ): WP_Error {
	wp_parse_str( (string) wp_parse_url( $url, PHP_URL_QUERY ), $query );
	$directory_seen[] = $query['request']['slug'] ?? '';
	return new WP_Error( 'fixture_unavailable' );
};
add_filter( 'pre_http_request', $catalog_stub, 10, 3 );
delete_option( Directory_Checks::LAST_PACKAGE );
for ( $round = 0; $round < 2; ++$round ) {
	$job = array( 'inventory' => $inventory, 'cursor' => 0, 'findings' => array() );
	for ( $step = 0; $step < 25; ++$step ) {
		if ( Directory_Checks::batch( $job ) ) {
			break;
		}
	}
}
remove_filter( 'pre_http_request', $catalog_stub, 10 );
$assert( 40 === count( $directory_seen ) && 25 === count( array_intersect( array_column( $inventory, 'slug' ), $directory_seen ) ), 'Directory lookups must rotate uncovered packages even when the service is unavailable.' );

$GLOBALS['pagenow'] = 'wp-login.php';
$_SERVER['REQUEST_METHOD'] = 'POST';
$_SERVER['REMOTE_ADDR'] = '192.0.2.44';
$challenge = new WP_Error( 'fixture_auth_challenge', 'Fixture challenge' );
$credential_error = new WP_Error( 'incorrect_password', 'Fixture credential failure' );
for ( $attempt = 0; $attempt < 9; ++$attempt ) {
	Login::failure( 'fixture', $challenge );
	Login::failure( 'fixture', $credential_error );
}
$assert( ! is_wp_error( Login::gate( null ) ), 'A challenge must not count toward the login rate limit.' );
Login::failure( 'fixture', $credential_error );
$_SERVER['REMOTE_ADDR'] = '::ffff:192.0.2.44';
$assert( is_wp_error( Login::gate( null ) ), 'IPv4-mapped IPv6 must use the same login counter as IPv4.' );

$user = get_user_by( 'login', 'mistshfixture' );
$assert( false !== $user, 'Create the isolated test administrator with login mistshfixture.' );
update_user_meta( $user->ID, Store::LAST_LOGIN, time() );
$exporters = apply_filters( 'wp_privacy_personal_data_exporters', array() );
$erasers = apply_filters( 'wp_privacy_personal_data_erasers', array() );
$assert( isset( $exporters['mistgeek-shield'], $erasers['mistgeek-shield'] ), 'WordPress must register both privacy callbacks.' );
$assert( 1 === count( Privacy::export( $user->user_email )['data'] ), 'The user export must include the sign-in record.' );
$assert( Privacy::erase( $user->user_email )['items_removed'] && ! Privacy::export( $user->user_email )['data'], 'The eraser must remove the record.' );

WP_CLI::success( 'Scan lifecycle, maintenance priority, installed inventory, advisory completeness and rotation, checksum validation, login challenges, and privacy regressions passed.' );
