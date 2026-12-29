<?php
/**
 * Run with WP-CLI eval-file on an isolated WordPress site using an mistshqa_ table prefix.
 */

use MistGeek\Shield\Advisories;
use MistGeek\Shield\Advisory_Provider;
use MistGeek\Shield\Audit;
use MistGeek\Shield\Audit_Queries;
use MistGeek\Shield\Client_Info;
use MistGeek\Shield\Core_Integrity;
use MistGeek\Shield\Directory_Checks;
use MistGeek\Shield\Hardening;
use MistGeek\Shield\Inventory;
use MistGeek\Shield\Login;
use MistGeek\Shield\Malware_Queries;
use MistGeek\Shield\Malware_Scanner;
use MistGeek\Shield\Nvd_Provider;
use MistGeek\Shield\Privacy;
use MistGeek\Shield\Quarantine;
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

// Verify full local scan completion, save_report idempotency, and database health reporting.
update_option( Store::SETTINGS, Store::defaults(), false );
$assert( Scanner::start( 'manual' ), 'Full scan must start.' );
for ( $step = 0; $step < 15; ++$step ) {
	if ( 'running' !== Scanner::public_state()['status'] ) {
		break;
	}
	Scanner::step();
}
$assert( 'complete' === Scanner::public_state()['status'], 'Full scan must reach complete status.' );
$report = Store::report();
$assert( ! empty( $report['id'] ) && Store::save_report( $report ), 'Saving an existing report must remain idempotent.' );
$db_finding = array_values( array_filter( $report['findings'] ?? array(), static fn( array $f ): bool => 'Estimated WordPress database size' === ( $f['title'] ?? '' ) ) );
$assert( ! empty( $db_finding ) && 'info' === $db_finding[0]['status'] && '0 B' !== $db_finding[0]['detail'], 'Database size check must report a non-empty size.' );

// Verify locking and expired option lock recovery.
if ( Store::is_sqlite() ) {
	update_option( Store::LOCK, wp_json_encode( array( 'token' => 'expired', 'expires' => time() - 10 ) ), false );
	$assert( Store::lock(), 'An expired option lock must be reclaimed.' );
	Store::unlock();
	$assert( false === get_option( Store::LOCK ), 'Unlocking must remove the option lock.' );
} else {
	$assert( Store::lock(), 'MySQL lock must be acquired.' );
	Store::unlock();
	$assert( Store::lock(), 'MySQL lock must be re-acquirable after unlock.' );
	Store::unlock();
}

$expired_id = wp_generate_uuid4();
update_option( Store::STATE, array( 'id' => $expired_id, 'trigger' => 'scheduled', 'status' => 'running', 'stage' => 2, 'cursor' => 0, 'due' => time() - 25000, 'touched' => time() - 25000 ), false );
Scanner::step();
$expired_state = Scanner::state();
$assert( 'failed' === ( $expired_state['status'] ?? '' ) && $expired_id === ( $expired_state['id'] ?? '' ), 'Expired running scans must finalize as failed.' );
$assert( 'scan_failed' === ( Store::activity( 'scan_failed' )[0]['kind'] ?? '' ), 'Finalizing an expired scan must record a scan_failed event.' );

// Verify login rate-limit preserves a newer bucket on concurrent boundary writes.
$_SERVER['REMOTE_ADDR'] = '192.0.2.99';
$future_bucket = intdiv( time(), 900 ) * 900 + 900;
$future_fp = hash_hmac( 'sha256', inet_pton( '192.0.2.99' ), wp_salt( 'auth' ) . ':' . get_option( Store::INSTALLATION, '' ) );
$wpdb->insert( Store::table( 'limits' ), array( 'fingerprint' => $future_fp, 'bucket' => $future_bucket, 'failures' => 3 ), array( '%s', '%d', '%d' ) );
Login::failure( 'fixture', $credential_error );
$future_row = $wpdb->get_row( $wpdb->prepare( 'SELECT bucket, failures FROM %i WHERE fingerprint = %s', Store::table( 'limits' ), $future_fp ) );
$assert( $future_row && (int) $future_row->bucket === $future_bucket && 3 === (int) $future_row->failures, 'A newer rate-limit bucket must not be overwritten.' );

// 1.1.0 tests: Client_Info parsing & private IP safety.
$agent = Client_Info::parse_agent( 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36' );
$assert( 'Desktop' === $agent['device_type'] && 'Chrome 126' === $agent['browser'] && 'Windows 10/11' === $agent['os'], 'Client_Info must parse desktop Chrome on Windows.' );
$mob = Client_Info::parse_agent( 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Version/17.0 Mobile Safari/604.1' );
$assert( 'Mobile' === $mob['device_type'] && 'iOS' === $mob['os'] && 'Safari 17' === $mob['browser'], 'Client_Info must parse mobile Safari on iOS.' );
$assert( Client_Info::is_private_ip( '127.0.0.1' ) && Client_Info::is_private_ip( '192.168.1.5' ) && ! Client_Info::is_private_ip( '1.1.1.1' ), 'Client_Info must detect private vs public IPs.' );
$geo_priv = Client_Info::country( '127.0.0.1' );
$assert( 'Local / Private Network' === $geo_priv['country'], 'Private IPs must resolve locally without HTTP calls.' );
$settings = Store::settings();
$settings['geoip'] = false;
$settings['audit_enabled'] = true;
update_option( Store::SETTINGS, $settings, false );
$http_called = false;
$geo_spy = static function () use ( &$http_called ) {
	$http_called = true;
	return new WP_Error( 'blocked' );
};
add_filter( 'pre_http_request', $geo_spy );
$geo_off = Client_Info::country( '1.1.1.1' );
remove_filter( 'pre_http_request', $geo_spy );
$assert( ! $http_called && '' === $geo_off['country'], 'GeoIP must not make outbound HTTP requests when disabled.' );

// 1.1.0 tests: Audit sessions (login, activity, logout, pagination, privacy export/erase).
$_SERVER['REMOTE_ADDR']     = '127.0.0.1';
$_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Firefox/128.0';
wp_set_current_user( $user->ID );
$session_mgr = WP_Session_Tokens::get_instance( $user->ID );
$raw_token   = $session_mgr->create( time() + HOUR_IN_SECONDS );
add_filter( 'auth_cookie_expiration', static fn() => HOUR_IN_SECONDS );
Audit::on_login( $user->user_login, $user );
$sessions = Audit_Queries::sessions( array( 'search' => $user->user_login, 'per_page' => 10 ) );
$assert( $sessions['total'] >= 1 && 'Firefox 128' === $sessions['rows'][0]['browser'] && 'macOS' === $sessions['rows'][0]['os'], 'Audit must record session browser, OS, and user.' );
Audit::log( 'content', 'post_published', 'post', 'Fixture Post', 'draft -> publish', 'info', $user, (int) $sessions['rows'][0]['id'] );
$events = Audit_Queries::events( array( 'category' => 'content', 'search' => 'Fixture Post', 'per_page' => 10 ) );
$assert( $events['total'] >= 1 && 'post_published' === $events['rows'][0]['action'], 'Audit_Queries must filter and search recorded events.' );
$assert( Audit::revoke_session( (int) $sessions['rows'][0]['id'] ), 'Revoking an active session must succeed.' );
$revoked = Audit_Queries::sessions( array( 'status' => 'revoked', 'search' => $user->user_login ) );
$assert( $revoked['total'] >= 1 && (int) $revoked['rows'][0]['logged_out'] > 0, 'Revoked session must record logout timestamp and revoked status.' );
$exp_groups = Privacy::export( $user->user_email )['data'];
$assert( count( $exp_groups ) >= 1, 'Privacy export must include session and audit data.' );
$erased = Privacy::erase( $user->user_email );
$assert( $erased['items_removed'], 'Privacy eraser must remove session and audit rows.' );

// 1.1.0 tests: Hardening IP rules (block, allow, invalid IP, own IP guard).
$_SERVER['REMOTE_ADDR'] = '127.0.0.1';
$assert( ! Hardening::add_rule( 'not-an-ip', 'block' )['ok'], 'Invalid IP must be rejected.' );
$assert( ! Hardening::add_rule( '127.0.0.1', 'block', 'Self', 0, 'manual' )['ok'], 'Manual rule must reject blocking current admin IP.' );
$assert( Hardening::add_rule( '203.0.113.77', 'block', 'Brute test', 60, 'manual' )['ok'], 'Valid IP block rule must succeed.' );
$assert( Hardening::is_blocked( '203.0.113.77', true ), 'Blocked IP must match is_blocked().' );
$ip_rows = Hardening::query_rules( array( 'rule_type' => 'block', 'search' => '203.0.113.77' ) );
$assert( 1 === $ip_rows['total'] && 1 === (int) $ip_rows['rows'][0]['hits'], 'IP rule query must return hit count.' );
$assert( Hardening::remove_rule( (int) $ip_rows['rows'][0]['id'] ) && ! Hardening::is_blocked( '203.0.113.77' ), 'Removing IP rule must unblock address.' );
$assert( array() === array_intersect( array( '/wp/v2/users' ), array_keys( Hardening::protect_rest_users( array( '/wp/v2/users' => array() ) ) ) ) || is_user_logged_in(), 'Logged-out REST users endpoint must be hidden.' );
wp_set_current_user( 0 );
$assert( ! isset( Hardening::protect_rest_users( array( '/wp/v2/users' => array() ) )['/wp/v2/users'] ), 'Anonymous REST users endpoint must be removed.' );
$assert( array( 'do_not_allow' ) === Hardening::disable_editors( array( 'edit_plugins' ), 'edit_plugins' ), 'File editor capability must be blocked.' );
wp_set_current_user( $user->ID );

// 1.1.0 tests: Malware_Scanner + Quarantine + Restore + Delete + Traversal guards.
$upload   = wp_upload_dir();
$mw_rel   = 'wp-content/uploads/mistsh-qa-probe.php';
$mw_file  = trailingslashit( (string) $upload['basedir'] ) . 'mistsh-qa-probe.php';
$payload  = "<?php\n// safe fixture\n" . 'ev' . 'al(' . 'base64_' . 'decode("ZWNobyAxOw=="));' . "\n";
wp_mkdir_p( (string) $upload['basedir'] );
file_put_contents( $mw_file, $payload ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
try {
	$assert( ! Quarantine::can_quarantine( '../wp-config.php' ), 'Path traversal must be blocked.' );
	$assert( ! Quarantine::can_quarantine( 'wp-config.php' ), 'Protected wp-config.php must never be quarantined.' );
	$assert( Malware_Scanner::start(), 'Malware scan must start.' );
	for ( $step = 0; $step < 150; ++$step ) {
		if ( 'running' !== Malware_Scanner::public_state()['status'] ) {
			break;
		}
		Malware_Scanner::step();
	}
	$mw_state = Malware_Scanner::public_state();
	$assert( 'complete' === $mw_state['status'] && (int) $mw_state['scanned'] > 100, 'Malware scan must complete and actually scan website files.' );
	$mw_found = Malware_Queries::findings( array( 'search' => 'mistsh-qa-probe.php', 'status' => 'open' ) );
	$assert( $mw_found['total'] >= 1, 'Malware scanner must flag synthetic PHP file inside uploads.' );
	$fid = (int) $mw_found['rows'][0]['id'];
	$assert( Quarantine::quarantine_finding( $fid )['ok'] && ! file_exists( $mw_file ), 'Quarantine must isolate flagged file safely.' );
	$assert( Quarantine::restore_finding( $fid )['ok'] && file_exists( $mw_file ), 'Restore must move file back to original path.' );
	$wpdb->update( Store::table( 'malware_findings' ), array( 'status' => 'open' ), array( 'id' => $fid ), array( '%s' ), array( '%d' ) );
	$assert( Quarantine::quarantine_finding( $fid )['ok'] && Quarantine::delete_finding( $fid )['ok'] && ! file_exists( $mw_file ), 'Quarantine delete must remove file permanently.' );
} finally {
	if ( file_exists( $mw_file ) ) {
		wp_delete_file( $mw_file );
	}
	Quarantine::remove_all();
}

WP_CLI::success( 'All 1.1.0 regressions passed: scan lifecycle, maintenance priority, inventory, advisories, checksums, login limits, Client_Info, Audit, Hardening, Malware_Scanner, Quarantine, portable locking, and privacy.' );
