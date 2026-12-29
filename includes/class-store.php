<?php
/**
 * Bounded local persistence for scan reports, sessions, audit logs, malware, and IP rules.
 *
 * @package MistGeekShield
 */

namespace MistGeek\Shield;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// Custom tables provide indexed queries, atomic counters, and isolated scan jobs.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
final class Store {
	public const SCHEMA          = 'mistsh_schema';
	public const SETTINGS        = 'mistsh_settings';
	public const INSTALLATION    = 'mistsh_installation';
	public const LAST_LOGIN      = 'mistsh_last_login';
	public const STATE           = 'mistsh_scan_state';
	public const INTEGRITY_CACHE = 'mistsh_core_checksums';
	public const ADVISORY_CACHE  = 'mistsh_advisory_cache';
	public const LOCK            = Lock::SCAN;
	public const LOGIN_LOCK      = Lock::LOGIN;
	public const LEGACY_LOCK     = Lock::LEGACY;
	public const MALWARE_LOCK    = Lock::MALWARE;
	public const TABLES          = array( 'reports', 'activity', 'limits', 'sessions', 'audit', 'malware_findings', 'ip_rules' );

	public static function table( string $suffix ): string {
		global $wpdb;
		return $wpdb->prefix . 'mistsh_' . $suffix;
	}

	public static function is_sqlite(): bool {
		global $wpdb;
		return ( defined( 'DB_ENGINE' ) && 'sqlite' === DB_ENGINE )
			|| ( defined( 'DATABASE_TYPE' ) && 'sqlite' === DATABASE_TYPE )
			|| ! ( $wpdb->is_mysql ?? true );
	}

	public static function install(): bool {
		if ( self::ready() ) {
			return true;
		}
		$legacy = Legacy_Storage::owns_storage();
		$lock   = $legacy ? Legacy_Storage::lock_name() : Lock::name();
		if ( ! Lock::acquire( $lock ) ) {
			return self::ready();
		}
		try {
			if ( self::ready() ) {
				return true;
			}
			if ( ( $legacy && ! Legacy_Storage::migrate() ) || ! self::create_tables() ) {
				return false;
			}
			add_option( self::INSTALLATION, wp_generate_uuid4(), '', false );
			add_option( self::SETTINGS, self::defaults(), '', false );
			if ( ! wp_is_uuid( get_option( self::INSTALLATION, '' ), 4 ) || ! is_array( get_option( self::SETTINGS ) ) ) {
				return false;
			}
			if ( $legacy ) {
				Legacy_Storage::clear_options_and_events();
			}
			return update_option( self::SCHEMA, MISTSH_VERSION, true ) || self::ready();
		} finally {
			Lock::release( $lock );
		}
	}

	public static function ready(): bool {
		return MISTSH_VERSION === get_option( self::SCHEMA );
	}

	public static function table_exists( string $table ): bool {
		global $wpdb;
		return $table === $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) );
	}

	public static function create_tables(): bool {
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		$charset  = $wpdb->get_charset_collate();
		$reports  = self::table( 'reports' );
		$activity = self::table( 'activity' );
		$limits   = self::table( 'limits' );
		$sessions = self::table( 'sessions' );
		$audit    = self::table( 'audit' );
		$malware  = self::table( 'malware_findings' );
		$ip_rules = self::table( 'ip_rules' );

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		dbDelta(
			"CREATE TABLE $reports (
				id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
				run_id char(36) NOT NULL,
				finished bigint(20) unsigned NOT NULL,
				score smallint(5) unsigned NOT NULL,
				payload longtext NOT NULL,
				PRIMARY KEY  (id),
				UNIQUE KEY run_id (run_id)
			) $charset;"
		);
		dbDelta(
			"CREATE TABLE $activity (
				id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
				occurred bigint(20) unsigned NOT NULL,
				kind varchar(40) NOT NULL,
				PRIMARY KEY  (id),
				KEY occurred (occurred),
				KEY kind (kind)
			) $charset;"
		);
		dbDelta(
			"CREATE TABLE $limits (
				fingerprint char(64) NOT NULL,
				bucket bigint(20) unsigned NOT NULL,
				failures smallint(5) unsigned NOT NULL,
				PRIMARY KEY  (fingerprint),
				KEY bucket (bucket)
			) $charset;"
		);
		dbDelta(
			"CREATE TABLE $sessions (
				id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
				session_key char(64) NOT NULL,
				user_id bigint(20) unsigned NOT NULL,
				username varchar(60) NOT NULL,
				ip_address varchar(45) NOT NULL DEFAULT '',
				country varchar(80) NOT NULL DEFAULT '',
				country_code char(2) NOT NULL DEFAULT '',
				device_type varchar(20) NOT NULL DEFAULT 'Desktop',
				browser varchar(60) NOT NULL DEFAULT '',
				os varchar(60) NOT NULL DEFAULT '',
				user_agent varchar(255) NOT NULL DEFAULT '',
				logged_in bigint(20) unsigned NOT NULL,
				last_seen bigint(20) unsigned NOT NULL,
				logged_out bigint(20) unsigned NOT NULL DEFAULT 0,
				status varchar(20) NOT NULL DEFAULT 'active',
				PRIMARY KEY  (id),
				UNIQUE KEY session_key (session_key),
				KEY user_id (user_id),
				KEY logged_in (logged_in),
				KEY status (status)
			) $charset;"
		);
		dbDelta(
			"CREATE TABLE $audit (
				id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
				session_id bigint(20) unsigned NOT NULL DEFAULT 0,
				user_id bigint(20) unsigned NOT NULL DEFAULT 0,
				username varchar(60) NOT NULL DEFAULT '',
				ip_address varchar(45) NOT NULL DEFAULT '',
				country_code char(2) NOT NULL DEFAULT '',
				device_summary varchar(100) NOT NULL DEFAULT '',
				category varchar(30) NOT NULL,
				action varchar(60) NOT NULL,
				object_type varchar(40) NOT NULL DEFAULT '',
				object_label varchar(191) NOT NULL DEFAULT '',
				detail varchar(255) NOT NULL DEFAULT '',
				severity varchar(16) NOT NULL DEFAULT 'info',
				occurred bigint(20) unsigned NOT NULL,
				PRIMARY KEY  (id),
				KEY session_id (session_id),
				KEY user_id (user_id),
				KEY category (category),
				KEY action (action),
				KEY severity (severity),
				KEY occurred (occurred)
			) $charset;"
		);
		dbDelta(
			"CREATE TABLE $malware (
				id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
				scan_id char(36) NOT NULL,
				target_type varchar(20) NOT NULL,
				target_path varchar(500) NOT NULL,
				line_number int(10) unsigned NOT NULL DEFAULT 0,
				rule_id varchar(60) NOT NULL,
				severity varchar(16) NOT NULL,
				title varchar(191) NOT NULL,
				snippet varchar(500) NOT NULL DEFAULT '',
				status varchar(20) NOT NULL DEFAULT 'open',
				quarantine_path varchar(500) NOT NULL DEFAULT '',
				file_hash char(64) NOT NULL DEFAULT '',
				detected_at bigint(20) unsigned NOT NULL,
				PRIMARY KEY  (id),
				KEY scan_id (scan_id),
				KEY target_type (target_type),
				KEY severity (severity),
				KEY status (status),
				KEY detected_at (detected_at)
			) $charset;"
		);
		dbDelta(
			"CREATE TABLE $ip_rules (
				id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
				ip_address varchar(45) NOT NULL,
				rule_type varchar(16) NOT NULL,
				reason varchar(191) NOT NULL DEFAULT '',
				source varchar(20) NOT NULL DEFAULT 'manual',
				hits int(10) unsigned NOT NULL DEFAULT 0,
				expires_at bigint(20) unsigned NOT NULL DEFAULT 0,
				created_by bigint(20) unsigned NOT NULL DEFAULT 0,
				created_at bigint(20) unsigned NOT NULL,
				PRIMARY KEY  (id),
				UNIQUE KEY ip_address (ip_address),
				KEY rule_type (rule_type),
				KEY expires_at (expires_at)
			) $charset;"
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared

		foreach ( array( $reports, $activity, $limits, $sessions, $audit, $malware, $ip_rules ) as $table ) {
			if ( ! self::table_exists( $table ) ) {
				return false;
			}
		}

		return true;
	}

	public static function defaults(): array {
		return array(
			'daily'                => true,
			'checksums'            => false,
			'directory'            => false,
			'advisories'           => false,
			'geoip'                => false,
			'audit_enabled'        => true,
			'login'                => false,
			'max_login_attempts'   => 10,
			'login_window_minutes' => 15,
			'login_lockout_mins'   => 30,
			'auto_block_brute'     => false,
			'block_ip_sitewide'    => false,
			'disable_xmlrpc'       => false,
			'block_user_enum'      => false,
			'disable_file_edit'    => false,
			'hide_wp_version'      => false,
			'security_headers'     => false,
			'malware_scan_db'      => true,
		);
	}

	public static function settings(): array {
		return wp_parse_args( (array) get_option( self::SETTINGS, array() ), self::defaults() );
	}

	public static function lock( string $scope = 'scan' ): bool {
		return Lock::acquire( Lock::name( $scope ) );
	}

	public static function unlock( string $scope = 'scan' ): void {
		Lock::release( Lock::name( $scope ) );
	}

	public static function save_report( array $report ): bool {
		global $wpdb;
		$payload = wp_json_encode( $report, JSON_INVALID_UTF8_SUBSTITUTE );
		if ( false === $payload ) {
			return false;
		}
		$table  = self::table( 'reports' );
		$exists = $wpdb->get_var( $wpdb->prepare( 'SELECT id FROM %i WHERE run_id = %s LIMIT 1', $table, $report['id'] ) );
		if ( null !== $exists ) {
			return true;
		}

		return false !== $wpdb->insert(
			$table,
			array(
				'run_id'   => $report['id'],
				'finished' => $report['finished'],
				'score'    => $report['score'],
				'payload'  => $payload,
			),
			array( '%s', '%d', '%d', '%s' )
		);
	}

	public static function history(): array {
		global $wpdb;
		return $wpdb->get_results( $wpdb->prepare( 'SELECT run_id, finished, score FROM %i ORDER BY id DESC LIMIT 20', self::table( 'reports' ) ), ARRAY_A ) ?? array();
	}

	public static function report( string $run_id = '' ): array {
		global $wpdb;
		if ( '' === $run_id ) {
			$payload = $wpdb->get_var( $wpdb->prepare( 'SELECT payload FROM %i ORDER BY id DESC LIMIT 1', self::table( 'reports' ) ) );
		} else {
			$payload = $wpdb->get_var( $wpdb->prepare( 'SELECT payload FROM %i WHERE run_id = %s', self::table( 'reports' ), $run_id ) );
		}
		return is_string( $payload ) ? (array) json_decode( $payload, true ) : array();
	}

	public static function event( string $kind ): void {
		global $wpdb;
		$wpdb->insert(
			self::table( 'activity' ),
			array(
				'kind'     => $kind,
				'occurred' => time(),
			),
			array( '%s', '%d' )
		);
	}

	public static function activity( string $kind = '' ): array {
		global $wpdb;
		if ( '' !== $kind ) {
			return $wpdb->get_results( $wpdb->prepare( 'SELECT occurred, kind FROM %i WHERE kind = %s ORDER BY id DESC LIMIT 50', self::table( 'activity' ), $kind ), ARRAY_A ) ?? array();
		}
		return $wpdb->get_results( $wpdb->prepare( 'SELECT occurred, kind FROM %i ORDER BY id DESC LIMIT 50', self::table( 'activity' ) ), ARRAY_A ) ?? array();
	}

	public static function prune(): void {
		global $wpdb;
		$now         = time();
		$last_report = $wpdb->get_var( $wpdb->prepare( 'SELECT id FROM %i ORDER BY id DESC LIMIT 1 OFFSET 19', self::table( 'reports' ) ) );
		if ( $last_report ) {
			$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE id < %d', self::table( 'reports' ), $last_report ) );
		}
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE occurred < %d', self::table( 'activity' ), $now - 30 * DAY_IN_SECONDS ) );
		$last_event = $wpdb->get_var( $wpdb->prepare( 'SELECT id FROM %i ORDER BY id DESC LIMIT 1 OFFSET 9999', self::table( 'activity' ) ) );
		if ( $last_event ) {
			$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE id < %d', self::table( 'activity' ), $last_event ) );
		}
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE bucket < %d', self::table( 'limits' ), $now - DAY_IN_SECONDS ) );
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE logged_in < %d', self::table( 'sessions' ), $now - 90 * DAY_IN_SECONDS ) );
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE occurred < %d', self::table( 'audit' ), $now - 30 * DAY_IN_SECONDS ) );
		$last_audit = $wpdb->get_var( $wpdb->prepare( 'SELECT id FROM %i ORDER BY id DESC LIMIT 1 OFFSET 9999', self::table( 'audit' ) ) );
		if ( $last_audit ) {
			$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE id < %d', self::table( 'audit' ), $last_audit ) );
		}
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE expires_at > 0 AND expires_at < %d', self::table( 'ip_rules' ), $now ) );
	}
}
