<?php
/**
 * Bounded local persistence for scan reports and security activity.
 *
 * @package MistGeekShield
 */

namespace MistGeek\Shield;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// Custom tables provide indexed log queries, atomic counters and isolated scan jobs.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
final class Store {
	public const SCHEMA          = 'mistsh_schema';
	public const SETTINGS        = 'mistsh_settings';
	public const INSTALLATION    = 'mistsh_installation';
	public const LAST_LOGIN      = 'mistsh_last_login';
	public const STATE           = 'mistsh_scan_state';
	public const INTEGRITY_CACHE = 'mistsh_core_checksums';
	public const ADVISORY_CACHE  = 'mistsh_advisory_cache';
	public const TABLES          = array( 'reports', 'activity', 'limits' );

	public static function table( string $suffix ): string {
		global $wpdb;
		return $wpdb->prefix . 'mistsh_' . $suffix;
	}

	public static function install(): bool {
		if ( self::ready() ) {
			return true;
		}
		$legacy = Legacy_Storage::owns_storage();
		// Serialize migration with any scan worker that is still running the previous release.
		$lock = $legacy ? Legacy_Storage::lock_name() : self::lock_name();
		if ( ! self::acquire( $lock ) ) {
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
			self::release( $lock );
		}
	}

	public static function ready(): bool {
		return MISTSH_VERSION === get_option( self::SCHEMA );
	}

	public static function table_exists( string $table ): bool {
		global $wpdb;
		return $table === $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) );
	}

	private static function create_tables(): bool {
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		$charset  = $wpdb->get_charset_collate();
		$reports  = self::table( 'reports' );
		$activity = self::table( 'activity' );
		$limits   = self::table( 'limits' );

		// Table names come from the WordPress prefix and a fixed suffix. dbDelta requires a CREATE TABLE string.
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
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared

		foreach ( array( $reports, $activity, $limits ) as $table ) {
			if ( ! self::table_exists( $table ) ) {
				return false;
			}
		}

		return true;
	}

	public static function defaults(): array {
		return array(
			'daily'      => true,
			'checksums'  => false,
			'directory'  => false,
			'advisories' => false,
			'login'      => false,
		);
	}

	public static function settings(): array {
		return wp_parse_args( (array) get_option( self::SETTINGS, array() ), self::defaults() );
	}

	/** MySQL releases the lock if the worker connection closes. */
	public static function lock(): bool {
		return self::acquire( self::lock_name() );
	}

	public static function unlock(): void {
		self::release( self::lock_name() );
	}

	private static function acquire( string $name ): bool {
		global $wpdb;
		return '1' === (string) $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK(%s, 0)', $name ) );
	}

	private static function release( string $name ): void {
		global $wpdb;
		$wpdb->get_var( $wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', $name ) );
	}

	private static function lock_name(): string {
		return 'mistsh_' . md5( DB_NAME . ':' . self::table( 'reports' ) );
	}

	public static function save_report( array $report ): bool {
		global $wpdb;
		$payload = wp_json_encode( $report, JSON_INVALID_UTF8_SUBSTITUTE );
		if ( false === $payload ) {
			return false;
		}

		return false !== $wpdb->query(
			$wpdb->prepare(
				'INSERT INTO %i (run_id, finished, score, payload) VALUES (%s, %d, %d, %s) ON DUPLICATE KEY UPDATE run_id = run_id',
				self::table( 'reports' ),
				$report['id'],
				$report['finished'],
				$report['score'],
				$payload
			)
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
		$last_report = $wpdb->get_var( $wpdb->prepare( 'SELECT id FROM %i ORDER BY id DESC LIMIT 1 OFFSET 19', self::table( 'reports' ) ) );
		if ( $last_report ) {
			$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE id < %d', self::table( 'reports' ), $last_report ) );
		}
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE occurred < %d', self::table( 'activity' ), time() - 30 * DAY_IN_SECONDS ) );
		$last_event = $wpdb->get_var( $wpdb->prepare( 'SELECT id FROM %i ORDER BY id DESC LIMIT 1 OFFSET 9999', self::table( 'activity' ) ) );
		if ( $last_event ) {
			$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE id < %d', self::table( 'activity' ), $last_event ) );
		}
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE bucket < %d', self::table( 'limits' ), time() - HOUR_IN_SECONDS ) );
	}
}
