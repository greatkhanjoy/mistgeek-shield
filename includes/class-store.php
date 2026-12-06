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
	public const LOCK            = 'mistsh_lock';
	public const LOGIN_LOCK      = 'mistsh_login_lock';
	public const LEGACY_LOCK     = 'mistsh_legacy_lock';
	public const TABLES          = array( 'reports', 'activity', 'limits' );

	/** @var array<string, bool> */
	private static array $mysql_locks = array();

	/** @var array<string, string> */
	private static array $option_locks = array();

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

	public static function create_tables(): bool {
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

	/** MySQL releases GET_LOCK on disconnect; non-MySQL engines fall back to a bounded option lease. */
	public static function lock( string $scope = 'scan' ): bool {
		return self::acquire( self::lock_name( $scope ) );
	}

	public static function unlock( string $scope = 'scan' ): void {
		self::release( self::lock_name( $scope ) );
	}

	private static function acquire( string $name ): bool {
		global $wpdb;
		if ( ! self::is_sqlite() ) {
			$suppress = $wpdb->suppress_errors( true );
			try {
				$result = $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK(%s, 0)', $name ) );
				$error  = $wpdb->last_error;
			} finally {
				$wpdb->suppress_errors( $suppress );
			}
			if ( '' === $error && ( '1' === (string) $result || '0' === (string) $result ) ) {
				if ( '1' === (string) $result ) {
					self::$mysql_locks[ $name ] = true;
					return true;
				}
				return false;
			}
		}
		return self::acquire_option_lock( $name );
	}

	private static function release( string $name ): void {
		global $wpdb;
		if ( isset( self::$mysql_locks[ $name ] ) ) {
			unset( self::$mysql_locks[ $name ] );
			$suppress = $wpdb->suppress_errors( true );
			try {
				$wpdb->get_var( $wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', $name ) );
			} finally {
				$wpdb->suppress_errors( $suppress );
			}
		}
		if ( isset( self::$option_locks[ $name ] ) ) {
			self::release_option_lock( $name );
		}
	}

	private static function acquire_option_lock( string $name ): bool {
		global $wpdb;
		$option   = self::lock_option( $name );
		$token    = wp_generate_uuid4();
		$now      = time();
		$lease    = wp_json_encode(
			array(
				'token'   => $token,
				'expires' => $now + MINUTE_IN_SECONDS,
			)
		);
		$suppress = $wpdb->suppress_errors( true );
		try {
			if ( self::insert_option_lock( $option, $lease ) ) {
				self::$option_locks[ $name ] = $token;
				return true;
			}
			$raw     = $wpdb->get_var( $wpdb->prepare( 'SELECT option_value FROM %i WHERE option_name = %s', $wpdb->options, $option ) );
			$current = is_string( $raw ) ? json_decode( $raw, true ) : null;
			if ( is_array( $current ) && (int) ( $current['expires'] ?? 0 ) >= $now ) {
				return false;
			}
			if ( is_string( $raw ) ) {
				$deleted = $wpdb->query(
					$wpdb->prepare(
						'DELETE FROM %i WHERE option_name = %s AND option_value = %s',
						$wpdb->options,
						$option,
						$raw
					)
				);
				if ( ! $deleted ) {
					return false;
				}
			}
			if ( self::insert_option_lock( $option, $lease ) ) {
				self::$option_locks[ $name ] = $token;
				return true;
			}
			return false;
		} finally {
			$wpdb->suppress_errors( $suppress );
		}
	}

	private static function insert_option_lock( string $option, string $lease ): bool {
		global $wpdb;
		$inserted = $wpdb->query(
			$wpdb->prepare(
				"INSERT INTO %i (option_name, option_value, autoload) VALUES (%s, %s, 'off')",
				$wpdb->options,
				$option,
				$lease
			)
		);
		if ( 1 !== (int) $inserted ) {
			return false;
		}
		wp_cache_delete( $option, 'options' );
		wp_cache_delete( 'notoptions', 'options' );
		return true;
	}

	private static function release_option_lock( string $name ): void {
		global $wpdb;
		$token = self::$option_locks[ $name ] ?? '';
		unset( self::$option_locks[ $name ] );
		if ( '' === $token ) {
			return;
		}
		$option   = self::lock_option( $name );
		$suppress = $wpdb->suppress_errors( true );
		try {
			$raw     = $wpdb->get_var( $wpdb->prepare( 'SELECT option_value FROM %i WHERE option_name = %s', $wpdb->options, $option ) );
			$current = is_string( $raw ) ? json_decode( $raw, true ) : null;
			if ( is_array( $current ) && ( $current['token'] ?? '' ) === $token ) {
				$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE option_name = %s AND option_value = %s', $wpdb->options, $option, $raw ) );
				wp_cache_delete( $option, 'options' );
			}
		} finally {
			$wpdb->suppress_errors( $suppress );
		}
	}

	private static function lock_option( string $name ): string {
		if ( Legacy_Storage::lock_name() === $name ) {
			return self::LEGACY_LOCK;
		}
		return self::lock_name( 'login' ) === $name ? self::LOGIN_LOCK : self::LOCK;
	}

	private static function lock_name( string $scope = 'scan' ): string {
		$suffix = 'login' === $scope ? ':login' : '';
		return 'mistsh_' . md5( DB_NAME . ':' . self::table( 'reports' ) . $suffix );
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
