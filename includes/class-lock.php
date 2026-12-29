<?php
/**
 * Portable advisory locking with MySQL GET_LOCK and wp_options lease fallback.
 *
 * @package MistGeekShield
 */

namespace MistGeek\Shield;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// Atomic option leases require direct queries with suppressed duplicate-key errors.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
final class Lock {
	public const SCAN    = 'mistsh_lock';
	public const LOGIN   = 'mistsh_login_lock';
	public const LEGACY  = 'mistsh_legacy_lock';
	public const MALWARE = 'mistsh_malware_lock';

	/** @var array<string, bool> */
	private static array $mysql_locks = array();

	/** @var array<string, string> */
	private static array $option_locks = array();

	public static function acquire( string $name ): bool {
		global $wpdb;
		if ( ! Store::is_sqlite() ) {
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

	public static function release( string $name ): void {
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

	public static function name( string $scope = 'scan' ): string {
		$suffix = 'scan' === $scope ? '' : ':' . $scope;
		return 'mistsh_' . md5( DB_NAME . ':' . Store::table( 'reports' ) . $suffix );
	}

	public static function all_options(): array {
		return array( self::SCAN, self::LOGIN, self::LEGACY, self::MALWARE );
	}

	private static function option_name( string $name ): string {
		if ( Legacy_Storage::lock_name() === $name ) {
			return self::LEGACY;
		}
		if ( self::name( 'login' ) === $name ) {
			return self::LOGIN;
		}
		if ( self::name( 'malware' ) === $name ) {
			return self::MALWARE;
		}
		return self::SCAN;
	}

	private static function acquire_option_lock( string $name ): bool {
		global $wpdb;
		$option   = self::option_name( $name );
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
				$deleted = $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE option_name = %s AND option_value = %s', $wpdb->options, $option, $raw ) );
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
		$inserted = $wpdb->query( $wpdb->prepare( "INSERT INTO %i (option_name, option_value, autoload) VALUES (%s, %s, 'off')", $wpdb->options, $option, $lease ) );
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
		$option   = self::option_name( $name );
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
}
