<?php
/**
 * One-time migration for the storage identifiers used before version 1.0.2.
 *
 * @package MistGeekShield
 */

namespace MistGeek\Shield;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// Moving existing data and clearing old tables require direct queries.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
final class Legacy_Storage {
	private const PREFIX     = 'mgs_';
	private const LOGIN_META = '_mgs_last_login';
	private const DAILY_HOOK = 'mgs_daily_scan';
	private const STEP_HOOK  = 'mgs_scan_step';

	public static function owns_storage(): bool {
		return in_array( get_option( self::PREFIX . 'schema' ), array( '1.0.0', '1.0.1' ), true ) &&
			wp_is_uuid( get_option( self::PREFIX . 'installation', '' ), 4 );
	}

	private static function table( string $suffix ): string {
		global $wpdb;
		return $wpdb->prefix . self::PREFIX . $suffix;
	}

	public static function lock_name(): string {
		return self::PREFIX . md5( DB_NAME . ':' . self::table( 'reports' ) );
	}

	private static function option_names(): array {
		return array(
			'settings'               => Store::SETTINGS,
			'installation'           => Store::INSTALLATION,
			'scan_state'             => Store::STATE,
			'core_checksums'         => Store::INTEGRITY_CACHE,
			'advisory_cache'         => Store::ADVISORY_CACHE,
			'nvd_next_request'       => Advisories::NEXT_REQUEST,
			'nvd_last_package'       => Advisories::LAST_PACKAGE,
			'directory_cache'        => Directory_Checks::CACHE,
			'directory_last_package' => Directory_Checks::LAST_PACKAGE,
		);
	}

	public static function migrate(): bool {
		if ( ! self::move_tables() || ! self::move_login_timestamps() ) {
			return false;
		}
		$missing = new \stdClass();
		foreach ( self::option_names() as $suffix => $current ) {
			$value    = get_option( self::PREFIX . $suffix, $missing );
			$existing = get_option( $current, $missing );
			if ( $missing !== $value && $missing === $existing && ! add_option( $current, $value, '', false ) ) {
				return false;
			}
		}
		$daily = wp_next_scheduled( self::DAILY_HOOK );
		if ( $daily && ! wp_next_scheduled( Scanner::DAILY_HOOK ) ) {
			wp_schedule_event( max( time() + 1, $daily ), 'daily', Scanner::DAILY_HOOK );
		}
		return true;
	}

	private static function move_tables(): bool {
		global $wpdb;
		if ( Store::is_sqlite() ) {
			return self::copy_and_drop_tables();
		}
		$renames = array();
		foreach ( Store::TABLES as $suffix ) {
			$legacy = self::table( $suffix );
			if ( ! Store::table_exists( $legacy ) ) {
				continue;
			}
			$current = Store::table( $suffix );
			if ( Store::table_exists( $current ) ) {
				return false;
			}
			$renames[] = $wpdb->prepare( '%i TO %i', $legacy, $current );
		}
		// Every identifier is prepared above. Rename all present legacy tables in a single statement.
		// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery.SchemaChange
		return ! $renames || false !== $wpdb->query( 'RENAME TABLE ' . implode( ', ', $renames ) );
	}

	private static function copy_and_drop_tables(): bool {
		global $wpdb;
		if ( ! Store::create_tables() ) {
			return false;
		}
		foreach ( Store::TABLES as $suffix ) {
			$legacy  = self::table( $suffix );
			$current = Store::table( $suffix );
			if ( ! Store::table_exists( $legacy ) ) {
				continue;
			}
			if ( (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', $current ) ) > 0 ) {
				return false;
			}
			$copied = $wpdb->query( $wpdb->prepare( 'INSERT INTO %i SELECT * FROM %i', $current, $legacy ) );
			if ( false === $copied ) {
				return false;
			}
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.SchemaChange
			if ( false === $wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $legacy ) ) ) {
				return false;
			}
		}
		return true;
	}

	private static function move_login_timestamps(): bool {
		global $wpdb;
		$after_user = 0;
		do {
			$users = $wpdb->get_col( $wpdb->prepare( 'SELECT DISTINCT user_id FROM %i WHERE meta_key = %s AND user_id > %d ORDER BY user_id LIMIT 100', $wpdb->usermeta, self::LOGIN_META, $after_user ) );
			if ( $wpdb->last_error ) {
				return false;
			}
			$batch_size = count( $users );
			foreach ( $users as $user_id ) {
				$after_user = (int) $user_id;
				$timestamp  = get_user_meta( $after_user, self::LOGIN_META, true );
				if ( ! metadata_exists( 'user', $after_user, Store::LAST_LOGIN ) && ! add_user_meta( $after_user, Store::LAST_LOGIN, $timestamp, true ) ) {
					return false;
				}
				if ( ! delete_user_meta( $after_user, self::LOGIN_META ) ) {
					return false;
				}
			}
		} while ( 100 === $batch_size );
		return true;
	}

	public static function clear_options_and_events(): void {
		wp_clear_scheduled_hook( self::DAILY_HOOK );
		wp_clear_scheduled_hook( self::STEP_HOOK );
		foreach ( array_keys( self::option_names() ) as $suffix ) {
			delete_option( self::PREFIX . $suffix );
		}
		delete_option( self::PREFIX . 'schema' );
	}

	public static function uninstall(): void {
		global $wpdb;
		if ( ! self::owns_storage() ) {
			return;
		}
		delete_metadata( 'user', 0, self::LOGIN_META, '', true );
		foreach ( Store::TABLES as $suffix ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.SchemaChange
			$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', self::table( $suffix ) ) );
		}
		self::clear_options_and_events();
	}
}
