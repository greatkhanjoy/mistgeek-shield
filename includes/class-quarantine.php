<?php
/**
 * Safe file quarantine and restore with path-traversal guards.
 *
 * @package MistGeekShield
 */

namespace MistGeek\Shield;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
final class Quarantine {
	public static function directory(): string {
		return trailingslashit( WP_CONTENT_DIR ) . 'mistsh-quarantine';
	}

	public static function ensure_directory(): bool {
		$dir = self::directory();
		if ( ! is_dir( $dir ) && ! wp_mkdir_p( $dir ) ) {
			return false;
		}
		$htaccess = $dir . '/.htaccess';
		if ( ! file_exists( $htaccess ) ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
			@file_put_contents( $htaccess, "Order allow,deny\nDeny from all\n<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n" );
		}
		$webconfig = $dir . '/web.config';
		if ( ! file_exists( $webconfig ) ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
			@file_put_contents( $webconfig, "<configuration><system.webServer><security><authorization><remove users=\"*\"/><add accessType=\"Deny\" users=\"*\"/></authorization></security></system.webServer></configuration>\n" );
		}
		$index = $dir . '/index.php';
		if ( ! file_exists( $index ) ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
			@file_put_contents( $index, "<?php\nexit;\n" );
		}
		return is_dir( $dir ) && wp_is_writable( $dir );
	}

	public static function can_quarantine( string $relative_path ): bool {
		$normalized = ltrim( wp_normalize_path( $relative_path ), '/' );
		if ( '' === $normalized || str_contains( $normalized, '..' ) ) {
			return false;
		}
		$protected = array( 'wp-config.php', '.htaccess', 'index.php', 'wp-load.php', 'wp-settings.php', 'wp-login.php' );
		if ( in_array( strtolower( $normalized ), $protected, true ) ) {
			return false;
		}
		$full = wp_normalize_path( ABSPATH . $normalized );
		$real = realpath( $full );
		$root = trailingslashit( wp_normalize_path( (string) realpath( ABSPATH ) ) );
		if ( false === $real || ! is_file( $real ) ) {
			return false;
		}
		$real_norm = wp_normalize_path( $real );
		if ( ! str_starts_with( $real_norm, $root ) ) {
			return false;
		}
		$self_root = trailingslashit( wp_normalize_path( (string) realpath( MISTSH_PATH ) ) );
		if ( str_starts_with( $real_norm, $self_root ) ) {
			return false;
		}
		$q_root = trailingslashit( wp_normalize_path( (string) realpath( self::directory() ) ) );
		if ( '/' !== $q_root && str_starts_with( $real_norm, $q_root ) ) {
			return false;
		}
		return true;
	}

	/**
	 * @return array{ok: bool, message: string}
	 */
	public static function quarantine_finding( int $finding_id ): array {
		global $wpdb;
		$table = Store::table( 'malware_findings' );
		$row   = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM %i WHERE id = %d LIMIT 1', $table, $finding_id ), ARRAY_A );
		if ( ! $row || 'file' !== $row['target_type'] || 'open' !== $row['status'] ) {
			return array( 'ok' => false, 'message' => __( 'This finding cannot be quarantined.', 'mistgeek-shield' ) );
		}
		if ( ! self::can_quarantine( $row['target_path'] ) ) {
			return array( 'ok' => false, 'message' => __( 'Protected core or plugin files cannot be quarantined automatically.', 'mistgeek-shield' ) );
		}
		if ( ! self::ensure_directory() ) {
			return array( 'ok' => false, 'message' => __( 'Could not create the protected quarantine directory.', 'mistgeek-shield' ) );
		}
		$source = realpath( ABSPATH . ltrim( wp_normalize_path( $row['target_path'] ), '/' ) );
		if ( false === $source ) {
			return array( 'ok' => false, 'message' => __( 'The target file no longer exists.', 'mistgeek-shield' ) );
		}
		$q_name = wp_generate_uuid4() . '.quarantined';
		$dest   = self::directory() . '/' . $q_name;
		$hash   = @hash_file( 'sha256', $source ) ?: '';
		// phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename
		if ( ! @rename( $source, $dest ) ) {
			return array( 'ok' => false, 'message' => __( 'Could not move the file to quarantine. Check file permissions.', 'mistgeek-shield' ) );
		}
		$wpdb->update(
			$table,
			array(
				'status'          => 'quarantined',
				'quarantine_path' => $q_name,
				'file_hash'       => $hash,
			),
			array( 'id' => $finding_id ),
			array( '%s', '%s', '%s' ),
			array( '%d' )
		);
		// Mark sibling findings for the same exact file path as quarantined too.
		$wpdb->update(
			$table,
			array(
				'status'          => 'quarantined',
				'quarantine_path' => $q_name,
				'file_hash'       => $hash,
			),
			array(
				'target_type' => 'file',
				'target_path' => $row['target_path'],
				'status'      => 'open',
			),
			array( '%s', '%s', '%s' ),
			array( '%s', '%s', '%s' )
		);
		Audit::log( 'malware', 'file_quarantined', 'file', $row['target_path'], $row['rule_id'], 'high' );
		return array( 'ok' => true, 'message' => __( 'File moved safely to quarantine.', 'mistgeek-shield' ) );
	}

	/**
	 * @return array{ok: bool, message: string}
	 */
	public static function restore_finding( int $finding_id ): array {
		global $wpdb;
		$table = Store::table( 'malware_findings' );
		$row   = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM %i WHERE id = %d LIMIT 1', $table, $finding_id ), ARRAY_A );
		if ( ! $row || 'quarantined' !== $row['status'] || '' === $row['quarantine_path'] ) {
			return array( 'ok' => false, 'message' => __( 'No quarantined file matches this record.', 'mistgeek-shield' ) );
		}
		$q_file = self::directory() . '/' . basename( $row['quarantine_path'] );
		if ( ! is_file( $q_file ) ) {
			return array( 'ok' => false, 'message' => __( 'The quarantined file copy is missing.', 'mistgeek-shield' ) );
		}
		$rel    = ltrim( wp_normalize_path( $row['target_path'] ), '/' );
		$target = ABSPATH . $rel;
		$root   = trailingslashit( wp_normalize_path( (string) realpath( ABSPATH ) ) );
		$parent = realpath( dirname( $target ) );
		if ( false === $parent || str_contains( $rel, '..' ) || ! str_starts_with( trailingslashit( wp_normalize_path( $parent ) ), $root ) ) {
			return array( 'ok' => false, 'message' => __( 'The original directory path is invalid or missing.', 'mistgeek-shield' ) );
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename
		if ( ! @rename( $q_file, $target ) ) {
			return array( 'ok' => false, 'message' => __( 'Could not restore the file. Check directory permissions.', 'mistgeek-shield' ) );
		}
		$wpdb->update(
			$table,
			array(
				'status'          => 'restored',
				'quarantine_path' => '',
			),
			array( 'quarantine_path' => $row['quarantine_path'] ),
			array( '%s', '%s' ),
			array( '%s' )
		);
		Audit::log( 'malware', 'file_restored', 'file', $row['target_path'], __( 'Restored from quarantine', 'mistgeek-shield' ), 'medium' );
		return array( 'ok' => true, 'message' => __( 'File restored to its original location.', 'mistgeek-shield' ) );
	}

	/**
	 * @return array{ok: bool, message: string}
	 */
	public static function delete_finding( int $finding_id ): array {
		global $wpdb;
		$table = Store::table( 'malware_findings' );
		$row   = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM %i WHERE id = %d LIMIT 1', $table, $finding_id ), ARRAY_A );
		if ( ! $row || 'quarantined' !== $row['status'] || '' === $row['quarantine_path'] ) {
			return array( 'ok' => false, 'message' => __( 'Only quarantined files can be permanently deleted here.', 'mistgeek-shield' ) );
		}
		$q_file = self::directory() . '/' . basename( $row['quarantine_path'] );
		if ( is_file( $q_file ) ) {
			wp_delete_file( $q_file );
		}
		$wpdb->delete( $table, array( 'quarantine_path' => $row['quarantine_path'] ), array( '%s' ) );
		Audit::log( 'malware', 'file_deleted', 'file', $row['target_path'], __( 'Permanently deleted quarantined copy', 'mistgeek-shield' ), 'high' );
		return array( 'ok' => true, 'message' => __( 'Quarantined file deleted permanently.', 'mistgeek-shield' ) );
	}

	public static function remove_all(): void {
		$dir = self::directory();
		if ( ! is_dir( $dir ) ) {
			return;
		}
		$files = new \RecursiveIteratorIterator(
			new \RecursiveDirectoryIterator( $dir, \FilesystemIterator::SKIP_DOTS ),
			\RecursiveIteratorIterator::CHILD_FIRST
		);
		foreach ( $files as $file ) {
			if ( $file->isDir() ) {
				@rmdir( $file->getPathname() ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir
			} else {
				wp_delete_file( $file->getPathname() );
			}
		}
		@rmdir( $dir ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir
	}
}
