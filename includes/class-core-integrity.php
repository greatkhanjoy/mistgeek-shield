<?php
/**
 * Read-only comparison against official WordPress core checksums.
 *
 * @package MistGeekShield
 */

namespace MistGeek\Shield;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Core_Integrity {
	public static function start(): array {
		$key   = get_bloginfo( 'version' ) . ':' . get_locale();
		$cache = (array) get_option( Store::INTEGRITY_CACHE, array() );
		if ( ( $cache['key'] ?? '' ) === $key && ( $cache['expires'] ?? 0 ) > time() && ! empty( $cache['checksums'] ) ) {
			return $cache['checksums'];
		}
		$url      = add_query_arg(
			array(
				'version' => rawurlencode( get_bloginfo( 'version' ) ),
				'locale'  => rawurlencode( get_locale() ),
			),
			'https://api.wordpress.org/core/checksums/1.0/'
		);
		$response = wp_safe_remote_get(
			$url,
			array(
				'timeout'             => 8,
				'redirection'         => 0,
				'limit_response_size' => 2 * MB_IN_BYTES,
				'user-agent'          => 'MistGeekShield/' . MISTSH_VERSION,
			)
		);
		if ( is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			return array();
		}
		$data      = json_decode( wp_remote_retrieve_body( $response ), true );
		$checksums = is_array( $data['checksums'] ?? null ) ? $data['checksums'] : array();
		$checksums = array_filter( $checksums, array( self::class, 'in_scope' ), ARRAY_FILTER_USE_KEY );
		if ( ! isset( $checksums['wp-includes/version.php'], $checksums['wp-admin/admin.php'] ) ) {
			return array();
		}
		foreach ( $checksums as $hash ) {
			if ( ! is_string( $hash ) || 1 !== preg_match( '/\A[a-f0-9]{32}\z/', $hash ) ) {
				return array();
			}
		}
		update_option(
			Store::INTEGRITY_CACHE,
			array(
				'key'       => $key,
				'expires'   => time() + WEEK_IN_SECONDS,
				'checksums' => $checksums,
			),
			false
		);
		return $checksums;
	}

	private static function in_scope( mixed $file ): bool {
		return is_string( $file ) &&
			1 === preg_match( '~\A(?:(?:wp-admin|wp-includes)/[A-Za-z0-9_.\-/]+|(?:wp-[A-Za-z0-9-]+|index|xmlrpc)\.php|license\.txt|readme\.html)\z~D', $file ) &&
			! preg_match( '~(?:^|/)\.{1,2}(?:/|$)~', $file ) && ! str_contains( $file, '//' ) && 'wp-config.php' !== $file;
	}

	public static function check_batch( array &$job ): bool {
		$cache      = (array) get_option( Store::INTEGRITY_CACHE, array() );
		$key        = get_bloginfo( 'version' ) . ':' . get_locale();
		$cached_key = $cache['key'] ?? '';
		if ( empty( $cache['checksums'] ) || $key !== $job['core_key'] || $key !== $cached_key ) {
			$job['findings'][] = Reports::finding( 'security', 'skipped', __( 'Core files changed version during the scan', 'mistgeek-shield' ), __( 'Run a new scan to compare the current installation with its official checksums.', 'mistgeek-shield' ) );
			return true;
		}
		$checksums = $cache['checksums'];
		$root      = trailingslashit( wp_normalize_path( (string) realpath( ABSPATH ) ) );
		$deadline  = microtime( true ) + 1.5;
		foreach ( array_slice( $checksums, $job['cursor'], 250, true ) as $relative => $expected ) {
			$full = ABSPATH . $relative;
			$real = realpath( $full );
			if ( false === $real || ! is_file( $full ) ) {
				self::record( $job, 'missing', $relative );
			} elseif ( ! str_starts_with( wp_normalize_path( $real ), $root ) || ! is_readable( $full ) ) {
				self::record( $job, 'unreadable', $relative );
			} elseif ( 16 * MB_IN_BYTES < filesize( $full ) ) {
				self::record( $job, 'changed', $relative );
			} else {
				// Core files can disappear during an update. Treat a read failure as unchecked.
				// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_md5_file
				$actual = @md5_file( $full );
				if ( false === $actual ) {
					self::record( $job, 'unreadable', $relative );
				} elseif ( $expected !== $actual ) {
					self::record( $job, 'changed', $relative );
				}
			}
			++$job['cursor'];
			if ( microtime( true ) > $deadline ) {
				break;
			}
		}
		if ( $job['cursor'] < count( $checksums ) ) {
			return false;
		}
		self::extras( $job, $checksums );
		self::summarize( $job );
		return true;
	}

	private static function record( array &$job, string $kind, string $path ): void {
		$job['integrity'][ $kind ]['count'] = ( $job['integrity'][ $kind ]['count'] ?? 0 ) + 1;
		if ( count( $job['integrity'][ $kind ]['items'] ?? array() ) < 20 ) {
			$job['integrity'][ $kind ]['items'][] = $path;
		}
	}

	private static function extras( array &$job, array $checksums ): void {
		$count    = 0;
		$deadline = microtime( true ) + 2;
		foreach ( array( 'wp-admin', 'wp-includes' ) as $dir ) {
			try {
				if ( is_link( ABSPATH . $dir ) ) {
					throw new \RuntimeException();
				}
				$files = new \RecursiveIteratorIterator( new \RecursiveDirectoryIterator( ABSPATH . $dir, \FilesystemIterator::SKIP_DOTS ) );
				foreach ( $files as $file ) {
					$relative = wp_normalize_path( substr( $file->getPathname(), strlen( ABSPATH ) ) );
					if ( ! isset( $checksums[ $relative ] ) ) {
						self::record( $job, 'extra', $relative );
					}
					if ( ++$count >= 20000 || microtime( true ) > $deadline ) {
						throw new \RuntimeException();
					}
				}
			} catch ( \RuntimeException $exception ) {
				$job['findings'][] = Reports::finding( 'security', 'skipped', __( 'Unexpected core file check was incomplete', 'mistgeek-shield' ), __( 'One or more core directories were inaccessible or exceeded the scan budget.', 'mistgeek-shield' ) );
				return;
			}
		}
	}

	private static function summarize( array &$job ): void {
		$checks = array(
			'changed'    => array( 'high', __( 'Modified WordPress core files', 'mistgeek-shield' ) ),
			'missing'    => array( 'high', __( 'Missing WordPress core files', 'mistgeek-shield' ) ),
			'extra'      => array( 'medium', __( 'Unexpected files in WordPress core directories', 'mistgeek-shield' ) ),
			'unreadable' => array( 'skipped', __( 'Some core files could not be read', 'mistgeek-shield' ) ),
		);
		foreach ( $job['integrity'] as $kind => $result ) {
			$job['findings'][] = Reports::finding(
				'security',
				$checks[ $kind ][0],
				$checks[ $kind ][1],
				/* translators: %s: number of files. */
				sprintf( _n( '%s file flagged. Showing up to 20.', '%s files flagged. Showing up to 20.', $result['count'], 'mistgeek-shield' ), number_format_i18n( $result['count'] ) ),
				__( 'Ask your host to review these files and compare them with a trusted WordPress package before making changes.', 'mistgeek-shield' ),
				$result['items']
			);
		}
		if ( empty( $job['integrity']['changed'] ) && empty( $job['integrity']['missing'] ) && empty( $job['integrity']['unreadable'] ) ) {
			$job['findings'][] = Reports::finding( 'security', 'passed', __( 'WordPress files match official checksums', 'mistgeek-shield' ), __( 'Compared the expected core files for this WordPress version and locale.', 'mistgeek-shield' ) );
		}
	}
}
