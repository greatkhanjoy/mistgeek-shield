<?php
/**
 * WordPress.org catalog maintenance indicators.
 *
 * @package MistGeekShield
 */

namespace MistGeek\Shield;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Directory_Checks {
	public const CACHE        = 'mistsh_directory_cache';
	public const LAST_PACKAGE = 'mistsh_directory_last_package';

	/** Process cached packages and at most one HTTP request per step. */
	public static function batch( array &$job ): bool {
		$job['directory'] ??= array(
			'requests' => 0,
			'checked'  => 0,
			'stale'    => 0,
			'items'    => array(),
			'offset'   => Inventory::lookup_offset( $job['inventory'], (string) get_option( self::LAST_PACKAGE, '' ) ),
		);
		$stats              = &$job['directory'];
		$cache              = array_filter( (array) get_option( self::CACHE, array() ), static fn( array $row ): bool => $row['expires'] > time() );
		$total              = count( $job['inventory'] );
		while ( $job['cursor'] < $total ) {
			$item = $job['inventory'][ ( $job['cursor'] + ( $stats['offset'] ?? 0 ) ) % $total ];
			++$job['cursor'];
			if ( '' === $item['slug'] ) {
				continue;
			}
			$key = Inventory::lookup_key( $item );
			if ( isset( $cache[ $key ] ) ) {
				self::record( $stats, $item, $cache[ $key ]['updated'] );
				continue;
			}
			if ( $stats['requests'] >= 20 ) {
				continue;
			}
			++$stats['requests'];
			update_option( self::LAST_PACKAGE, $key, false );
			$updated = self::lookup( $item['type'], $item['slug'] );
			if ( $updated ) {
				self::record( $stats, $item, $updated );
				$cache[ $key ] = array(
					'updated' => $updated,
					'expires' => time() + WEEK_IN_SECONDS,
				);
				update_option( self::CACHE, array_slice( $cache, -200, null, true ), false );
			}
			return false;
		}
		self::summarize( $job, $total );
		return true;
	}

	private static function lookup( string $type, string $slug ): int {
		$section  = 'plugin' === $type ? 'plugins' : 'themes';
		$url      = add_query_arg(
			array(
				'action'  => $type . '_information',
				'request' => array( 'slug' => $slug ),
			),
			'https://api.wordpress.org/' . $section . '/info/1.2/'
		);
		$response = wp_safe_remote_get(
			$url,
			array(
				'timeout'             => 5,
				'redirection'         => 0,
				'limit_response_size' => 256 * KB_IN_BYTES,
				'user-agent'          => 'MistGeekShield/' . MISTSH_VERSION,
			)
		);
		if ( is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			return 0;
		}
		$data          = json_decode( wp_remote_retrieve_body( $response ), true );
		$returned_slug = $data['slug'] ?? '';
		if ( $slug !== $returned_slug || ! is_string( $data['last_updated'] ?? null ) || ! preg_match( '/\A\d{4}-\d{2}-\d{2}/', $data['last_updated'] ) ) {
			return 0;
		}
		$timestamp = strtotime( substr( $data['last_updated'], 0, 10 ) . ' 00:00:00 UTC' );
		return 0 < $timestamp && time() >= $timestamp ? $timestamp : 0;
	}

	private static function record( array &$stats, array $item, int $updated ): void {
		++$stats['checked'];
		if ( $updated > time() - 2 * YEAR_IN_SECONDS ) {
			return;
		}
		++$stats['stale'];
		if ( count( $stats['items'] ) < 20 ) {
			/* translators: 1: package name, 2: last update date. */
			$stats['items'][] = sprintf( __( '%1$s · Last updated %2$s', 'mistgeek-shield' ), $item['name'], wp_date( get_option( 'date_format' ), $updated ) );
		}
	}

	private static function summarize( array &$job, int $total ): void {
		$stats = $job['directory'];
		if ( $stats['stale'] ) {
			$job['findings'][] = Reports::finding(
				'updates',
				'low',
				__( 'Some packages may need a maintenance review', 'mistgeek-shield' ),
				/* translators: %s: number of packages last updated at least two years ago. */
				sprintf( _n( '%s package has not been updated on WordPress.org in at least two years.', '%s packages have not been updated on WordPress.org in at least two years.', $stats['stale'], 'mistgeek-shield' ), number_format_i18n( $stats['stale'] ) ),
				__( 'Confirm the vendor still maintains the package before keeping or replacing it.', 'mistgeek-shield' ),
				$stats['items']
			);
		}
		$job['findings'][] = Reports::finding(
			'updates',
			$stats['checked'] < $total ? 'skipped' : 'info',
			__( 'Maintenance lookup coverage', 'mistgeek-shield' ),
			/* translators: 1: checked package count, 2: installed plugin and theme count. */
			sprintf( __( 'WordPress.org returned maintenance dates for %1$s of %2$s installed plugins and themes.', 'mistgeek-shield' ), number_format_i18n( $stats['checked'] ), number_format_i18n( $total ) ),
			__( 'Check the vendor when a package has missing metadata or is distributed outside WordPress.org.', 'mistgeek-shield' )
		);
	}
}
