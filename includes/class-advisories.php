<?php
/**
 * Site-local advisory matching, budgeting, and report aggregation.
 *
 * @package MistGeekShield
 */

namespace MistGeek\Shield;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Advisories {
	public const NEXT_REQUEST   = 'mistsh_nvd_next_request';
	public const LAST_PACKAGE   = 'mistsh_nvd_last_package';
	private const REQUEST_LIMIT = 20;

	public static function prepare( array &$job ): void {
		$job['advisory_packages'] = array_merge(
			array(
				array(
					'type'    => 'core',
					'slug'    => Nvd_Provider::WORDPRESS_CPE,
					'name'    => 'WordPress',
					'version' => get_bloginfo( 'version' ),
				),
			),
			array_values( array_filter( $job['inventory'], static fn( array $item ): bool => '' !== $item['slug'] && '' !== $item['version'] ) )
		);
		$job['advisory_stats']    = array(
			'checked'      => 0,
			'requests'     => 0,
			'matches'      => array(),
			'rate_limited' => false,
			'offset'       => Inventory::lookup_offset( $job['advisory_packages'], (string) get_option( self::LAST_PACKAGE, '' ) ),
		);
	}

	/** Return the delay before the next item, or null when this stage is complete. */
	public static function batch( array &$job, Advisory_Provider $provider ): ?int {
		$stats = &$job['advisory_stats'];
		$cache = (array) get_option( Store::ADVISORY_CACHE, array() );
		$cache = array_filter( $cache, static fn( array $entry ): bool => $entry['expiry'] > time() );
		$total = count( $job['advisory_packages'] );
		$until = (int) get_option( self::NEXT_REQUEST, 0 );

		while ( $job['cursor'] < $total ) {
			$item        = $job['advisory_packages'][ ( $job['cursor'] + ( $stats['offset'] ?? 0 ) ) % $total ];
			$package_key = Inventory::lookup_key( $item );
			$key         = hash( 'sha256', '2:' . $package_key . ':' . $item['version'] );
			if ( isset( $cache[ $key ] ) ) {
				self::record( $stats, $item, $cache[ $key ]['result'] );
				++$job['cursor'];
				continue;
			}
			if ( $stats['rate_limited'] || $stats['requests'] >= self::REQUEST_LIMIT ) {
				++$job['cursor'];
				continue;
			}
			if ( $until > time() ) {
				return $until - time();
			}
			update_option( self::NEXT_REQUEST, time() + 7, false );
			update_option( self::LAST_PACKAGE, $package_key, false );
			$result = $provider->lookup( $item );
			++$stats['requests'];
			++$job['cursor'];
			self::record( $stats, $item, $result );
			if ( $result['complete'] ) {
				$cache[ $key ] = array(
					'expiry' => time() + DAY_IN_SECONDS,
					'result' => $result,
				);
				update_option( Store::ADVISORY_CACHE, array_slice( $cache, -200, null, true ), false );
			}
			if ( $result['retry'] ) {
				$stats['rate_limited'] = true;
				update_option( self::NEXT_REQUEST, time() + $result['retry'], false );
			}
			return 1;
		}
		self::summarize( $job );
		return null;
	}

	private static function record( array &$stats, array $package, array $result ): void {
		$stats['checked'] += (int) $result['complete'];
		foreach ( $result['matches'] as $match ) {
			$severity                               = $match['severity'];
			$stats['matches'][ $severity ]['count'] = ( $stats['matches'][ $severity ]['count'] ?? 0 ) + 1;
			if ( count( $stats['matches'][ $severity ]['items'] ?? array() ) < 25 ) {
				$stats['matches'][ $severity ]['items'][] = array(
					'label' => $package['name'] . ' ' . $package['version'] . ' · ' . $match['id'],
					'cve'   => $match['id'],
				);
			}
		}
	}

	private static function summarize( array &$job ): void {
		$stats = $job['advisory_stats'];
		$total = count( $job['inventory'] ) + 1;
		foreach ( $stats['matches'] as $severity => $data ) {
			$job['findings'][] = Reports::finding(
				'security',
				$severity,
				__( 'Published vulnerability advisories matched', 'mistgeek-shield' ),
				/* translators: %s: number of advisory matches. */
				sprintf( _n( '%s advisory matched the installed version. Showing up to 25.', '%s advisories matched installed versions. Showing up to 25.', $data['count'], 'mistgeek-shield' ), number_format_i18n( $data['count'] ) ),
				__( 'Read the advisory and confirm the affected package, version, and configuration. Back up the site before updating to a vendor-supported release.', 'mistgeek-shield' ),
				$data['items'],
				'updates'
			);
		}
		$job['findings'][] = Reports::finding(
			'security',
			$stats['checked'] < $total ? 'skipped' : 'info',
			__( 'Vulnerability lookup coverage', 'mistgeek-shield' ),
			/* translators: 1: number of completed lookups, 2: number of installed packages including WordPress core. */
			sprintf( __( 'Completed NVD lookups for %1$s of %2$s installed components. Matching depends on NVD product and version records.', 'mistgeek-shield' ), number_format_i18n( $stats['checked'] ), number_format_i18n( $total ) ),
			$stats['rate_limited'] ? __( 'NVD limited this scan’s requests. Try again later.', 'mistgeek-shield' ) : __( 'For components with missing or incomplete coverage, check their vendors’ advisories.', 'mistgeek-shield' )
		);
	}
}
