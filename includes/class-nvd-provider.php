<?php
/**
 * National Vulnerability Database (NVD) advisory lookup.
 *
 * @package MistGeekShield
 */

namespace MistGeek\Shield;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Nvd_Provider implements Advisory_Provider {
	// The NVD CPE vendor, product and target software token is case-sensitive.
	// phpcs:ignore WordPress.WP.CapitalPDangit.MisspelledInText
	public const WORDPRESS_CPE = 'wordpress';

	public function lookup( array $package ): array {
		$product = $package['slug'];
		$version = $package['version'];
		$core    = 'core' === $package['type'];
		$vendor  = $core ? self::WORDPRESS_CPE : '*';
		$result  = array(
			'matches'  => array(),
			'complete' => false,
			'retry'    => 0,
		);
		if ( ! preg_match( '/\A[a-z0-9-]{1,100}\z/', $product ) || ! preg_match( '/\A[0-9][A-Za-z0-9._-]{0,39}\z/', $version ) ) {
			return $result;
		}
		$url      = add_query_arg(
			array(
				'virtualMatchString' => rawurlencode( "cpe:2.3:a:$vendor:$product:$version:*:*:*:*:*:*:*" ),
				'resultsPerPage'     => 50,
			),
			'https://services.nvd.nist.gov/rest/json/cves/2.0'
		);
		$response = wp_safe_remote_get(
			$url,
			array(
				'timeout'             => 8,
				'redirection'         => 0,
				'limit_response_size' => MB_IN_BYTES,
				'user-agent'          => 'MistGeekShield/' . MISTSH_VERSION,
			)
		);
		$status   = (int) wp_remote_retrieve_response_code( $response );
		if ( in_array( $status, array( 403, 429 ), true ) ) {
			$result['retry'] = MINUTE_IN_SECONDS;
			return $result;
		}
		if ( is_wp_error( $response ) || 200 !== $status ) {
			return $result;
		}
		$data = json_decode( wp_remote_retrieve_body( $response ), true );
		if ( ! is_int( $data['totalResults'] ?? null ) || 0 !== ( $data['startIndex'] ?? null ) || ! is_array( $data['vulnerabilities'] ?? null ) ) {
			return $result;
		}
		$result['complete'] = count( $data['vulnerabilities'] ) === $data['totalResults'];
		foreach ( $data['vulnerabilities'] as $entry ) {
			$cve = $entry['cve'] ?? array();
			$id  = $cve['id'] ?? '';
			if ( ! is_string( $id ) || ! preg_match( '/\ACVE-[0-9]{4}-[0-9]{4,12}\z/', $id ) ) {
				$result['complete'] = false;
				continue;
			}
			if ( 'Rejected' === ( $cve['vulnStatus'] ?? '' ) ) {
				continue;
			}
			$applies = self::matches( $cve, $package );
			if ( null === $applies ) {
				$result['complete'] = false;
			} elseif ( $applies ) {
				$result['matches'][ $id ] = array(
					'id'       => $id,
					'severity' => self::severity( $cve ),
				);
			}
		}
		return $result;
	}

	/** A null result means the applicability data is unavailable or requires context outside this scan. */
	private static function matches( array $cve, array $package ): ?bool {
		$configs = $cve['configurations'] ?? array();
		if ( ! is_array( $configs ) || ! $configs ) {
			return null;
		}
		$types     = self::referenced_types( $cve, $package['slug'] );
		$uncertain = false;
		foreach ( $configs as $config ) {
			$nodes = $config['nodes'] ?? null;
			if ( ! is_array( $nodes ) || ! $nodes || 'OR' !== ( $config['operator'] ?? 'OR' ) || ! empty( $config['negate'] ) ) {
				$uncertain = true;
				continue;
			}
			foreach ( $nodes as $node ) {
				$criteria = $node['cpeMatch'] ?? null;
				if ( ! is_array( $criteria ) || ! $criteria || 'OR' !== ( $node['operator'] ?? '' ) || ! empty( $node['negate'] ) ) {
					$uncertain = true;
					continue;
				}
				foreach ( $criteria as $criterion ) {
					if ( ! is_bool( $criterion['vulnerable'] ?? null ) ) {
						$uncertain = true;
						continue;
					}
					if ( ! $criterion['vulnerable'] ) {
						continue;
					}
					$applies = self::applies( $criterion, $package, $types );
					if ( true === $applies ) {
						return true;
					}
					$uncertain = $uncertain || null === $applies;
				}
			}
		}
		return $uncertain ? null : false;
	}

	private static function applies( array $criterion, array $package, array $types ): ?bool {
		if ( ! is_string( $criterion['criteria'] ?? null ) ) {
			return null;
		}
		$cpe     = explode( ':', $criterion['criteria'] );
		$version = $package['version'];
		if ( 13 !== count( $cpe ) || 'cpe' !== $cpe[0] || '2.3' !== $cpe[1] ) {
			return null;
		}
		if ( 'a' !== $cpe[2] || $package['slug'] !== $cpe[4] ) {
			return false;
		}
		if ( '*' !== $cpe[5] && 0 !== version_compare( $version, $cpe[5] ) ) {
			return false;
		}
		if ( 'core' === $package['type'] ) {
			if ( self::WORDPRESS_CPE !== $cpe[3] ) {
				return false;
			}
		} else {
			if ( $types && ! isset( $types[ $package['type'] ] ) ) {
				return false;
			}
			if ( self::WORDPRESS_CPE !== $cpe[10] && ( '*' !== $cpe[10] || ! isset( $types[ $package['type'] ] ) ) ) {
				return null;
			}
		}
		$limits = array(
			'versionStartIncluding' => '>=',
			'versionStartExcluding' => '>',
			'versionEndIncluding'   => '<=',
			'versionEndExcluding'   => '<',
		);
		foreach ( $limits as $bound => $operator ) {
			if ( ! array_key_exists( $bound, $criterion ) ) {
				continue;
			}
			if ( ! is_string( $criterion[ $bound ] ) || '' === $criterion[ $bound ] ) {
				return null;
			}
			if ( ! version_compare( $version, $criterion[ $bound ], $operator ) ) {
				return false;
			}
		}
		foreach ( array( 6, 7, 8, 11, 12 ) as $index ) {
			if ( ! in_array( $cpe[ $index ], array( '*', '-' ), true ) ) {
				return null;
			}
		}
		if ( ! in_array( $cpe[9], array( '*', '-', 'free' ), true ) ) {
			return null;
		}
		return true;
	}

	private static function referenced_types( array $cve, string $slug ): array {
		$types = array();
		foreach ( (array) ( $cve['references'] ?? array() ) as $reference ) {
			$url = $reference['url'] ?? '';
			if ( ! is_string( $url ) || 'wordpress.org' !== wp_parse_url( $url, PHP_URL_HOST ) ) {
				continue;
			}
			$path = rtrim( (string) wp_parse_url( $url, PHP_URL_PATH ), '/' );
			if ( '/plugins/' . $slug === $path ) {
				$types['plugin'] = true;
			} elseif ( '/themes/' . $slug === $path ) {
				$types['theme'] = true;
			}
		}
		return $types;
	}

	private static function severity( array $cve ): string {
		foreach ( array( 'cvssMetricV40', 'cvssMetricV31', 'cvssMetricV30' ) as $key ) {
			$metrics = (array) ( $cve['metrics'][ $key ] ?? array() );
			foreach ( $metrics as $metric ) {
				$value    = $metric['cvssData']['baseSeverity'] ?? '';
				$severity = is_string( $value ) ? strtolower( $value ) : '';
				if ( in_array( $severity, array( 'critical', 'high', 'medium', 'low' ), true ) ) {
					return $severity;
				}
			}
		}
		return 'info';
	}
}
