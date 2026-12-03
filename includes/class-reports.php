<?php
/**
 * Finding format and score calculation.
 *
 * @package MistGeekShield
 */

namespace MistGeek\Shield;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Reports {
	private const WEIGHTS = array(
		'security'      => 35,
		'updates'       => 25,
		'configuration' => 15,
		'health'        => 15,
		'performance'   => 10,
	);
	private const PENALTY = array(
		'critical' => 35,
		'high'     => 18,
		'medium'   => 9,
		'low'      => 4,
	);

	public static function categories(): array {
		return array(
			'security'      => __( 'Security', 'mistgeek-shield' ),
			'updates'       => __( 'Updates', 'mistgeek-shield' ),
			'configuration' => __( 'Configuration', 'mistgeek-shield' ),
			'health'        => __( 'Website health', 'mistgeek-shield' ),
			'performance'   => __( 'Performance', 'mistgeek-shield' ),
		);
	}

	public static function statuses(): array {
		return array(
			'critical' => __( 'Critical', 'mistgeek-shield' ),
			'high'     => __( 'High', 'mistgeek-shield' ),
			'medium'   => __( 'Medium', 'mistgeek-shield' ),
			'low'      => __( 'Low', 'mistgeek-shield' ),
			'passed'   => __( 'Passed', 'mistgeek-shield' ),
			'info'     => __( 'Information', 'mistgeek-shield' ),
			'skipped'  => __( 'Unchecked', 'mistgeek-shield' ),
		);
	}

	public static function finding( string $category, string $status, string $title, string $detail, string $recommendation = '', array $items = array(), string $action = '' ): array {
		return array(
			'category'       => $category,
			'status'         => $status,
			'title'          => $title,
			'detail'         => $detail,
			'recommendation' => $recommendation,
			'items'          => $items,
			'action'         => $action,
		);
	}

	public static function complete( array $job ): array {
		$counts     = array_fill_keys( array_keys( self::statuses() ), 0 );
		$categories = array_fill_keys( array_keys( self::WEIGHTS ), null );
		usort( $job['findings'], static fn( array $a, array $b ): int => ( self::PENALTY[ $b['status'] ] ?? 0 ) <=> ( self::PENALTY[ $a['status'] ] ?? 0 ) );

		foreach ( $job['findings'] as $finding ) {
			$status   = $finding['status'];
			$category = $finding['category'];
			++$counts[ $status ];
			if ( 'passed' === $status || isset( self::PENALTY[ $status ] ) ) {
				$categories[ $category ] = max( 0, ( $categories[ $category ] ?? 100 ) - ( self::PENALTY[ $status ] ?? 0 ) );
			}
		}

		$points = 0;
		$weight = 0;
		foreach ( $categories as $category => $value ) {
			if ( null !== $value ) {
				$points += $value * self::WEIGHTS[ $category ];
				$weight += self::WEIGHTS[ $category ];
			}
		}

		return array(
			'id'         => $job['id'],
			'finished'   => time(),
			'score'      => min( $counts['critical'] ? 59 : ( $counts['high'] ? 79 : 100 ), $weight ? (int) round( $points / $weight ) : 0 ),
			'counts'     => $counts,
			'categories' => $categories,
			'findings'   => $job['findings'],
			'inventory'  => $job['inventory_totals'],
			'trigger'    => $job['trigger'],
		);
	}
}
