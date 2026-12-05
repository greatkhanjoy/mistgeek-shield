<?php
/**
 * WordPress privacy policy, export and erasure integration.
 *
 * @package MistGeekShield
 */

namespace MistGeek\Shield;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Privacy {
	public static function register(): void {
		add_action( 'admin_init', array( self::class, 'policy' ) );
		add_filter( 'wp_privacy_personal_data_exporters', array( self::class, 'exporters' ) );
		add_filter( 'wp_privacy_personal_data_erasers', array( self::class, 'erasers' ) );
		add_filter( 'is_protected_meta', array( self::class, 'protect_login_timestamp' ), 10, 3 );
	}

	public static function protect_login_timestamp( bool $is_protected, string $key, string $type ): bool {
		return $is_protected || ( 'user' === $type && Store::LAST_LOGIN === $key );
	}

	public static function policy(): void {
		wp_add_privacy_policy_content(
			__( 'MistGeek Shield', 'mistgeek-shield' ),
			'<p>' . esc_html__( 'MistGeek Shield stores local scan reports, security activity, and administrator sign-in times. Optional login protection stores keyed hashes of connection IP addresses for short-lived rate limits. Administrators can opt in to requests to WordPress.org for core checksums and package maintenance dates and to NIST NVD for vulnerability data. These requests send the WordPress version and locale, package slugs, or supported package slugs and versions, respectively. The receiving service also sees the connection IP address.', 'mistgeek-shield' ) . '</p>'
		);
	}

	public static function exporters( array $exporters ): array {
		$exporters['mistgeek-shield'] = array(
			'exporter_friendly_name' => __( 'MistGeek Shield sign-in record', 'mistgeek-shield' ),
			'callback'               => array( self::class, 'export' ),
		);
		return $exporters;
	}

	public static function erasers( array $erasers ): array {
		$erasers['mistgeek-shield'] = array(
			'eraser_friendly_name' => __( 'MistGeek Shield sign-in record', 'mistgeek-shield' ),
			'callback'             => array( self::class, 'erase' ),
		);
		return $erasers;
	}

	public static function export( string $email, int $page = 1 ): array {
		$user = 1 === $page ? get_user_by( 'email', $email ) : false;
		$last = $user ? (int) get_user_meta( $user->ID, Store::LAST_LOGIN, true ) : 0;
		$data = array();
		if ( $last > 0 ) {
			$data[] = array(
				'group_id'    => 'mistgeek-shield',
				'group_label' => __( 'MistGeek Shield', 'mistgeek-shield' ),
				'item_id'     => 'mistsh-login-' . $user->ID,
				'data'        => array(
					array(
						'name'  => __( 'Last recorded sign-in (UTC)', 'mistgeek-shield' ),
						'value' => gmdate( 'Y-m-d H:i:s', $last ),
					),
				),
			);
		}
		return array(
			'data' => $data,
			'done' => true,
		);
	}

	public static function erase( string $email, int $page = 1 ): array {
		$user    = 1 === $page ? get_user_by( 'email', $email ) : false;
		$exists  = $user && metadata_exists( 'user', $user->ID, Store::LAST_LOGIN );
		$removed = $exists && delete_user_meta( $user->ID, Store::LAST_LOGIN );
		return array(
			'items_removed'  => $removed,
			'items_retained' => $exists && ! $removed,
			'messages'       => array(),
			'done'           => true,
		);
	}
}
