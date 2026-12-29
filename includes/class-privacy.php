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

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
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
			'<p>' . esc_html__( 'MistGeek Shield stores local scan reports, malware scan results, security activity, user login/logout sessions (IP address, parsed browser/OS/device, and optional country), and audit trail records for accountability and security. Optional login protection stores keyed hashes of connection IP addresses for short-lived rate limits and optional blocked/allowed IP rules. Administrators can opt in to outbound requests to WordPress.org (core checksums and package maintenance dates), NIST NVD (vulnerability advisories), and ipwho.is (country lookup for public IP addresses). The receiving service sees the connection IP address.', 'mistgeek-shield' ) . '</p>'
		);
	}

	public static function exporters( array $exporters ): array {
		$exporters['mistgeek-shield'] = array(
			'exporter_friendly_name' => __( 'MistGeek Shield security records', 'mistgeek-shield' ),
			'callback'               => array( self::class, 'export' ),
		);
		return $exporters;
	}

	public static function erasers( array $erasers ): array {
		$erasers['mistgeek-shield'] = array(
			'eraser_friendly_name' => __( 'MistGeek Shield security records', 'mistgeek-shield' ),
			'callback'             => array( self::class, 'erase' ),
		);
		return $erasers;
	}

	public static function export( string $email, int $page = 1 ): array {
		global $wpdb;
		$user = 1 === $page ? get_user_by( 'email', $email ) : false;
		$data = array();
		if ( $user ) {
			$last = (int) get_user_meta( $user->ID, Store::LAST_LOGIN, true );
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
			$sessions = $wpdb->get_results( $wpdb->prepare( 'SELECT id, ip_address, country, browser, os, device_type, logged_in, logged_out, status FROM %i WHERE user_id = %d ORDER BY id DESC LIMIT 100', Store::table( 'sessions' ), $user->ID ), ARRAY_A ) ?? array();
			foreach ( $sessions as $session ) {
				$data[] = array(
					'group_id'    => 'mistgeek-shield-sessions',
					'group_label' => __( 'MistGeek Shield Sessions', 'mistgeek-shield' ),
					'item_id'     => 'mistsh-session-' . $session['id'],
					'data'        => array(
						array( 'name' => __( 'IP address', 'mistgeek-shield' ), 'value' => $session['ip_address'] ),
						array( 'name' => __( 'Country', 'mistgeek-shield' ), 'value' => $session['country'] ),
						array( 'name' => __( 'Device', 'mistgeek-shield' ), 'value' => $session['browser'] . ' · ' . $session['os'] . ' (' . $session['device_type'] . ')' ),
						array( 'name' => __( 'Signed in (UTC)', 'mistgeek-shield' ), 'value' => gmdate( 'Y-m-d H:i:s', (int) $session['logged_in'] ) ),
						array( 'name' => __( 'Signed out (UTC)', 'mistgeek-shield' ), 'value' => (int) $session['logged_out'] > 0 ? gmdate( 'Y-m-d H:i:s', (int) $session['logged_out'] ) : '' ),
						array( 'name' => __( 'Status', 'mistgeek-shield' ), 'value' => $session['status'] ),
					),
				);
			}
			$events = $wpdb->get_results( $wpdb->prepare( 'SELECT id, category, action, object_label, ip_address, occurred FROM %i WHERE user_id = %d ORDER BY id DESC LIMIT 100', Store::table( 'audit' ), $user->ID ), ARRAY_A ) ?? array();
			foreach ( $events as $event ) {
				$data[] = array(
					'group_id'    => 'mistgeek-shield-audit',
					'group_label' => __( 'MistGeek Shield Audit Log', 'mistgeek-shield' ),
					'item_id'     => 'mistsh-audit-' . $event['id'],
					'data'        => array(
						array( 'name' => __( 'Action', 'mistgeek-shield' ), 'value' => $event['category'] . ': ' . $event['action'] ),
						array( 'name' => __( 'Target', 'mistgeek-shield' ), 'value' => $event['object_label'] ),
						array( 'name' => __( 'IP address', 'mistgeek-shield' ), 'value' => $event['ip_address'] ),
						array( 'name' => __( 'Time (UTC)', 'mistgeek-shield' ), 'value' => gmdate( 'Y-m-d H:i:s', (int) $event['occurred'] ) ),
					),
				);
			}
		}
		return array(
			'data' => $data,
			'done' => true,
		);
	}

	public static function erase( string $email, int $page = 1 ): array {
		global $wpdb;
		$user          = 1 === $page ? get_user_by( 'email', $email ) : false;
		$items_removed = false;
		$retained      = false;
		if ( $user ) {
			if ( metadata_exists( 'user', $user->ID, Store::LAST_LOGIN ) ) {
				if ( delete_user_meta( $user->ID, Store::LAST_LOGIN ) ) {
					$items_removed = true;
				} else {
					$retained = true;
				}
			}
			$deleted_sessions = $wpdb->delete( Store::table( 'sessions' ), array( 'user_id' => $user->ID ), array( '%d' ) );
			if ( $deleted_sessions ) {
				$items_removed = true;
			}
			$deleted_audit = $wpdb->delete( Store::table( 'audit' ), array( 'user_id' => $user->ID ), array( '%d' ) );
			if ( $deleted_audit ) {
				$items_removed = true;
			}
		}
		return array(
			'items_removed'  => $items_removed,
			'items_retained' => $retained,
			'messages'       => array(),
			'done'           => true,
		);
	}
}
