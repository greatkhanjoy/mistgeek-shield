<?php
/**
 * Server-side paginated, filtered, and sorted queries for sessions and audit events.
 *
 * @package MistGeekShield
 */

namespace MistGeek\Shield;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
final class Audit_Queries {
	public static function categories(): array {
		return array(
			'auth'     => __( 'Sign-in & Sessions', 'mistgeek-shield' ),
			'content'  => __( 'Content', 'mistgeek-shield' ),
			'media'    => __( 'Media', 'mistgeek-shield' ),
			'plugins'  => __( 'Plugins', 'mistgeek-shield' ),
			'themes'   => __( 'Themes', 'mistgeek-shield' ),
			'users'    => __( 'Users', 'mistgeek-shield' ),
			'settings' => __( 'Settings', 'mistgeek-shield' ),
			'security' => __( 'Security', 'mistgeek-shield' ),
			'malware'  => __( 'Malware Scanner', 'mistgeek-shield' ),
		);
	}

	public static function action_label( string $action ): string {
		$labels = array(
			'login'              => __( 'Signed in', 'mistgeek-shield' ),
			'logout'             => __( 'Signed out', 'mistgeek-shield' ),
			'login_failed'       => __( 'Failed sign-in', 'mistgeek-shield' ),
			'login_blocked'      => __( 'Sign-in blocked (brute force)', 'mistgeek-shield' ),
			'ip_blocked_request' => __( 'Blocked IP attempted access', 'mistgeek-shield' ),
			'session_revoked'    => __( 'Session terminated', 'mistgeek-shield' ),
			'post_created'       => __( 'Created content', 'mistgeek-shield' ),
			'post_published'     => __( 'Published content', 'mistgeek-shield' ),
			'post_updated'       => __( 'Updated content', 'mistgeek-shield' ),
			'post_trashed'       => __( 'Moved content to trash', 'mistgeek-shield' ),
			'post_deleted'       => __( 'Deleted content permanently', 'mistgeek-shield' ),
			'media_uploaded'     => __( 'Uploaded media', 'mistgeek-shield' ),
			'media_deleted'      => __( 'Deleted media', 'mistgeek-shield' ),
			'plugin_activated'   => __( 'Activated plugin', 'mistgeek-shield' ),
			'plugin_deactivated' => __( 'Deactivated plugin', 'mistgeek-shield' ),
			'plugin_deleted'     => __( 'Deleted plugin', 'mistgeek-shield' ),
			'plugin_updated'     => __( 'Updated plugin', 'mistgeek-shield' ),
			'plugin_installed'   => __( 'Installed plugin', 'mistgeek-shield' ),
			'theme_switched'     => __( 'Switched theme', 'mistgeek-shield' ),
			'theme_updated'      => __( 'Updated theme', 'mistgeek-shield' ),
			'user_created'       => __( 'Created user', 'mistgeek-shield' ),
			'user_deleted'       => __( 'Deleted user', 'mistgeek-shield' ),
			'user_role_changed'  => __( 'Changed user role', 'mistgeek-shield' ),
			'profile_updated'    => __( 'Updated profile', 'mistgeek-shield' ),
			'option_updated'     => __( 'Updated WordPress option', 'mistgeek-shield' ),
			'settings_saved'     => __( 'Saved Shield settings', 'mistgeek-shield' ),
			'ip_blocked'         => __( 'Blocked IP address', 'mistgeek-shield' ),
			'ip_allowed'         => __( 'Allowlisted IP address', 'mistgeek-shield' ),
			'ip_rule_removed'    => __( 'Removed IP rule', 'mistgeek-shield' ),
			'malware_scan'       => __( 'Completed malware scan', 'mistgeek-shield' ),
			'file_quarantined'   => __( 'Quarantined suspicious file', 'mistgeek-shield' ),
			'file_restored'      => __( 'Restored quarantined file', 'mistgeek-shield' ),
			'file_deleted'       => __( 'Deleted quarantined file', 'mistgeek-shield' ),
			'audit_cleared'      => __( 'Cleared audit log', 'mistgeek-shield' ),
		);
		return $labels[ $action ] ?? ucwords( str_replace( '_', ' ', $action ) );
	}

	/**
	 * @return array{rows: array, total: int, page: int, per_page: int, pages: int}
	 */
	public static function sessions( array $args = array() ): array {
		global $wpdb;
		$table    = Store::table( 'sessions' );
		$per_page = max( 10, min( 50, (int) ( $args['per_page'] ?? 20 ) ) );
		$page     = max( 1, (int) ( $args['page'] ?? 1 ) );
		$search   = sanitize_text_field( (string) ( $args['search'] ?? '' ) );
		$status   = sanitize_key( (string) ( $args['status'] ?? '' ) );
		$orderby  = match ( (string) ( $args['orderby'] ?? 'logged_in' ) ) {
			'username'   => 'username',
			'ip_address' => 'ip_address',
			'country'    => 'country',
			'last_seen'  => 'last_seen',
			'logged_out' => 'logged_out',
			'status'     => 'status',
			default      => 'logged_in',
		};
		$order    = 'asc' === strtolower( (string) ( $args['order'] ?? 'desc' ) ) ? 'ASC' : 'DESC';

		$status   = in_array( $status, array( 'active', 'logged_out', 'revoked', 'expired' ), true ) ? $status : '';
		$like     = '' !== $search ? '%' . $wpdb->esc_like( $search ) . '%' : '';
		$total    = (int) $wpdb->get_var(
			$wpdb->prepare(
				'SELECT COUNT(*) FROM %i WHERE (%s = \'\' OR status = %s) AND (%s = \'\' OR username LIKE %s OR ip_address LIKE %s OR country LIKE %s OR browser LIKE %s OR os LIKE %s)',
				$table,
				$status,
				$status,
				$search,
				$like,
				$like,
				$like,
				$like,
				$like
			)
		);
		$pages    = max( 1, (int) ceil( $total / $per_page ) );
		$page     = min( $page, $pages );
		$offset   = ( $page - 1 ) * $per_page;
		$order_by = $orderby . ' ' . $order;
		$rows     = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT * FROM %i WHERE (%s = '' OR status = %s) AND (%s = '' OR username LIKE %s OR ip_address LIKE %s OR country LIKE %s OR browser LIKE %s OR os LIKE %s) ORDER BY $order_by, id DESC LIMIT %d OFFSET %d",
				$table,
				$status,
				$status,
				$search,
				$like,
				$like,
				$like,
				$like,
				$like,
				$per_page,
				$offset
			),
			ARRAY_A
		) ?? array();

		return compact( 'rows', 'total', 'page', 'per_page', 'pages' );
	}

	/**
	 * @return array{rows: array, total: int, page: int, per_page: int, pages: int}
	 */
	public static function events( array $args = array() ): array {
		global $wpdb;
		$table    = Store::table( 'audit' );
		$per_page = max( 10, min( 50, (int) ( $args['per_page'] ?? 20 ) ) );
		$page     = max( 1, (int) ( $args['page'] ?? 1 ) );
		$search   = sanitize_text_field( (string) ( $args['search'] ?? '' ) );
		$category = sanitize_key( (string) ( $args['category'] ?? '' ) );
		$severity = sanitize_key( (string) ( $args['severity'] ?? '' ) );
		$user_id  = (int) ( $args['user_id'] ?? 0 );
		$orderby  = match ( (string) ( $args['orderby'] ?? 'occurred' ) ) {
			'username' => 'username',
			'category' => 'category',
			'action'   => 'action',
			'severity' => 'severity',
			default    => 'occurred',
		};
		$order    = 'asc' === strtolower( (string) ( $args['order'] ?? 'desc' ) ) ? 'ASC' : 'DESC';

		$category = isset( self::categories()[ $category ] ) ? $category : '';
		$severity = in_array( $severity, array( 'info', 'low', 'medium', 'high', 'critical' ), true ) ? $severity : '';
		$like     = '' !== $search ? '%' . $wpdb->esc_like( $search ) . '%' : '';
		$total    = (int) $wpdb->get_var(
			$wpdb->prepare(
				"SELECT COUNT(*) FROM %i WHERE (%s = '' OR category = %s) AND (%s = '' OR severity = %s) AND (%d = 0 OR user_id = %d) AND (%s = '' OR username LIKE %s OR ip_address LIKE %s OR action LIKE %s OR object_label LIKE %s OR detail LIKE %s OR device_summary LIKE %s)",
				$table,
				$category,
				$category,
				$severity,
				$severity,
				$user_id,
				$user_id,
				$search,
				$like,
				$like,
				$like,
				$like,
				$like,
				$like
			)
		);
		$pages    = max( 1, (int) ceil( $total / $per_page ) );
		$page     = min( $page, $pages );
		$offset   = ( $page - 1 ) * $per_page;
		$order_by = $orderby . ' ' . $order;
		$rows     = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT * FROM %i WHERE (%s = '' OR category = %s) AND (%s = '' OR severity = %s) AND (%d = 0 OR user_id = %d) AND (%s = '' OR username LIKE %s OR ip_address LIKE %s OR action LIKE %s OR object_label LIKE %s OR detail LIKE %s OR device_summary LIKE %s) ORDER BY $order_by, id DESC LIMIT %d OFFSET %d",
				$table,
				$category,
				$category,
				$severity,
				$severity,
				$user_id,
				$user_id,
				$search,
				$like,
				$like,
				$like,
				$like,
				$like,
				$like,
				$per_page,
				$offset
			),
			ARRAY_A
		) ?? array();

		return compact( 'rows', 'total', 'page', 'per_page', 'pages' );
	}

	public static function active_session_count(): int {
		global $wpdb;
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE status = %s', Store::table( 'sessions' ), 'active' ) );
	}

	public static function clear_logs(): bool {
		global $wpdb;
		$cleared = false !== $wpdb->query( $wpdb->prepare( 'DELETE FROM %i', Store::table( 'audit' ) ) );
		if ( $cleared ) {
			Audit::log( 'security', 'audit_cleared', 'audit', __( 'Audit trail', 'mistgeek-shield' ), __( 'Administrator cleared prior audit entries', 'mistgeek-shield' ), 'medium' );
		}
		return $cleared;
	}
}
