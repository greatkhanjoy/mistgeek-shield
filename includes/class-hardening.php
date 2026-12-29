<?php
/**
 * Security hardening controls and IP allowlist/blocklist protection.
 *
 * @package MistGeekShield
 */

namespace MistGeek\Shield;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
final class Hardening {
	public static function register(): void {
		$settings = Store::settings();
		if ( ! empty( $settings['block_ip_sitewide'] ) ) {
			add_action( 'init', array( self::class, 'enforce_sitewide_block' ), 1 );
		}
		if ( ! empty( $settings['disable_xmlrpc'] ) ) {
			add_filter( 'xmlrpc_enabled', '__return_false' );
			add_filter( 'wp_headers', array( self::class, 'strip_pingback_header' ) );
		}
		if ( ! empty( $settings['block_user_enum'] ) ) {
			add_action( 'template_redirect', array( self::class, 'block_author_enum' ), 1 );
			add_filter( 'rest_endpoints', array( self::class, 'protect_rest_users' ) );
		}
		if ( ! empty( $settings['disable_file_edit'] ) ) {
			add_filter( 'map_meta_cap', array( self::class, 'disable_editors' ), 10, 2 );
		}
		if ( ! empty( $settings['hide_wp_version'] ) ) {
			remove_action( 'wp_head', 'wp_generator' );
			add_filter( 'the_generator', '__return_empty_string' );
		}
		if ( ! empty( $settings['security_headers'] ) ) {
			add_action( 'send_headers', array( self::class, 'send_security_headers' ) );
		}
	}

	public static function enforce_sitewide_block(): void {
		if ( Login::bypassed() || wp_doing_cron() || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return;
		}
		$ip = Client_Info::ip();
		if ( '' !== $ip && ! self::is_allowed( $ip ) && self::is_blocked( $ip, true ) ) {
			status_header( 403 );
			nocache_headers();
			wp_die( esc_html__( 'Access denied by MistGeek Shield security policy.', 'mistgeek-shield' ), esc_html__( 'Access Denied', 'mistgeek-shield' ), array( 'response' => 403 ) );
		}
	}

	public static function strip_pingback_header( array $headers ): array {
		unset( $headers['X-Pingback'] );
		return $headers;
	}

	public static function block_author_enum(): void {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		if ( ! is_admin() && isset( $_GET['author'] ) && is_numeric( $_GET['author'] ) ) {
			wp_safe_redirect( home_url( '/' ), 301 );
			exit;
		}
	}

	public static function protect_rest_users( array $endpoints ): array {
		if ( ! is_user_logged_in() ) {
			unset( $endpoints['/wp/v2/users'], $endpoints['/wp/v2/users/(?P<id>[\d]+)'] );
		}
		return $endpoints;
	}

	public static function disable_editors( array $caps, string $cap ): array {
		if ( in_array( $cap, array( 'edit_themes', 'edit_plugins', 'edit_files' ), true ) ) {
			return array( 'do_not_allow' );
		}
		return $caps;
	}

	public static function send_security_headers(): void {
		if ( headers_sent() ) {
			return;
		}
		header( 'X-Content-Type-Options: nosniff' );
		header( 'X-Frame-Options: SAMEORIGIN' );
		header( 'Referrer-Policy: strict-origin-when-cross-origin' );
		header( 'Permissions-Policy: camera=(), microphone=(), geolocation=()' );
		if ( is_ssl() ) {
			header( 'Strict-Transport-Security: max-age=31536000; includeSubDomains' );
		}
	}

	public static function is_allowed( string $ip ): bool {
		global $wpdb;
		if ( '' === $ip ) {
			return false;
		}
		$row = $wpdb->get_var( $wpdb->prepare( 'SELECT id FROM %i WHERE ip_address = %s AND rule_type = %s AND (expires_at = 0 OR expires_at > %d) LIMIT 1', Store::table( 'ip_rules' ), $ip, 'allow', time() ) );
		return null !== $row;
	}

	public static function is_blocked( string $ip, bool $increment_hit = false ): bool {
		global $wpdb;
		if ( '' === $ip ) {
			return false;
		}
		$table = Store::table( 'ip_rules' );
		$row   = $wpdb->get_row( $wpdb->prepare( 'SELECT id, hits FROM %i WHERE ip_address = %s AND rule_type = %s AND (expires_at = 0 OR expires_at > %d) LIMIT 1', $table, $ip, 'block', time() ) );
		if ( ! $row ) {
			return false;
		}
		if ( $increment_hit ) {
			$wpdb->update( $table, array( 'hits' => (int) $row->hits + 1 ), array( 'id' => (int) $row->id ), array( '%d' ), array( '%d' ) );
		}
		return true;
	}

	/**
	 * @return array{ok: bool, message: string}
	 */
	public static function add_rule( string $ip, string $rule_type, string $reason = '', int $duration_minutes = 0, string $source = 'manual' ): array {
		global $wpdb;
		$valid_ip = filter_var( trim( $ip ), FILTER_VALIDATE_IP );
		if ( ! $valid_ip ) {
			return array( 'ok' => false, 'message' => __( 'Enter a valid IPv4 or IPv6 address.', 'mistgeek-shield' ) );
		}
		if ( ! in_array( $rule_type, array( 'block', 'allow' ), true ) ) {
			return array( 'ok' => false, 'message' => __( 'Invalid IP rule type.', 'mistgeek-shield' ) );
		}
		if ( 'manual' === $source && 'block' === $rule_type && Client_Info::ip() === $valid_ip ) {
			return array( 'ok' => false, 'message' => __( 'You cannot block your own current IP address.', 'mistgeek-shield' ) );
		}
		$table      = Store::table( 'ip_rules' );
		$expires_at = $duration_minutes > 0 ? time() + ( $duration_minutes * MINUTE_IN_SECONDS ) : 0;
		$clean_note = substr( sanitize_text_field( $reason ), 0, 191 );
		$existing   = $wpdb->get_var( $wpdb->prepare( 'SELECT id FROM %i WHERE ip_address = %s LIMIT 1', $table, $valid_ip ) );

		if ( $existing ) {
			$wpdb->update(
				$table,
				array(
					'rule_type'  => $rule_type,
					'reason'     => $clean_note,
					'source'     => $source,
					'expires_at' => $expires_at,
				),
				array( 'id' => (int) $existing ),
				array( '%s', '%s', '%s', '%d' ),
				array( '%d' )
			);
		} else {
			$wpdb->insert(
				$table,
				array(
					'ip_address' => $valid_ip,
					'rule_type'  => $rule_type,
					'reason'     => $clean_note,
					'source'     => $source,
					'hits'       => 0,
					'expires_at' => $expires_at,
					'created_by' => get_current_user_id(),
					'created_at' => time(),
				),
				array( '%s', '%s', '%s', '%s', '%d', '%d', '%d', '%d' )
			);
		}
		Audit::log( 'security', 'block' === $rule_type ? 'ip_blocked' : 'ip_allowed', 'ip', $valid_ip, $clean_note ?: $source, 'block' === $rule_type ? 'medium' : 'info' );
		return array( 'ok' => true, 'message' => 'block' === $rule_type ? __( 'IP address blocked.', 'mistgeek-shield' ) : __( 'IP address allowlisted.', 'mistgeek-shield' ) );
	}

	public static function remove_rule( int $id ): bool {
		global $wpdb;
		$table = Store::table( 'ip_rules' );
		$ip    = $wpdb->get_var( $wpdb->prepare( 'SELECT ip_address FROM %i WHERE id = %d LIMIT 1', $table, $id ) );
		if ( null === $ip ) {
			return false;
		}
		$deleted = false !== $wpdb->delete( $table, array( 'id' => $id ), array( '%d' ) );
		if ( $deleted ) {
			Audit::log( 'security', 'ip_rule_removed', 'ip', (string) $ip, __( 'IP rule removed', 'mistgeek-shield' ), 'info' );
		}
		return $deleted;
	}

	/**
	 * @return array{rows: array, total: int, page: int, per_page: int, pages: int}
	 */
	public static function query_rules( array $args = array() ): array {
		global $wpdb;
		$table     = Store::table( 'ip_rules' );
		$per_page  = max( 10, min( 50, (int) ( $args['per_page'] ?? 15 ) ) );
		$page      = max( 1, (int) ( $args['page'] ?? 1 ) );
		$rule_type = sanitize_key( (string) ( $args['rule_type'] ?? '' ) );
		$search    = sanitize_text_field( (string) ( $args['search'] ?? '' ) );

		$rule_type = in_array( $rule_type, array( 'block', 'allow' ), true ) ? $rule_type : '';
		$like      = '' !== $search ? '%' . $wpdb->esc_like( $search ) . '%' : '';
		$total     = (int) $wpdb->get_var(
			$wpdb->prepare(
				"SELECT COUNT(*) FROM %i WHERE (%s = '' OR rule_type = %s) AND (%s = '' OR ip_address LIKE %s OR reason LIKE %s)",
				$table,
				$rule_type,
				$rule_type,
				$search,
				$like,
				$like
			)
		);
		$pages     = max( 1, (int) ceil( $total / $per_page ) );
		$page      = min( $page, $pages );
		$offset    = ( $page - 1 ) * $per_page;
		$rows      = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT * FROM %i WHERE (%s = '' OR rule_type = %s) AND (%s = '' OR ip_address LIKE %s OR reason LIKE %s) ORDER BY created_at DESC, id DESC LIMIT %d OFFSET %d",
				$table,
				$rule_type,
				$rule_type,
				$search,
				$like,
				$like,
				$per_page,
				$offset
			),
			ARRAY_A
		) ?? array();
		return compact( 'rows', 'total', 'page', 'per_page', 'pages' );
	}

	public static function active_block_count(): int {
		global $wpdb;
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE rule_type = %s AND (expires_at = 0 OR expires_at > %d)', Store::table( 'ip_rules' ), 'block', time() ) );
	}

	public static function uploads_has_php_protection(): bool {
		$upload = wp_upload_dir();
		$file   = trailingslashit( (string) ( $upload['basedir'] ?? '' ) ) . '.htaccess';
		if ( ! is_file( $file ) || ! is_readable( $file ) ) {
			return false;
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		$content = (string) @file_get_contents( $file );
		return (bool) preg_match( '/deny from all|require all denied/i', $content );
	}
}
