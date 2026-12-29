<?php
/**
 * Opt-in brute-force login protection, IP rule enforcement, and sign-in activity.
 *
 * @package MistGeekShield
 */

namespace MistGeek\Shield;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Login {
	public static function register(): void {
		add_action( 'wp_login', array( self::class, 'success' ), 10, 2 );
		add_action( 'login_form_login', array( self::class, 'protect' ) );
	}

	public static function protect(): void {
		if ( self::bypassed() ) {
			return;
		}
		$settings = Store::settings();
		if ( ! empty( $settings['login'] ) ) {
			add_filter( 'wp_authenticate_user', array( self::class, 'gate' ), 5 );
			add_filter( 'authenticate', array( self::class, 'gate' ), 999 );
			add_action( 'wp_login_failed', array( self::class, 'failure' ), 10, 2 );
		} else {
			add_filter( 'authenticate', array( self::class, 'check_blocklist' ), 998 );
		}
	}

	public static function bypassed(): bool {
		if ( defined( 'MISTSH_DISABLE_LOGIN_LIMIT' ) ) {
			return (bool) MISTSH_DISABLE_LOGIN_LIMIT;
		}
		// Honor the emergency setting on sites configured before 1.0.2.
		return defined( 'MGS_DISABLE_LOGIN_LIMIT' ) && (bool) constant( 'MGS_DISABLE_LOGIN_LIMIT' );
	}

	private static function limit(): int {
		return max( 3, min( 50, (int) ( Store::settings()['max_login_attempts'] ?? 10 ) ) );
	}

	private static function window_seconds(): int {
		return max( 5, min( 60, (int) ( Store::settings()['login_window_minutes'] ?? 15 ) ) ) * MINUTE_IN_SECONDS;
	}

	private static function lockout_minutes(): int {
		return max( 5, min( 1440, (int) ( Store::settings()['login_lockout_mins'] ?? 30 ) ) );
	}

	private static function fingerprint(): string {
		global $pagenow;
		if ( 'wp-login.php' !== $pagenow || 'POST' !== sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ?? '' ) ) ) {
			return '';
		}
		$ip = Client_Info::ip();
		if ( '' === $ip ) {
			return '';
		}
		$address = inet_pton( $ip );
		if ( false === $address ) {
			return '';
		}
		return hash_hmac( 'sha256', $address, wp_salt( 'auth' ) . ':' . get_option( Store::INSTALLATION, '' ) );
	}

	private static function bucket(): int {
		$window = self::window_seconds();
		return intdiv( time(), $window ) * $window;
	}

	public static function check_blocklist( mixed $result ): mixed {
		$ip = Client_Info::ip();
		if ( '' !== $ip && ! Hardening::is_allowed( $ip ) && Hardening::is_blocked( $ip, true ) ) {
			Audit::log( 'security', 'ip_blocked_request', 'ip', $ip, __( 'Blocked IP attempted login', 'mistgeek-shield' ), 'high' );
			return new \WP_Error( 'mistsh_ip_blocked', __( 'Access from this connection is blocked by the site administrator.', 'mistgeek-shield' ) );
		}
		return $result;
	}

	// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
	public static function gate( mixed $result ): mixed {
		global $wpdb;
		$ip = Client_Info::ip();
		if ( '' !== $ip && Hardening::is_allowed( $ip ) ) {
			return $result;
		}
		if ( '' !== $ip && Hardening::is_blocked( $ip, true ) ) {
			return new \WP_Error( 'mistsh_ip_blocked', __( 'Too many unsuccessful attempts or blocked connection. Contact the site administrator.', 'mistgeek-shield' ) );
		}
		$fingerprint = self::fingerprint();
		if ( '' === $fingerprint ) {
			return $result;
		}
		$count = $wpdb->get_var( $wpdb->prepare( 'SELECT failures FROM %i WHERE fingerprint = %s AND bucket = %d', Store::table( 'limits' ), $fingerprint, self::bucket() ) );
		if ( (int) $count < self::limit() ) {
			return $result;
		}
		return new \WP_Error(
			'mistsh_login_limited',
			/* translators: %d: window duration in minutes. */
			sprintf( __( 'Too many unsuccessful sign-in attempts from this connection. Wait up to %d minutes before trying again.', 'mistgeek-shield' ), intdiv( self::window_seconds(), MINUTE_IN_SECONDS ) )
		);
	}

	public static function failure( string $username, \WP_Error $error ): void {
		global $wpdb;
		// Other authentication errors can be a security challenge, SSO failure or account restriction.
		if ( ! in_array( $error->get_error_code(), array( 'invalid_username', 'invalid_email', 'incorrect_password' ), true ) ) {
			return;
		}
		$ip = Client_Info::ip();
		if ( '' !== $ip && Hardening::is_allowed( $ip ) ) {
			return;
		}
		$fingerprint = self::fingerprint();
		if ( '' === $fingerprint ) {
			return;
		}
		$bucket  = self::bucket();
		$limit   = self::limit();
		$table   = Store::table( 'limits' );
		$reached = false;

		if ( Store::is_sqlite() ) {
			$reached = self::record_portable_failure( $table, $fingerprint, $bucket, $limit );
		} else {
			$wrote = $wpdb->query(
				$wpdb->prepare(
					'INSERT INTO %i (fingerprint, bucket, failures) VALUES (%s, %d, LAST_INSERT_ID(1))
					 ON DUPLICATE KEY UPDATE failures = IF(bucket > %d, failures + LAST_INSERT_ID(0), LAST_INSERT_ID(IF(bucket = %d, LEAST(failures + 1, %d), 1))), bucket = GREATEST(bucket, %d)',
					$table,
					$fingerprint,
					$bucket,
					$bucket,
					$bucket,
					$limit + 1,
					$bucket
				)
			);
			$reached = $wrote && $limit === (int) $wpdb->get_var( 'SELECT LAST_INSERT_ID()' );
		}

		if ( ! empty( Store::settings()['audit_enabled'] ) ) {
			Audit::log( 'auth', 'login_failed', 'user', sanitize_user( $username ), $error->get_error_code(), 'low' );
		}

		if ( $reached ) {
			Store::event( 'login_limited' );
			Audit::log( 'security', 'login_blocked', 'user', sanitize_user( $username ), __( 'Brute-force rate limit threshold reached', 'mistgeek-shield' ), 'high' );
			if ( ! empty( Store::settings()['auto_block_brute'] ) && '' !== $ip ) {
				Hardening::add_rule( $ip, 'block', __( 'Automatic brute-force protection lockout', 'mistgeek-shield' ), self::lockout_minutes(), 'brute_force' );
			}
		}
	}

	private static function record_portable_failure( string $table, string $fingerprint, int $bucket, int $limit ): bool {
		global $wpdb;
		$locked = Store::lock( 'login' );
		if ( ! $locked ) {
			usleep( 25000 );
			$locked = Store::lock( 'login' );
		}
		if ( ! $locked ) {
			return false;
		}
		try {
			$row = $wpdb->get_row( $wpdb->prepare( 'SELECT bucket, failures FROM %i WHERE fingerprint = %s', $table, $fingerprint ) );
			if ( null === $row ) {
				$wpdb->insert(
					$table,
					array(
						'fingerprint' => $fingerprint,
						'bucket'      => $bucket,
						'failures'    => 1,
					),
					array( '%s', '%d', '%d' )
				);
				return false;
			}
			$existing_bucket = (int) $row->bucket;
			if ( $existing_bucket > $bucket ) {
				return false;
			}
			$next  = $existing_bucket === $bucket ? min( (int) $row->failures + 1, $limit + 1 ) : 1;
			$wrote = $wpdb->update(
				$table,
				array(
					'bucket'   => $bucket,
					'failures' => $next,
				),
				array(
					'fingerprint' => $fingerprint,
					'bucket'      => $existing_bucket,
				),
				array( '%d', '%d' ),
				array( '%s', '%d' )
			);
			return (bool) ( $wrote && $limit === $next );
		} finally {
			Store::unlock( 'login' );
		}
	}
	// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching

	public static function success( string $username, \WP_User $user ): void {
		if ( user_can( $user, 'manage_options' ) ) {
			update_user_meta( $user->ID, Store::LAST_LOGIN, time() );
			if ( Store::settings()['login'] ) {
				Store::event( 'admin_login' );
			}
		}
	}
}
