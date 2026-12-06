<?php
/**
 * Opt-in login rate limiting and local sign-in activity.
 *
 * @package MistGeekShield
 */

namespace MistGeek\Shield;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Login {
	private const LIMIT  = 10;
	private const WINDOW = 15 * MINUTE_IN_SECONDS;

	public static function register(): void {
		add_action( 'wp_login', array( self::class, 'success' ), 10, 2 );
		add_action( 'login_form_login', array( self::class, 'protect' ) );
	}

	public static function protect(): void {
		if ( Store::settings()['login'] && ! self::bypassed() ) {
			add_filter( 'wp_authenticate_user', array( self::class, 'gate' ), 5 );
			add_filter( 'authenticate', array( self::class, 'gate' ), 999 );
			add_action( 'wp_login_failed', array( self::class, 'failure' ), 10, 2 );
		}
	}

	public static function bypassed(): bool {
		if ( defined( 'MISTSH_DISABLE_LOGIN_LIMIT' ) ) {
			return (bool) MISTSH_DISABLE_LOGIN_LIMIT;
		}
		// Honor the emergency setting on sites configured before 1.0.2.
		return defined( 'MGS_DISABLE_LOGIN_LIMIT' ) && (bool) constant( 'MGS_DISABLE_LOGIN_LIMIT' );
	}

	private static function fingerprint(): string {
		global $pagenow;
		if ( 'wp-login.php' !== $pagenow || 'POST' !== sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ?? '' ) ) ) {
			return '';
		}
		// REMOTE_ADDR is the connection peer. Forwarded headers may be supplied by a visitor.
		$ip = filter_var( wp_unslash( $_SERVER['REMOTE_ADDR'] ?? '' ), FILTER_VALIDATE_IP );
		if ( ! $ip ) {
			return '';
		}
		$address = inet_pton( $ip );
		if ( false === $address ) {
			return '';
		}
		if ( str_starts_with( $address, str_repeat( "\x00", 10 ) . "\xff\xff" ) ) {
			$address = substr( $address, 12 );
		}
		return hash_hmac( 'sha256', $address, wp_salt( 'auth' ) . ':' . get_option( Store::INSTALLATION, '' ) );
	}

	private static function bucket(): int {
		return intdiv( time(), self::WINDOW ) * self::WINDOW;
	}

	// The dedicated table provides atomic counters shared by all PHP workers.
	// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
	public static function gate( mixed $result ): mixed {
		global $wpdb;
		$fingerprint = self::fingerprint();
		if ( '' === $fingerprint ) {
			return $result;
		}
		$count = $wpdb->get_var( $wpdb->prepare( 'SELECT failures FROM %i WHERE fingerprint = %s AND bucket = %d', Store::table( 'limits' ), $fingerprint, self::bucket() ) );
		if ( (int) $count < self::LIMIT ) {
			return $result;
		}
		return new \WP_Error( 'mistsh_login_limited', __( 'Too many unsuccessful sign-in attempts from this connection. Wait up to 15 minutes before trying again.', 'mistgeek-shield' ) );
	}

	public static function failure( string $username, \WP_Error $error ): void {
		global $wpdb;
		// Other authentication errors can be a security challenge, SSO failure or account restriction.
		if ( ! in_array( $error->get_error_code(), array( 'invalid_username', 'invalid_email', 'incorrect_password' ), true ) ) {
			return;
		}
		$fingerprint = self::fingerprint();
		if ( '' === $fingerprint ) {
			return;
		}
		$bucket = self::bucket();
		$table  = Store::table( 'limits' );
		if ( Store::is_sqlite() ) {
			self::record_portable_failure( $table, $fingerprint, $bucket );
			return;
		}
		$wrote = $wpdb->query(
			$wpdb->prepare(
				'INSERT INTO %i (fingerprint, bucket, failures) VALUES (%s, %d, LAST_INSERT_ID(1))
				 ON DUPLICATE KEY UPDATE failures = IF(bucket > %d, failures + LAST_INSERT_ID(0), LAST_INSERT_ID(IF(bucket = %d, LEAST(failures + 1, %d), 1))), bucket = GREATEST(bucket, %d)',
				$table,
				$fingerprint,
				$bucket,
				$bucket,
				$bucket,
				self::LIMIT + 1,
				$bucket
			)
		);
		if ( $wrote && self::LIMIT === (int) $wpdb->get_var( 'SELECT LAST_INSERT_ID()' ) ) {
			Store::event( 'login_limited' );
		}
	}

	private static function record_portable_failure( string $table, string $fingerprint, int $bucket ): void {
		global $wpdb;
		$locked = Store::lock( 'login' );
		if ( ! $locked ) {
			usleep( 25000 );
			$locked = Store::lock( 'login' );
		}
		if ( ! $locked ) {
			return;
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
				return;
			}
			$existing_bucket = (int) $row->bucket;
			if ( $existing_bucket > $bucket ) {
				return;
			}
			$next  = $existing_bucket === $bucket ? min( (int) $row->failures + 1, self::LIMIT + 1 ) : 1;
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
			if ( $wrote && self::LIMIT === $next ) {
				Store::event( 'login_limited' );
			}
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
