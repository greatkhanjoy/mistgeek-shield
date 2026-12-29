<?php
/**
 * Authenticated POST and AJAX action handlers for MistGeek Shield.
 *
 * @package MistGeekShield
 */

namespace MistGeek\Shield;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Admin_Actions {
	public static function register(): void {
		add_action( 'admin_post_mistsh_settings', array( self::class, 'save_settings' ) );
		add_action( 'admin_post_mistsh_protection', array( self::class, 'save_protection' ) );
		add_action( 'admin_post_mistsh_start_scan', array( self::class, 'start_scan' ) );
		add_action( 'admin_post_mistsh_cancel_scan', array( self::class, 'cancel_scan' ) );
		add_action( 'admin_post_mistsh_start_malware', array( self::class, 'start_malware' ) );
		add_action( 'admin_post_mistsh_cancel_malware', array( self::class, 'cancel_malware' ) );
		add_action( 'admin_post_mistsh_malware_action', array( self::class, 'malware_action' ) );
		add_action( 'admin_post_mistsh_revoke_session', array( self::class, 'revoke_session' ) );
		add_action( 'admin_post_mistsh_clear_audit', array( self::class, 'clear_audit' ) );
		add_action( 'admin_post_mistsh_ip_rule', array( self::class, 'manage_ip_rule' ) );
		add_action( 'wp_ajax_mistsh_scan', array( self::class, 'ajax_scan' ) );
		add_action( 'wp_ajax_mistsh_malware', array( self::class, 'ajax_malware' ) );
	}

	public static function save_settings(): void {
		Admin::authorize();
		Admin::require_post();
		check_admin_referer( 'mistsh_settings' );
		if ( ! Store::lock() ) {
			wp_safe_redirect( Admin::url( 'settings', array( 'notice' => 'busy' ) ) );
			exit;
		}
		try {
			$existing = Store::settings();
			$settings = $existing;
			foreach ( array( 'daily', 'checksums', 'directory', 'advisories', 'geoip', 'audit_enabled', 'malware_scan_db' ) as $key ) {
				$settings[ $key ] = isset( $_POST[ $key ] ) && '1' === $_POST[ $key ];
			}
			$saved = $existing === $settings || update_option( Store::SETTINGS, $settings, false );
			if ( $saved ) {
				if ( ! $settings['checksums'] ) {
					delete_option( Store::INTEGRITY_CACHE );
				}
				if ( ! $settings['directory'] ) {
					delete_option( Directory_Checks::CACHE );
					delete_option( Directory_Checks::LAST_PACKAGE );
				}
				if ( ! $settings['advisories'] ) {
					delete_option( Store::ADVISORY_CACHE );
					delete_option( Advisories::LAST_PACKAGE );
				}
				if ( ! $settings['geoip'] ) {
					delete_option( Client_Info::GEOIP_CACHE );
				}
				Plugin::schedule();
				Store::event( 'settings_saved' );
				Audit::log( 'settings', 'settings_saved', 'settings', 'Shield settings', __( 'Updated scan & privacy settings', 'mistgeek-shield' ), 'info' );
			}
		} finally {
			Store::unlock();
		}
		wp_safe_redirect( Admin::url( 'settings', array( 'notice' => $saved ? 'saved' : 'error' ) ) );
		exit;
	}

	public static function save_protection(): void {
		Admin::authorize();
		Admin::require_post();
		check_admin_referer( 'mistsh_protection' );
		$existing = Store::settings();
		$settings = $existing;
		foreach ( array( 'login', 'auto_block_brute', 'block_ip_sitewide', 'disable_xmlrpc', 'block_user_enum', 'disable_file_edit', 'hide_wp_version', 'security_headers' ) as $key ) {
			$settings[ $key ] = isset( $_POST[ $key ] ) && '1' === $_POST[ $key ];
		}
		$settings['max_login_attempts']   = max( 3, min( 50, isset( $_POST['max_login_attempts'] ) ? (int) $_POST['max_login_attempts'] : 10 ) );
		$settings['login_window_minutes'] = max( 5, min( 60, isset( $_POST['login_window_minutes'] ) ? (int) $_POST['login_window_minutes'] : 15 ) );
		$settings['login_lockout_mins']   = max( 5, min( 1440, isset( $_POST['login_lockout_mins'] ) ? (int) $_POST['login_lockout_mins'] : 30 ) );

		$saved = $existing === $settings || update_option( Store::SETTINGS, $settings, false );
		if ( $saved ) {
			Store::event( 'settings_saved' );
			Audit::log( 'security', 'settings_saved', 'protection', 'Protection settings', __( 'Updated brute-force & hardening rules', 'mistgeek-shield' ), 'medium' );
		}
		wp_safe_redirect( Admin::url( 'protection', array( 'notice' => $saved ? 'saved' : 'error' ) ) );
		exit;
	}

	public static function start_scan(): void {
		Admin::authorize();
		Admin::require_post();
		check_admin_referer( Admin::NONCE );
		$started = Scanner::start( 'manual' );
		wp_safe_redirect( Admin::url( 'overview', $started ? array() : array( 'notice' => 'busy' ) ) );
		exit;
	}

	public static function cancel_scan(): void {
		Admin::authorize();
		Admin::require_post();
		check_admin_referer( Admin::NONCE, 'mistsh_cancel_nonce' );
		$run_id = isset( $_POST['run_id'] ) && is_string( $_POST['run_id'] ) ? sanitize_text_field( wp_unslash( $_POST['run_id'] ) ) : '';
		$notice = array();
		if ( ! wp_is_uuid( $run_id, 4 ) || ! Scanner::cancel( $run_id ) ) {
			$notice['notice'] = Scanner::public_state()['id'] === $run_id ? 'busy' : 'stale';
		}
		wp_safe_redirect( Admin::url( 'overview', $notice ) );
		exit;
	}

	public static function start_malware(): void {
		Admin::authorize();
		Admin::require_post();
		check_admin_referer( Admin::NONCE );
		$started = Malware_Scanner::start();
		wp_safe_redirect( Admin::url( 'malware', $started ? array() : array( 'notice' => 'busy' ) ) );
		exit;
	}

	public static function cancel_malware(): void {
		Admin::authorize();
		Admin::require_post();
		check_admin_referer( Admin::NONCE, 'mistsh_cancel_nonce' );
		$run_id = isset( $_POST['run_id'] ) && is_string( $_POST['run_id'] ) ? sanitize_text_field( wp_unslash( $_POST['run_id'] ) ) : '';
		$notice = array();
		if ( ! wp_is_uuid( $run_id, 4 ) || ! Malware_Scanner::cancel( $run_id ) ) {
			$notice['notice'] = Malware_Scanner::public_state()['id'] === $run_id ? 'busy' : 'stale';
		}
		wp_safe_redirect( Admin::url( 'malware', $notice ) );
		exit;
	}

	public static function malware_action(): void {
		Admin::authorize();
		Admin::require_post();
		check_admin_referer( 'mistsh_malware_action' );
		$id     = isset( $_POST['finding_id'] ) ? (int) $_POST['finding_id'] : 0;
		$action = isset( $_POST['op'] ) && is_string( $_POST['op'] ) ? sanitize_key( wp_unslash( $_POST['op'] ) ) : '';
		$notice = 'error';
		if ( $id > 0 ) {
			switch ( $action ) {
				case 'quarantine':
					$notice = Quarantine::quarantine_finding( $id )['ok'] ? 'quarantined' : 'error';
					break;
				case 'restore':
					$notice = Quarantine::restore_finding( $id )['ok'] ? 'restored' : 'error';
					break;
				case 'delete':
					$notice = Quarantine::delete_finding( $id )['ok'] ? 'deleted' : 'error';
					break;
				case 'ignore':
					$notice = Malware_Queries::set_status( $id, 'ignored' ) ? 'ignored' : 'error';
					break;
				case 'reopen':
					$notice = Malware_Queries::set_status( $id, 'open' ) ? 'reopened' : 'error';
					break;
			}
		}
		wp_safe_redirect( Admin::url( 'malware', array( 'notice' => $notice ) ) );
		exit;
	}

	public static function revoke_session(): void {
		Admin::authorize();
		Admin::require_post();
		check_admin_referer( 'mistsh_revoke_session' );
		$id = isset( $_POST['session_id'] ) ? (int) $_POST['session_id'] : 0;
		$ok = $id > 0 && Audit::revoke_session( $id );
		wp_safe_redirect( Admin::url( 'sessions', array( 'sub' => 'sessions', 'notice' => $ok ? 'revoked' : 'error' ) ) );
		exit;
	}

	public static function clear_audit(): void {
		Admin::authorize();
		Admin::require_post();
		check_admin_referer( 'mistsh_clear_audit' );
		$ok = Audit_Queries::clear_logs();
		wp_safe_redirect( Admin::url( 'sessions', array( 'sub' => 'audit', 'notice' => $ok ? 'cleared' : 'error' ) ) );
		exit;
	}

	public static function manage_ip_rule(): void {
		Admin::authorize();
		Admin::require_post();
		check_admin_referer( 'mistsh_ip_rule' );
		$op = isset( $_POST['op'] ) && is_string( $_POST['op'] ) ? sanitize_key( wp_unslash( $_POST['op'] ) ) : 'add';
		if ( 'remove' === $op ) {
			$id     = isset( $_POST['rule_id'] ) ? (int) $_POST['rule_id'] : 0;
			$notice = $id > 0 && Hardening::remove_rule( $id ) ? 'ip_removed' : 'error';
		} else {
			$ip     = isset( $_POST['ip_address'] ) && is_string( $_POST['ip_address'] ) ? sanitize_text_field( wp_unslash( $_POST['ip_address'] ) ) : '';
			$type   = isset( $_POST['rule_type'] ) && is_string( $_POST['rule_type'] ) ? sanitize_key( wp_unslash( $_POST['rule_type'] ) ) : 'block';
			$reason = isset( $_POST['reason'] ) && is_string( $_POST['reason'] ) ? sanitize_text_field( wp_unslash( $_POST['reason'] ) ) : '';
			$mins   = isset( $_POST['duration_minutes'] ) ? max( 0, min( 525600, (int) $_POST['duration_minutes'] ) ) : 0;
			$res    = Hardening::add_rule( $ip, $type, $reason, $mins, 'manual' );
			$notice = $res['ok'] ? 'ip_saved' : 'invalid_ip';
		}
		wp_safe_redirect( Admin::url( 'protection', array( 'notice' => $notice ) ) );
		exit;
	}

	public static function ajax_scan(): void {
		self::handle_scan_ajax( Scanner::class );
	}

	public static function ajax_malware(): void {
		self::handle_scan_ajax( Malware_Scanner::class );
	}

	private static function handle_scan_ajax( string $class ): void {
		if ( ! current_user_can( Admin::CAPABILITY ) || 'POST' !== sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ?? '' ) ) || ! is_string( $_POST['nonce'] ?? null ) || ! check_ajax_referer( Admin::NONCE, 'nonce', false ) ) {
			wp_send_json_error( array(), 403 );
		}
		$operation = isset( $_POST['operation'] ) && is_string( $_POST['operation'] ) ? sanitize_key( wp_unslash( $_POST['operation'] ) ) : '';
		$run_id    = isset( $_POST['run_id'] ) && is_string( $_POST['run_id'] ) ? sanitize_text_field( wp_unslash( $_POST['run_id'] ) ) : '';
		if ( in_array( $operation, array( 'advance', 'cancel' ), true ) && ! wp_is_uuid( $run_id, 4 ) ) {
			wp_send_json_error( array(), 400 );
		}
		$cancelled = false;
		switch ( $operation ) {
			case 'start':
				$started = Scanner::class === $class ? $class::start( 'manual' ) : $class::start();
				if ( ! $started && 'running' !== $class::public_state()['status'] ) {
					wp_send_json_error( array(), 409 );
				}
				break;
			case 'advance':
				$class::step( $run_id );
				break;
			case 'cancel':
				$cancelled = $class::cancel( $run_id );
				break;
			default:
				wp_send_json_error( array(), 400 );
		}
		$state = $class::public_state();
		if ( 'start' !== $operation && $state['id'] !== $run_id ) {
			wp_send_json_error( array( 'code' => 'mistsh_stale_scan' ), 409 );
		}
		if ( 'cancel' === $operation && ! $cancelled && 'running' === $state['status'] ) {
			wp_send_json_error( array(), 409 );
		}
		wp_send_json_success( $state );
	}
}
