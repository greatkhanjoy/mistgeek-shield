<?php
/**
 * Admin screens, navigation and authenticated actions.
 *
 * @package MistGeekShield
 */

namespace MistGeek\Shield;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Admin {
	public const SLUG       = 'mistgeek-shield';
	public const CAPABILITY = 'manage_options';
	public const NONCE      = 'mistsh_scan';

	public static function register(): void {
		add_action( 'admin_menu', array( self::class, 'menu' ) );
		add_action( 'admin_enqueue_scripts', array( self::class, 'assets' ) );
		add_action( 'admin_post_mistsh_settings', array( self::class, 'save' ) );
		add_action( 'admin_post_mistsh_start_scan', array( self::class, 'start' ) );
		add_action( 'admin_post_mistsh_cancel_scan', array( self::class, 'cancel' ) );
		add_action( 'wp_ajax_mistsh_scan', array( self::class, 'ajax' ) );
		add_filter( 'plugin_action_links_' . plugin_basename( MISTSH_FILE ), array( self::class, 'plugin_links' ) );
	}

	public static function menu(): void {
		add_menu_page( __( 'MistGeek Shield', 'mistgeek-shield' ), __( 'MistGeek Shield', 'mistgeek-shield' ), self::CAPABILITY, self::SLUG, array( self::class, 'render' ), 'dashicons-shield-alt', 81 );
	}

	public static function assets( string $hook ): void {
		if ( 'toplevel_page_' . self::SLUG !== $hook ) {
			return;
		}
		wp_enqueue_style( self::SLUG, plugins_url( 'assets/admin.css', MISTSH_FILE ), array(), MISTSH_VERSION );
		wp_enqueue_script( self::SLUG, plugins_url( 'assets/admin.js', MISTSH_FILE ), array(), MISTSH_VERSION, array( 'in_footer' => true ) );
		wp_localize_script(
			self::SLUG,
			'mistshDashboard',
			array(
				'url'       => admin_url( 'admin-ajax.php' ),
				'nonce'     => wp_create_nonce( self::NONCE ),
				'overview'  => self::url(),
				'starting'  => __( 'Starting scan…', 'mistgeek-shield' ),
				'complete'  => __( 'Scan completed. Opening the report…', 'mistgeek-shield' ),
				'failed'    => __( 'The scan stopped before it could finish. Run it again to retry.', 'mistgeek-shield' ),
				'cancelled' => __( 'Scan cancelled.', 'mistgeek-shield' ),
				'offline'   => __( 'The server could not be reached. Refresh this page to reconnect to the scan.', 'mistgeek-shield' ),
				'expired'   => __( 'This session can no longer run scans. Refresh the page or sign in again.', 'mistgeek-shield' ),
				'busy'      => __( 'A scan step is busy. Please try again in a moment.', 'mistgeek-shield' ),
				'stale'     => __( 'This tab was showing a different scan. Refresh the dashboard to see the current scan.', 'mistgeek-shield' ),
			)
		);
	}

	public static function plugin_links( array $links ): array {
		array_unshift( $links, '<a href="' . esc_url( self::url() ) . '">' . esc_html__( 'Dashboard', 'mistgeek-shield' ) . '</a>' );
		return $links;
	}

	public static function url( string $view = 'overview', array $args = array() ): string {
		return add_query_arg(
			array_merge(
				array(
					'page' => self::SLUG,
					'view' => $view,
				),
				$args
			),
			admin_url( 'admin.php' )
		);
	}

	public static function action_url( string $action ): string {
		return match ( $action ) {
			'updates'     => current_user_can( 'update_plugins' ) || current_user_can( 'update_themes' ) || current_user_can( 'update_core' ) ? admin_url( 'update-core.php' ) : '',
			'plugins'     => current_user_can( 'activate_plugins' ) ? admin_url( 'plugins.php' ) : '',
			'themes'      => current_user_can( 'switch_themes' ) ? admin_url( 'themes.php' ) : '',
			'users'       => current_user_can( 'list_users' ) ? admin_url( 'users.php' ) : '',
			'general'     => admin_url( 'options-general.php' ),
			'site-health' => current_user_can( 'view_site_health_checks' ) ? admin_url( 'site-health.php' ) : '',
			'settings'    => self::url( 'settings' ),
			default       => '',
		};
	}

	public static function render(): void {
		self::authorize();
		$tabs     = array(
			'overview' => array( __( 'Overview', 'mistgeek-shield' ), 'dashboard' ),
			'findings' => array( __( 'Findings', 'mistgeek-shield' ), 'search' ),
			'activity' => array( __( 'Activity', 'mistgeek-shield' ), 'clock' ),
			'settings' => array( __( 'Settings', 'mistgeek-shield' ), 'admin-generic' ),
		);
		$view     = self::query( 'view' );
		$view     = isset( $tabs[ $view ] ) ? $view : 'overview';
		$history  = in_array( $view, array( 'overview', 'findings' ), true ) ? Store::history() : array();
		$selected = self::query( 'scan' );
		if ( 'findings' !== $view || ! wp_is_uuid( $selected ) ) {
			$selected = '';
		}
		$report = in_array( $view, array( 'overview', 'findings' ), true ) ? Store::report( $selected ) : array();
		$state  = Scanner::public_state();
		$notice = self::query( 'notice' );
		include MISTSH_PATH . 'views/dashboard.php';
	}

	private static function query( string $key ): string {
		// Read-only view state. The render entry point checks the administrator capability.
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		return isset( $_GET[ $key ] ) && is_string( $_GET[ $key ] ) ? sanitize_key( wp_unslash( $_GET[ $key ] ) ) : '';
	}

	private static function authorize(): void {
		if ( ! current_user_can( self::CAPABILITY ) ) {
			wp_die( esc_html__( 'Your account does not have permission to manage MistGeek Shield.', 'mistgeek-shield' ), '', array( 'response' => 403 ) );
		}
	}

	private static function require_post(): void {
		if ( 'POST' !== sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ?? '' ) ) ) {
			wp_die( esc_html__( 'Submit this action from the MistGeek Shield dashboard.', 'mistgeek-shield' ), '', array( 'response' => 405 ) );
		}
	}

	public static function save(): void {
		self::authorize();
		self::require_post();
		check_admin_referer( 'mistsh_settings' );
		if ( ! Store::lock() ) {
			wp_safe_redirect( self::url( 'settings', array( 'notice' => 'busy' ) ) );
			exit;
		}
		try {
			$settings = Store::defaults();
			foreach ( array_keys( $settings ) as $key ) {
				$settings[ $key ] = isset( $_POST[ $key ] ) && '1' === $_POST[ $key ];
			}
			$existing = Store::settings();
			$saved    = $existing === $settings || update_option( Store::SETTINGS, $settings, false );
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
				Plugin::schedule();
				Store::event( 'settings_saved' );
			}
		} finally {
			Store::unlock();
		}
		wp_safe_redirect( self::url( 'settings', array( 'notice' => $saved ? 'saved' : 'error' ) ) );
		exit;
	}

	public static function start(): void {
		self::authorize();
		self::require_post();
		check_admin_referer( self::NONCE );
		$started = Scanner::start( 'manual' );
		wp_safe_redirect( self::url( 'overview', $started ? array() : array( 'notice' => 'busy' ) ) );
		exit;
	}

	public static function cancel(): void {
		self::authorize();
		self::require_post();
		check_admin_referer( self::NONCE, 'mistsh_cancel_nonce' );
		$run_id = isset( $_POST['run_id'] ) && is_string( $_POST['run_id'] ) ? sanitize_text_field( wp_unslash( $_POST['run_id'] ) ) : '';
		$notice = array();
		if ( ! wp_is_uuid( $run_id, 4 ) || ! Scanner::cancel( $run_id ) ) {
			$notice['notice'] = Scanner::public_state()['id'] === $run_id ? 'busy' : 'stale';
		}
		wp_safe_redirect( self::url( 'overview', $notice ) );
		exit;
	}

	public static function ajax(): void {
		if ( ! current_user_can( self::CAPABILITY ) || 'POST' !== sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ?? '' ) ) || ! is_string( $_POST['nonce'] ?? null ) || ! check_ajax_referer( self::NONCE, 'nonce', false ) ) {
			wp_send_json_error( array(), 403 );
		}
		$operation = isset( $_POST['operation'] ) && is_string( $_POST['operation'] ) ? sanitize_key( wp_unslash( $_POST['operation'] ) ) : '';
		$run_id    = isset( $_POST['run_id'] ) && is_string( $_POST['run_id'] ) ? sanitize_text_field( wp_unslash( $_POST['run_id'] ) ) : '';
		if ( in_array( $operation, array( 'advance', 'cancel' ), true ) && ! wp_is_uuid( $run_id, 4 ) ) {
			wp_send_json_error( array(), 400 );
		}
		switch ( $operation ) {
			case 'start':
				if ( ! Scanner::start( 'manual' ) && 'running' !== Scanner::public_state()['status'] ) {
					wp_send_json_error( array(), 409 );
				}
				break;
			case 'advance':
				Scanner::step( $run_id );
				break;
			case 'cancel':
				$cancelled = Scanner::cancel( $run_id );
				break;
			default:
				wp_send_json_error( array(), 400 );
		}
		$state = Scanner::public_state();
		if ( 'start' !== $operation && $state['id'] !== $run_id ) {
			wp_send_json_error( array( 'code' => 'mistsh_stale_scan' ), 409 );
		}
		if ( 'cancel' === $operation && ! $cancelled && 'running' === $state['status'] ) {
			wp_send_json_error( array(), 409 );
		}
		wp_send_json_success( $state );
	}
}
