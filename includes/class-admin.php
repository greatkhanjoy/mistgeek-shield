<?php
/**
 * Admin screens, navigation, and localized assets.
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
		add_filter( 'plugin_action_links_' . plugin_basename( MISTSH_FILE ), array( self::class, 'plugin_links' ) );
		Admin_Actions::register();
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
				'url'             => admin_url( 'admin-ajax.php' ),
				'nonce'           => wp_create_nonce( self::NONCE ),
				'overview'        => self::url(),
				'malwareUrl'      => self::url( 'malware' ),
				'starting'        => __( 'Starting scan…', 'mistgeek-shield' ),
				'startingMalware' => __( 'Starting full website malware scan…', 'mistgeek-shield' ),
				'complete'        => __( 'Scan completed. Refreshing view…', 'mistgeek-shield' ),
				'failed'          => __( 'The scan stopped before it could finish. Run it again to retry.', 'mistgeek-shield' ),
				'cancelled'       => __( 'Scan cancelled.', 'mistgeek-shield' ),
				'offline'         => __( 'The server could not be reached. Refresh this page to reconnect to the scan.', 'mistgeek-shield' ),
				'expired'         => __( 'This session can no longer run scans. Refresh the page or sign in again.', 'mistgeek-shield' ),
				'busy'            => __( 'A scan step is busy. Please try again in a moment.', 'mistgeek-shield' ),
				'stale'           => __( 'This tab was showing a different scan. Refresh the dashboard to see the current scan.', 'mistgeek-shield' ),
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
			'protection'  => self::url( 'protection' ),
			default       => '',
		};
	}

	public static function render(): void {
		self::authorize();
		$tabs = array(
			'overview'   => array( __( 'Overview', 'mistgeek-shield' ), 'dashboard' ),
			'findings'   => array( __( 'Health Findings', 'mistgeek-shield' ), 'heart' ),
			'malware'    => array( __( 'Malware Scanner', 'mistgeek-shield' ), 'shield' ),
			'sessions'   => array( __( 'Sessions & Audit', 'mistgeek-shield' ), 'visibility' ),
			'protection' => array( __( 'Protection', 'mistgeek-shield' ), 'lock' ),
			'settings'   => array( __( 'Settings', 'mistgeek-shield' ), 'admin-generic' ),
		);
		$view = self::query( 'view' );
		if ( 'activity' === $view ) {
			$view = 'sessions';
		}
		$view     = isset( $tabs[ $view ] ) ? $view : 'overview';
		$history  = in_array( $view, array( 'overview', 'findings' ), true ) ? Store::history() : array();
		$selected = self::query( 'scan' );
		if ( 'findings' !== $view || ! wp_is_uuid( $selected ) ) {
			$selected = '';
		}
		$report = in_array( $view, array( 'overview', 'findings' ), true ) ? Store::report( $selected ) : array();
		$state  = Scanner::public_state();
		$mstate = Malware_Scanner::public_state();
		$notice = self::query( 'notice' );
		include MISTSH_PATH . 'views/dashboard.php';
	}

	public static function query( string $key ): string {
		// Read-only view state. Admin::render() verifies manage_options.
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		return isset( $_GET[ $key ] ) && is_string( $_GET[ $key ] ) ? sanitize_key( wp_unslash( $_GET[ $key ] ) ) : '';
	}

	public static function query_text( string $key ): string {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		return isset( $_GET[ $key ] ) && is_string( $_GET[ $key ] ) ? sanitize_text_field( wp_unslash( $_GET[ $key ] ) ) : '';
	}

	public static function query_int( string $key, int $default = 1 ): int {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		return isset( $_GET[ $key ] ) ? max( 1, (int) $_GET[ $key ] ) : $default;
	}

	public static function authorize(): void {
		if ( ! current_user_can( self::CAPABILITY ) ) {
			wp_die( esc_html__( 'Your account does not have permission to manage MistGeek Shield.', 'mistgeek-shield' ), '', array( 'response' => 403 ) );
		}
	}

	public static function require_post(): void {
		if ( 'POST' !== sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ?? '' ) ) ) {
			wp_die( esc_html__( 'Submit this action from the MistGeek Shield dashboard.', 'mistgeek-shield' ), '', array( 'response' => 405 ) );
		}
	}
}
