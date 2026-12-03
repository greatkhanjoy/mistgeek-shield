<?php
/**
 * Plugin lifecycle and hook registration.
 *
 * @package MistGeekShield
 */

namespace MistGeek\Shield;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Plugin {
	public static function register(): void {
		register_activation_hook( MGS_FILE, array( self::class, 'activate' ) );
		register_deactivation_hook( MGS_FILE, array( self::class, 'deactivate' ) );
		add_action( 'plugins_loaded', array( self::class, 'boot' ) );
	}

	public static function activate(): void {
		if ( is_multisite() ) {
			wp_die( esc_html__( 'MistGeek Shield currently supports single-site WordPress installations.', 'mistgeek-shield' ), '', array( 'back_link' => true ) );
		}

		if ( ! Store::install() ) {
			wp_die( esc_html__( 'MistGeek Shield could not initialize its storage. Verify that WordPress can create database tables, then retry activation.', 'mistgeek-shield' ), '', array( 'back_link' => true ) );
		}

		self::schedule();
		Scanner::resume();
	}

	public static function deactivate(): void {
		wp_clear_scheduled_hook( Scanner::STEP_HOOK );
		wp_clear_scheduled_hook( Scanner::DAILY_HOOK );
	}

	public static function schedule(): void {
		if ( ! wp_next_scheduled( Scanner::DAILY_HOOK ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', Scanner::DAILY_HOOK );
		}
	}

	public static function boot(): void {
		if ( is_multisite() ) {
			return;
		}

		add_action( 'admin_init', array( self::class, 'upgrade' ), 5 );
		add_action( Scanner::DAILY_HOOK, array( Scanner::class, 'daily' ) );
		add_action( Scanner::STEP_HOOK, array( Scanner::class, 'step' ), 10, 0 );
		Login::register();
		Privacy::register();
		Admin::register();
	}

	public static function upgrade(): void {
		if ( current_user_can( 'manage_options' ) && MGS_VERSION !== get_option( Store::SCHEMA ) && Store::install() ) {
			self::schedule();
		}
	}
}
