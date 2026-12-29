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
		register_activation_hook( MISTSH_FILE, array( self::class, 'activate' ) );
		register_deactivation_hook( MISTSH_FILE, array( self::class, 'deactivate' ) );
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
		wp_clear_scheduled_hook( Malware_Scanner::STEP_HOOK );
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

		if ( ! self::upgrade() ) {
			add_action( 'admin_notices', array( self::class, 'storage_notice' ) );
			return;
		}
		add_action( Scanner::DAILY_HOOK, array( Scanner::class, 'daily' ) );
		add_action( Scanner::STEP_HOOK, array( Scanner::class, 'step' ), 10, 0 );
		add_action( Malware_Scanner::STEP_HOOK, array( Malware_Scanner::class, 'step' ), 10, 0 );
		Hardening::register();
		Audit::register();
		Login::register();
		Privacy::register();
		Admin::register();
	}

	public static function upgrade(): bool {
		if ( Store::ready() ) {
			return true;
		}
		if ( ! Store::install() ) {
			return false;
		}
		self::schedule();
		Scanner::resume();
		return true;
	}

	public static function storage_notice(): void {
		if ( current_user_can( 'manage_options' ) ) {
			printf( '<div class="notice notice-error"><p>%s</p></div>', esc_html__( 'MistGeek Shield could not finish preparing its storage. Retry and check database permissions if the message persists.', 'mistgeek-shield' ) );
		}
	}
}
