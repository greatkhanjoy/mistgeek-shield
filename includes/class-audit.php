<?php
/**
 * User session lifecycle tracking (login, device, IP, country, logout) and detailed audit trail.
 *
 * @package MistGeekShield
 */

namespace MistGeek\Shield;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
final class Audit {
	public const SESSION_COOKIE = 'mistsh_sid';

	private const TRACKED_OPTIONS = array(
		'siteurl',
		'home',
		'blogname',
		'admin_email',
		'users_can_register',
		'default_role',
		'permalink_structure',
		'template',
		'stylesheet',
	);

	public static function register(): void {
		add_action( 'wp_login', array( self::class, 'on_login' ), 20, 2 );
		add_action( 'clear_auth_cookie', array( self::class, 'on_logout' ), 5 );
		add_action( 'init', array( self::class, 'heartbeat' ), 20 );

		// User activity hooks ("what he/she did").
		add_action( 'transition_post_status', array( self::class, 'on_post_transition' ), 10, 3 );
		add_action( 'before_delete_post', array( self::class, 'on_post_delete' ), 10, 2 );
		add_action( 'add_attachment', array( self::class, 'on_media_added' ) );
		add_action( 'delete_attachment', array( self::class, 'on_media_deleted' ) );
		add_action( 'activated_plugin', array( self::class, 'on_plugin_activated' ), 10, 2 );
		add_action( 'deactivated_plugin', array( self::class, 'on_plugin_deactivated' ), 10, 2 );
		add_action( 'deleted_plugin', array( self::class, 'on_plugin_deleted' ), 10, 2 );
		add_action( 'switch_theme', array( self::class, 'on_theme_switch' ), 10, 3 );
		add_action( 'upgrader_process_complete', array( self::class, 'on_upgrade_complete' ), 10, 2 );
		add_action( 'user_register', array( self::class, 'on_user_created' ) );
		add_action( 'deleted_user', array( self::class, 'on_user_deleted' ), 10, 3 );
		add_action( 'set_user_role', array( self::class, 'on_role_changed' ), 10, 3 );
		add_action( 'profile_update', array( self::class, 'on_profile_updated' ), 10, 2 );
		add_action( 'updated_option', array( self::class, 'on_option_updated' ), 10, 3 );
	}

	private static function enabled(): bool {
		return ! empty( Store::settings()['audit_enabled'] );
	}

	public static function session_key_from_token( string $token ): string {
		return hash_hmac( 'sha256', $token, wp_salt( 'auth' ) . ':' . get_option( Store::INSTALLATION, '' ) );
	}

	public static function current_session_id(): int {
		global $wpdb;
		if ( ! is_user_logged_in() ) {
			return 0;
		}
		$token = wp_get_session_token();
		if ( '' === $token ) {
			return 0;
		}
		$key = self::session_key_from_token( $token );
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT id FROM %i WHERE session_key = %s AND status = %s LIMIT 1', Store::table( 'sessions' ), $key, 'active' ) );
	}

	public static function on_login( string $username, \WP_User $user ): void {
		global $wpdb;
		if ( ! self::enabled() ) {
			return;
		}
		$token = wp_get_session_token();
		if ( '' === $token ) {
			$token = wp_generate_uuid4();
		}
		$key  = self::session_key_from_token( $token );
		$info = Client_Info::current();
		$now  = time();

		$wpdb->insert(
			Store::table( 'sessions' ),
			array(
				'session_key'  => $key,
				'user_id'      => $user->ID,
				'username'     => substr( $user->user_login, 0, 60 ),
				'ip_address'   => $info['ip'],
				'country'      => $info['country'],
				'country_code' => $info['country_code'],
				'device_type'  => $info['device_type'],
				'browser'      => $info['browser'],
				'os'           => $info['os'],
				'user_agent'   => $info['user_agent'],
				'logged_in'    => $now,
				'last_seen'    => $now,
				'logged_out'   => 0,
				'status'       => 'active',
			),
			array( '%s', '%d', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%d', '%d', '%d', '%s' )
		);
		$session_id = (int) $wpdb->insert_id;
		$label      = $user->user_login . ( '' !== $info['country'] ? ' · ' . $info['country'] : '' );
		self::log( 'auth', 'login', 'user', $label, $info['summary'], 'info', $user, $session_id, $info );
	}

	public static function on_logout(): void {
		global $wpdb;
		$user_id = get_current_user_id();
		$token   = wp_get_session_token();
		if ( ! $user_id || '' === $token ) {
			return;
		}
		$key   = self::session_key_from_token( $token );
		$table = Store::table( 'sessions' );
		$row   = $wpdb->get_row( $wpdb->prepare( 'SELECT id, username FROM %i WHERE session_key = %s LIMIT 1', $table, $key ) );
		$now   = time();
		if ( $row ) {
			$wpdb->update(
				$table,
				array(
					'logged_out' => $now,
					'last_seen'  => $now,
					'status'     => 'logged_out',
				),
				array( 'id' => (int) $row->id ),
				array( '%d', '%d', '%s' ),
				array( '%d' )
			);
			$user = get_userdata( $user_id );
			self::log( 'auth', 'logout', 'user', $row->username, __( 'Signed out', 'mistgeek-shield' ), 'info', $user instanceof \WP_User ? $user : null, (int) $row->id );
		}
	}

	public static function heartbeat(): void {
		global $wpdb;
		if ( ! self::enabled() || ! is_user_logged_in() || wp_doing_cron() || wp_doing_ajax() ) {
			return;
		}
		$token = wp_get_session_token();
		if ( '' === $token ) {
			return;
		}
		$key   = self::session_key_from_token( $token );
		$table = Store::table( 'sessions' );
		$row   = $wpdb->get_row( $wpdb->prepare( 'SELECT id, last_seen FROM %i WHERE session_key = %s AND status = %s LIMIT 1', $table, $key, 'active' ) );
		$now   = time();
		if ( $row ) {
			if ( (int) $row->last_seen < $now - 5 * MINUTE_IN_SECONDS ) {
				$wpdb->update( $table, array( 'last_seen' => $now ), array( 'id' => (int) $row->id ), array( '%d' ), array( '%d' ) );
			}
			return;
		}
		// Ensure sessions that existed before plugin activation/upgrade are tracked too.
		$user = wp_get_current_user();
		if ( $user->ID > 0 ) {
			self::on_login( $user->user_login, $user );
		}
	}

	public static function revoke_session( int $session_id ): bool {
		global $wpdb;
		$table = Store::table( 'sessions' );
		$row   = $wpdb->get_row( $wpdb->prepare( 'SELECT id, user_id, username, status FROM %i WHERE id = %d LIMIT 1', $table, $session_id ) );
		if ( ! $row || 'active' !== $row->status ) {
			return false;
		}
		$manager = \WP_Session_Tokens::get_instance( (int) $row->user_id );
		$manager->destroy_all();
		$now = time();
		$wpdb->update(
			$table,
			array(
				'logged_out' => $now,
				'status'     => 'revoked',
			),
			array(
				'user_id' => (int) $row->user_id,
				'status'  => 'active',
			),
			array( '%d', '%s' ),
			array( '%d', '%s' )
		);
		self::log( 'security', 'session_revoked', 'user', $row->username, __( 'Active sessions terminated by administrator', 'mistgeek-shield' ), 'medium' );
		return true;
	}

	public static function log( string $category, string $action, string $object_type = '', string $object_label = '', string $detail = '', string $severity = 'info', ?\WP_User $user = null, int $session_id = 0, ?array $client_info = null ): void {
		global $wpdb;
		if ( ! self::enabled() && 'security' !== $category && 'auth' !== $category ) {
			return;
		}
		if ( null === $user ) {
			$current = wp_get_current_user();
			$user    = $current->ID > 0 ? $current : null;
		}
		$info = $client_info ?? array(
			'ip'           => Client_Info::ip(),
			'country_code' => '',
			'summary'      => Client_Info::parse_agent( Client_Info::user_agent() )['summary'],
		);
		if ( '' === $info['country_code'] && '' !== $info['ip'] && ! Client_Info::is_private_ip( $info['ip'] ) ) {
			$cache = (array) get_option( Client_Info::GEOIP_CACHE, array() );
			$key   = hash( 'sha256', $info['ip'] );
			if ( isset( $cache[ $key ] ) ) {
				$info['country_code'] = (string) ( $cache[ $key ]['code'] ?? '' );
			}
		}
		if ( 0 === $session_id && $user ) {
			$session_id = self::current_session_id();
		}
		$wpdb->insert(
			Store::table( 'audit' ),
			array(
				'session_id'     => $session_id,
				'user_id'        => $user ? $user->ID : 0,
				'username'       => $user ? substr( $user->user_login, 0, 60 ) : '',
				'ip_address'     => substr( (string) ( $info['ip'] ?? '' ), 0, 45 ),
				'country_code'   => substr( (string) ( $info['country_code'] ?? '' ), 0, 2 ),
				'device_summary' => substr( (string) ( $info['summary'] ?? '' ), 0, 100 ),
				'category'       => substr( sanitize_key( $category ), 0, 30 ),
				'action'         => substr( sanitize_key( $action ), 0, 60 ),
				'object_type'    => substr( sanitize_key( $object_type ), 0, 40 ),
				'object_label'   => substr( sanitize_text_field( $object_label ), 0, 191 ),
				'detail'         => substr( sanitize_text_field( $detail ), 0, 255 ),
				'severity'       => in_array( $severity, array( 'info', 'low', 'medium', 'high', 'critical' ), true ) ? $severity : 'info',
				'occurred'       => time(),
			),
			array( '%d', '%d', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%d' )
		);
	}

	public static function on_post_transition( string $new_status, string $old_status, \WP_Post $post ): void {
		if ( wp_is_post_revision( $post ) || wp_is_post_autosave( $post ) || in_array( $post->post_type, array( 'revision', 'nav_menu_item', 'auto-draft', 'oembed_cache' ), true ) ) {
			return;
		}
		if ( 'auto-draft' === $new_status || 'inherit' === $new_status ) {
			return;
		}
		$action = 'post_updated';
		if ( 'trash' === $new_status && 'trash' !== $old_status ) {
			$action = 'post_trashed';
		} elseif ( 'publish' === $new_status && 'publish' !== $old_status ) {
			$action = 'post_published';
		} elseif ( 'auto-draft' === $old_status || 'new' === $old_status ) {
			$action = 'post_created';
		}
		$title = '' !== $post->post_title ? $post->post_title : '#' . $post->ID;
		self::log( 'content', $action, $post->post_type, $title, $old_status . ' -> ' . $new_status );
	}

	public static function on_post_delete( int $post_id, \WP_Post $post ): void {
		if ( wp_is_post_revision( $post ) || 'auto-draft' === $post->post_status ) {
			return;
		}
		self::log( 'content', 'post_deleted', $post->post_type, '' !== $post->post_title ? $post->post_title : '#' . $post_id, __( 'Permanently deleted', 'mistgeek-shield' ), 'low' );
	}

	public static function on_media_added( int $attachment_id ): void {
		self::log( 'media', 'media_uploaded', 'attachment', get_the_title( $attachment_id ) ?: '#' . $attachment_id, (string) get_post_mime_type( $attachment_id ) );
	}

	public static function on_media_deleted( int $attachment_id ): void {
		self::log( 'media', 'media_deleted', 'attachment', get_the_title( $attachment_id ) ?: '#' . $attachment_id, __( 'Deleted media file', 'mistgeek-shield' ), 'low' );
	}

	public static function on_plugin_activated( string $plugin, bool $network_wide ): void {
		self::log( 'plugins', 'plugin_activated', 'plugin', $plugin, $network_wide ? 'Network' : 'Single site', 'medium' );
	}

	public static function on_plugin_deactivated( string $plugin, bool $network_wide ): void {
		self::log( 'plugins', 'plugin_deactivated', 'plugin', $plugin, $network_wide ? 'Network' : 'Single site', 'medium' );
	}

	public static function on_plugin_deleted( string $plugin, bool $deleted ): void {
		if ( $deleted && plugin_basename( MISTSH_FILE ) !== $plugin ) {
			self::log( 'plugins', 'plugin_deleted', 'plugin', $plugin, __( 'Plugin deleted', 'mistgeek-shield' ), 'medium' );
		}
	}

	public static function on_theme_switch( string $new_name, \WP_Theme $new_theme, \WP_Theme $old_theme ): void {
		self::log( 'themes', 'theme_switched', 'theme', $new_name, $old_theme->get( 'Name' ) . ' -> ' . $new_name, 'medium' );
	}

	public static function on_upgrade_complete( mixed $upgrader, array $hook_extra ): void {
		$type   = (string) ( $hook_extra['type'] ?? 'core' );
		$action = (string) ( $hook_extra['action'] ?? 'update' );
		$items  = (array) ( $hook_extra['plugins'] ?? $hook_extra['themes'] ?? array( 'WordPress core' ) );
		$label  = implode( ', ', array_slice( array_map( 'strval', $items ), 0, 5 ) );
		self::log( in_array( $type, array( 'plugin', 'theme' ), true ) ? $type . 's' : 'settings', $type . '_' . $action . 'd', $type, $label, count( $items ) . ' item(s)', 'info' );
	}

	public static function on_user_created( int $user_id ): void {
		$user = get_userdata( $user_id );
		self::log( 'users', 'user_created', 'user', $user ? $user->user_login : '#' . $user_id, $user ? implode( ', ', $user->roles ) : '', 'medium' );
	}

	public static function on_user_deleted( int $user_id, ?int $reassign, \WP_User $user ): void {
		self::log( 'users', 'user_deleted', 'user', $user->user_login, $reassign ? 'Reassigned to #' . $reassign : 'Content deleted', 'high' );
	}

	public static function on_role_changed( int $user_id, string $role, array $old_roles ): void {
		$user = get_userdata( $user_id );
		self::log( 'users', 'user_role_changed', 'user', $user ? $user->user_login : '#' . $user_id, implode( ', ', $old_roles ) . ' -> ' . $role, 'administrator' === $role ? 'high' : 'medium' );
	}

	public static function on_profile_updated( int $user_id, \WP_User $old_data ): void {
		$user = get_userdata( $user_id );
		self::log( 'users', 'profile_updated', 'user', $user ? $user->user_login : $old_data->user_login, __( 'User profile updated', 'mistgeek-shield' ), 'info' );
	}

	public static function on_option_updated( string $option, mixed $old_value, mixed $value ): void {
		if ( ! in_array( $option, self::TRACKED_OPTIONS, true ) || $old_value === $value ) {
			return;
		}
		self::log( 'settings', 'option_updated', 'option', $option, __( 'Core WordPress option changed', 'mistgeek-shield' ), in_array( $option, array( 'siteurl', 'home', 'admin_email', 'users_can_register', 'default_role' ), true ) ? 'high' : 'medium' );
	}
}
