<?php
/**
 * Local configuration, account, database and runtime checks.
 *
 * @package MistGeekShield
 */

namespace MistGeek\Shield;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Local_Checks {
	public static function configuration(): array {
		$https    = 'https' === wp_parse_url( home_url(), PHP_URL_SCHEME ) && 'https' === wp_parse_url( site_url(), PHP_URL_SCHEME );
		$host     = wp_parse_url( home_url(), PHP_URL_HOST );
		$is_local = in_array( wp_get_environment_type(), array( 'local', 'development' ), true ) || in_array( $host, array( 'localhost', '127.0.0.1', '[::1]' ), true );
		$debug    = WP_DEBUG;
		$editor   = ( ! defined( 'DISALLOW_FILE_EDIT' ) || ! DISALLOW_FILE_EDIT ) && ( ! defined( 'DISALLOW_FILE_MODS' ) || ! DISALLOW_FILE_MODS );
		$auto     = ( ! defined( 'AUTOMATIC_UPDATER_DISABLED' ) || ! AUTOMATIC_UPDATER_DISABLED ) && ( ! defined( 'DISALLOW_FILE_MODS' ) || ! DISALLOW_FILE_MODS );
		$minor    = ! defined( 'WP_AUTO_UPDATE_CORE' ) || WP_AUTO_UPDATE_CORE;
		$xmlrpc   = self::xmlrpc();

		return array(
			Reports::finding( 'security', $https ? 'passed' : ( $is_local ? 'info' : 'high' ), $https ? __( 'WordPress URLs use HTTPS', 'mistgeek-shield' ) : __( 'WordPress URLs use HTTP', 'mistgeek-shield' ), __( 'This check reads the configured site and WordPress URLs.', 'mistgeek-shield' ), $https || $is_local ? '' : __( 'Configure a valid TLS certificate and migrate both WordPress URLs to HTTPS.', 'mistgeek-shield' ) ),
			Reports::finding( 'configuration', $debug ? ( $is_local ? 'info' : 'medium' ) : 'passed', $debug ? __( 'WordPress debugging is enabled', 'mistgeek-shield' ) : __( 'WordPress debugging is off', 'mistgeek-shield' ), 'WP_DEBUG', $debug && ! $is_local ? __( 'Disable debugging after troubleshooting and keep logs outside the public web root.', 'mistgeek-shield' ) : '' ),
			Reports::finding( 'configuration', $editor ? 'low' : 'passed', $editor ? __( 'Dashboard file editors are available', 'mistgeek-shield' ) : __( 'Dashboard file editors are disabled', 'mistgeek-shield' ), __( 'The editors can change executable plugin and theme files from the WordPress dashboard.', 'mistgeek-shield' ), $editor ? __( 'Consider setting DISALLOW_FILE_EDIT in wp-config.php.', 'mistgeek-shield' ) : '' ),
			Reports::finding( 'updates', $auto && $minor ? 'passed' : 'medium', $auto && $minor ? __( 'Core automatic updates are allowed by configuration', 'mistgeek-shield' ) : __( 'Core automatic updates are restricted by configuration', 'mistgeek-shield' ), __( 'This check reads WordPress configuration constants. Hosting policies and filters can override update behavior.', 'mistgeek-shield' ), $auto && $minor ? '' : __( 'Confirm your hosting provider applies WordPress security updates or arrange a manual update process.', 'mistgeek-shield' ) ),
			Reports::finding( 'configuration', 'info', $xmlrpc ? __( 'XML-RPC authenticated methods are enabled', 'mistgeek-shield' ) : __( 'XML-RPC authenticated methods are disabled', 'mistgeek-shield' ), __( 'WordPress extensions and publishing tools can use XML-RPC. Usage and unauthenticated methods are outside this check.', 'mistgeek-shield' ), $xmlrpc ? __( 'Review your integrations before changing XML-RPC access.', 'mistgeek-shield' ) : '' ),
			Reports::finding( 'configuration', 'info', __( 'WordPress REST API URL is configured', 'mistgeek-shield' ), get_rest_url(), __( 'Review the permissions of any custom endpoints that expose sensitive site data.', 'mistgeek-shield' ) ),
			Reports::finding( 'configuration', get_option( 'users_can_register' ) ? 'low' : 'passed', get_option( 'users_can_register' ) ? __( 'Public registration is enabled', 'mistgeek-shield' ) : __( 'Public registration is disabled', 'mistgeek-shield' ), __( 'This setting controls the built-in WordPress registration form.', 'mistgeek-shield' ), get_option( 'users_can_register' ) ? __( 'Confirm new accounts receive the minimum role they need.', 'mistgeek-shield' ) : '', array(), 'general' ),
			Reports::finding( 'security', Store::settings()['login'] && ! Login::bypassed() ? 'passed' : 'info', Store::settings()['login'] && ! Login::bypassed() ? __( 'Login rate limiting is enabled', 'mistgeek-shield' ) : __( 'Login rate limiting is off', 'mistgeek-shield' ), __( 'MistGeek Shield can limit repeated failures on the WordPress login form.', 'mistgeek-shield' ), '', array(), 'settings' ),
		);
	}

	private static function xmlrpc(): bool {
		// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- WordPress owns this hook and uses it in wp_xmlrpc_server.
		return (bool) apply_filters( 'xmlrpc_enabled', true );
	}

	public static function users(): array {
		$query      = new \WP_User_Query(
			array(
				'role'        => 'administrator',
				'number'      => 100,
				'count_total' => true,
				'orderby'     => 'ID',
			)
		);
		$admins     = $query->get_results();
		$common     = 0;
		$dormant    = 0;
		$unknown    = 0;
		$recent     = 0;
		$app_access = 0;
		update_meta_cache( 'user', wp_list_pluck( $admins, 'ID' ) );
		foreach ( $admins as $user ) {
			if ( in_array( strtolower( $user->user_login ), array( 'admin', 'administrator', 'root' ), true ) ) {
				++$common;
			}
			$last = (int) get_user_meta( $user->ID, Store::LAST_LOGIN, true );
			if ( ! $last ) {
				++$unknown;
			} elseif ( $last < time() - 180 * DAY_IN_SECONDS ) {
				++$dormant;
			}
			if ( strtotime( $user->user_registered . ' UTC' ) >= time() - 7 * DAY_IN_SECONDS ) {
				++$recent;
			}
			if ( \WP_Application_Passwords::get_user_application_passwords( $user->ID ) ) {
				++$app_access;
			}
		}
		/* translators: 1: administrator count, 2: recently registered count, 3: count with no recorded login, 4: count with application passwords. */
		$detail   = sprintf( __( '%1$s administrators reviewed. Registered in the last week: %2$s. No recorded sign-in: %3$s. Application passwords configured: %4$s.', 'mistgeek-shield' ), number_format_i18n( count( $admins ) ), number_format_i18n( $recent ), number_format_i18n( $unknown ), number_format_i18n( $app_access ) );
		$findings = array(
			Reports::finding( 'security', $common ? 'medium' : 'passed', $common ? __( 'Common administrator username found', 'mistgeek-shield' ) : __( 'Reviewed administrators use uncommon usernames', 'mistgeek-shield' ), $detail, __( 'Keep only the administrator accounts you need and review their application passwords.', 'mistgeek-shield' ), array(), 'users' ),
		);
		if ( $dormant ) {
			$findings[] = Reports::finding( 'security', 'low', __( 'Dormant administrator accounts', 'mistgeek-shield' ), __( 'At least one reviewed administrator last signed in more than 180 days ago.', 'mistgeek-shield' ), __( 'Confirm these accounts still require administrator access.', 'mistgeek-shield' ), array(), 'users' );
		}
		if ( $query->get_total() > count( $admins ) ) {
			$findings[] = Reports::finding( 'security', 'skipped', __( 'Administrator audit reached its scan limit', 'mistgeek-shield' ), __( 'The scan sampled up to 100 administrators. Review the remaining accounts in Users.', 'mistgeek-shield' ), '', array(), 'users' );
		}
		return $findings;
	}

	public static function health(): array {
		global $wpdb;
		$autoload = array_sum( array_map( 'strlen', wp_load_alloptions() ) );
		$cron     = _get_cron_array();
		$events   = 0;
		$overdue  = 0;
		foreach ( $cron as $timestamp => $hooks ) {
			foreach ( $hooks as $hook => $entries ) {
				if ( in_array( $hook, array( Scanner::STEP_HOOK, Scanner::DAILY_HOOK ), true ) ) {
					continue;
				}
				$events += count( $entries );
				if ( $timestamp < time() - HOUR_IN_SECONDS ) {
					$overdue += count( $entries );
				}
			}
		}

		$memory          = wp_convert_hr_to_bytes( WP_MEMORY_LIMIT );
		$low_memory      = $memory > 0 && $memory < 64 * MB_IN_BYTES;
		$autoload_status = $autoload >= 800000 ? 'medium' : 'passed';
		$is_sqlite = Store::is_sqlite();
		$db_bytes  = null;
		if ( $is_sqlite ) {
			if ( defined( 'FQDB' ) && is_string( FQDB ) && is_file( FQDB ) && is_readable( FQDB ) ) {
				$size     = filesize( FQDB );
				$db_bytes = false !== $size ? $size : null;
			}
		} else {
			// WordPress exposes no API for this aggregate. Query metadata for this installation's tables only.
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$db_bytes = $wpdb->get_var( $wpdb->prepare( 'SELECT SUM(DATA_LENGTH + INDEX_LENGTH) FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME LIKE %s', $wpdb->esc_like( $wpdb->prefix ) . '%' ) );
		}
		$db_version = (string) $wpdb->db_version();
		$db_label   = $is_sqlite && '' !== $db_version ? 'SQLite ' . $db_version : $db_version;
		return array(
			Reports::finding( 'health', version_compare( PHP_VERSION, '8.3', '>=' ) ? 'passed' : 'low', __( 'PHP and database runtime', 'mistgeek-shield' ), PHP_VERSION . ' / ' . $db_label, __( 'Plan PHP upgrades with your host and verify extension compatibility on staging.', 'mistgeek-shield' ), array(), 'site-health' ),
			Reports::finding( 'performance', $low_memory ? 'low' : 'passed', __( 'WordPress memory limit', 'mistgeek-shield' ), (string) WP_MEMORY_LIMIT, $low_memory ? __( 'Review available PHP memory with your host if the site encounters memory errors.', 'mistgeek-shield' ) : '' ),
			Reports::finding( 'performance', wp_using_ext_object_cache() ? 'passed' : 'info', wp_using_ext_object_cache() ? __( 'Persistent object cache detected', 'mistgeek-shield' ) : __( 'No persistent object cache detected', 'mistgeek-shield' ), __( 'An object cache can reduce database load on busy sites.', 'mistgeek-shield' ), '', array(), 'site-health' ),
			Reports::finding( 'performance', 'info', __( 'PHP runtime limits', 'mistgeek-shield' ), __( 'Values reported by the current PHP process.', 'mistgeek-shield' ), '', array( 'memory_limit: ' . ini_get( 'memory_limit' ), 'max_execution_time: ' . ini_get( 'max_execution_time' ), 'upload_max_filesize: ' . ini_get( 'upload_max_filesize' ), 'post_max_size: ' . ini_get( 'post_max_size' ), 'max_input_vars: ' . ini_get( 'max_input_vars' ), 'OPcache: ' . ( ini_get( 'opcache.enable' ) ? __( 'Enabled in PHP settings', 'mistgeek-shield' ) : __( 'Disabled in PHP settings', 'mistgeek-shield' ) ) ) ),
			Reports::finding( 'performance', $autoload_status, 'passed' === $autoload_status ? __( 'Autoloaded options are within the recommended size', 'mistgeek-shield' ) : __( 'Autoloaded options may slow page loads', 'mistgeek-shield' ), size_format( $autoload ), 'passed' === $autoload_status ? '' : __( 'Review autoloaded options in Site Health and ask the owning plugin vendor before deleting data.', 'mistgeek-shield' ), array(), 'site-health' ),
			Reports::finding( 'health', is_numeric( $db_bytes ) ? 'info' : 'skipped', __( 'Estimated WordPress database size', 'mistgeek-shield' ), is_numeric( $db_bytes ) ? size_format( (float) $db_bytes, 1 ) : __( 'The database did not return size information.', 'mistgeek-shield' ), '', array(), 'site-health' ),
			Reports::finding(
				'health',
				$overdue ? 'medium' : 'passed',
				$overdue ? __( 'Some WordPress cron events are overdue', 'mistgeek-shield' ) : __( 'No overdue WordPress cron events were found', 'mistgeek-shield' ),
				/* translators: 1: scheduled event count, 2: overdue event count. */
				sprintf( __( 'Scheduled events: %1$s. More than one hour overdue: %2$s.', 'mistgeek-shield' ), number_format_i18n( $events ), number_format_i18n( $overdue ) ),
				$overdue ? __( 'Confirm requests can trigger WP-Cron or that your host runs a system scheduler.', 'mistgeek-shield' ) : '',
				array(),
				'site-health'
			),
		);
	}
}
