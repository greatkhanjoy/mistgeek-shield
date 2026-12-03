<?php
/**
 * Inventory and update checks using WordPress's package metadata.
 *
 * @package MistGeekShield
 */

namespace MistGeek\Shield;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Inventory {
	public static function core(): array {
		$version     = get_bloginfo( 'version' );
		$updates     = get_site_transient( 'update_core' );
		$checked     = $updates->version_checked ?? '';
		$offers      = self::fresh( $updates ) && $version === $checked ? (array) ( $updates->updates ?? array() ) : array();
		$series      = array_slice( explode( '.', $version ), 0, 2 );
		$maintenance = '';
		$major       = '';
		$current     = false;
		foreach ( $offers as $offer ) {
			$candidate = $offer->current ?? '';
			$response  = $offer->response ?? '';
			if ( ! is_string( $candidate ) || ! preg_match( '/\A[0-9]+(?:\.[0-9]+){1,3}\z/', $candidate ) ) {
				continue;
			}
			if ( 'latest' === $response && version_compare( $candidate, $version, '==' ) ) {
				$current = true;
			}
			if ( ! in_array( $response, array( 'upgrade', 'autoupdate' ), true ) || ! version_compare( $candidate, $version, '>' ) ) {
				continue;
			}
			$candidate_series = array_slice( explode( '.', $candidate ), 0, 2 );
			if ( $series === $candidate_series ) {
				$maintenance = '' === $maintenance || version_compare( $candidate, $maintenance, '>' ) ? $candidate : $maintenance;
			} else {
				$major = '' === $major || version_compare( $candidate, $major, '>' ) ? $candidate : $major;
			}
		}
		if ( '' !== $maintenance || '' !== $major ) {
			return Reports::finding(
				'updates',
				'' !== $maintenance ? 'high' : 'medium',
				'' !== $maintenance ? __( 'WordPress maintenance update available', 'mistgeek-shield' ) : __( 'WordPress update available', 'mistgeek-shield' ),
				/* translators: 1: installed WordPress version, 2: available WordPress version. */
				sprintf( __( 'Installed %1$s. Available %2$s.', 'mistgeek-shield' ), $version, '' !== $maintenance ? $maintenance : $major ),
				__( 'Review the update in WordPress and make a backup before updating.', 'mistgeek-shield' ),
				array(),
				'updates'
			);
		}
		if ( $current ) {
			return Reports::finding( 'updates', 'passed', __( 'WordPress is up to date', 'mistgeek-shield' ), $version );
		}
		return Reports::finding( 'updates', 'skipped', __( 'WordPress update status unavailable', 'mistgeek-shield' ), $version, __( 'Check WordPress Updates for the latest release information.', 'mistgeek-shield' ), array(), 'updates' );
	}

	public static function packages( string $type ): array {
		$plugins   = 'plugin' === $type;
		$cache     = get_site_transient( $plugins ? 'update_plugins' : 'update_themes' );
		$updates   = (array) ( $cache->response ?? array() );
		$no_update = (array) ( $cache->no_update ?? array() );
		$list      = array();
		if ( $plugins ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
			$active = array_fill_keys( (array) get_option( 'active_plugins', array() ), true );
			foreach ( get_plugins() as $id => $data ) {
				$list[ $id ] = array( $data['Name'], $data['Version'], $data['UpdateURI'], $data['PluginURI'], isset( $active[ $id ] ) );
			}
		} else {
			$active = array( get_stylesheet(), get_template() );
			foreach ( wp_get_themes() as $id => $theme ) {
				$list[ $id ] = array( $theme->get( 'Name' ), $theme->get( 'Version' ), $theme->get( 'UpdateURI' ), $theme->get( 'ThemeURI' ), in_array( $id, $active, true ) );
			}
		}

		$items = array();
		$fresh = self::fresh( $cache );
		foreach ( $list as $id => $package ) {
			list( $name, $version, $update_uri, $product_uri, $active ) = $package;
			$name     = sanitize_text_field( $name );
			$record   = (array) ( $updates[ $id ] ?? $no_update[ $id ] ?? array() );
			$verified = $fresh && isset( $cache->checked[ $id ] ) && (string) $cache->checked[ $id ] === (string) $version;
			$slug     = self::directory_slug( $type, (string) $id, (string) $update_uri, (string) $product_uri, $record );
			$items[]  = array(
				'type'    => $type,
				'slug'    => $slug,
				'name'    => '' === $name ? $id : $name,
				'version' => sanitize_text_field( $version ),
				'latest'  => $verified ? sanitize_text_field( (string) ( $record['new_version'] ?? '' ) ) : '',
				'active'  => $active,
			);
		}
		return $plugins ? array_merge( $items, self::site_plugins() ) : $items;
	}

	private static function site_plugins(): array {
		$items   = array();
		$sources = array(
			'must-use' => get_mu_plugins(),
			'drop-in'  => get_dropins(),
		);
		foreach ( $sources as $kind => $files ) {
			foreach ( $files as $id => $data ) {
				$name    = sanitize_text_field( $data['Name'] );
				$items[] = array(
					'type'    => 'plugin',
					'kind'    => $kind,
					'slug'    => '',
					'name'    => '' === $name ? $id : $name,
					'version' => sanitize_text_field( $data['Version'] ),
					'latest'  => '',
					'active'  => true,
				);
			}
		}
		return $items;
	}

	private static function fresh( mixed $cache ): bool {
		return is_object( $cache ) && (int) ( $cache->last_checked ?? 0 ) >= time() - 2 * DAY_IN_SECONDS;
	}

	public static function lookup_key( array $package ): string {
		return $package['type'] . ':' . $package['slug'];
	}

	/** Start after the previous request, so a fixed lookup budget covers large sites over multiple scans. */
	public static function lookup_offset( array $packages, string $previous ): int {
		foreach ( $packages as $index => $package ) {
			if ( self::lookup_key( $package ) === $previous ) {
				return ( $index + 1 ) % count( $packages );
			}
		}
		return 0;
	}

	private static function directory_slug( string $type, string $id, string $update_uri, string $product_uri, array $record ): string {
		$section = 'plugin' === $type ? 'plugins' : 'themes';
		if ( '' !== $update_uri && 'wordpress.org' !== wp_parse_url( $update_uri, PHP_URL_HOST ) ) {
			return '';
		}
		foreach ( array( $update_uri, $product_uri, (string) ( $record['url'] ?? '' ), (string) ( $record['id'] ?? '' ) ) as $uri ) {
			if ( 'wordpress.org' === wp_parse_url( $uri, PHP_URL_HOST ) && preg_match( '~^/' . $section . '/([a-z0-9-]+)/?$~D', (string) wp_parse_url( $uri, PHP_URL_PATH ), $match ) ) {
				return $match[1];
			}
		}
		$zip       = (string) ( $record['package'] ?? '' );
		$candidate = 'plugin' === $type ? (string) ( $record['slug'] ?? '' ) : $id;
		if ( 'downloads.wordpress.org' === wp_parse_url( $zip, PHP_URL_HOST ) && preg_match( '/\A[a-z0-9-]+\z/', $candidate ) ) {
			return $candidate;
		}
		return '';
	}

	public static function summarize( array $items, string $type ): array {
		$is_plugin = 'plugin' === $type;
		$pending   = array();
		$inactive  = array();
		$unknown   = 0;
		$inventory = array();

		foreach ( $items as $item ) {
			if ( '' === $item['version'] || '' === $item['latest'] ) {
				++$unknown;
			} elseif ( version_compare( $item['version'], $item['latest'], '<' ) ) {
				/* translators: 1: package name, 2: installed version, 3: available version. */
				$pending[] = sprintf( __( '%1$s (%2$s → %3$s)', 'mistgeek-shield' ), $item['name'], $item['version'], $item['latest'] );
			}
			if ( ! $item['active'] ) {
				$inactive[] = $item['name'];
			}
			if ( count( $inventory ) < 50 ) {
				$inventory[] = self::describe( $item );
			}
		}

		$findings = array();
		if ( $inventory ) {
			$findings[] = Reports::finding( 'updates', 'info', $is_plugin ? __( 'Installed plugins', 'mistgeek-shield' ) : __( 'Installed themes', 'mistgeek-shield' ), __( 'Installed versions and update information from WordPress. Showing up to 50 items.', 'mistgeek-shield' ), '', $inventory, $is_plugin ? 'plugins' : 'themes' );
		}
		if ( $pending ) {
			$findings[] = Reports::finding(
				'updates',
				'medium',
				$is_plugin ? __( 'Plugin updates available', 'mistgeek-shield' ) : __( 'Theme updates available', 'mistgeek-shield' ),
				/* translators: %s: number of packages. */
				sprintf( _n( '%s installed package has an update.', '%s installed packages have updates.', count( $pending ), 'mistgeek-shield' ), number_format_i18n( count( $pending ) ) ),
				__( 'Review the changelog and back up the site before updating through WordPress.', 'mistgeek-shield' ),
				array_slice( $pending, 0, 25 ),
				'updates'
			);
		} elseif ( $items && $unknown < count( $items ) ) {
			$findings[] = Reports::finding( 'updates', 'passed', $is_plugin ? __( 'No plugin updates in current metadata', 'mistgeek-shield' ) : __( 'No theme updates in current metadata', 'mistgeek-shield' ), __( 'Based on the packages with current update information.', 'mistgeek-shield' ) );
		}

		if ( $unknown ) {
			$findings[] = Reports::finding(
				'updates',
				'skipped',
				$is_plugin ? __( 'Some plugin update data was unavailable', 'mistgeek-shield' ) : __( 'Some theme update data was unavailable', 'mistgeek-shield' ),
				/* translators: %s: number of packages. */
				sprintf( _n( 'WordPress had no current update information for %s package.', 'WordPress had no current update information for %s packages.', $unknown, 'mistgeek-shield' ), number_format_i18n( $unknown ) ),
				__( 'Refresh WordPress Updates and check the vendor for privately distributed software.', 'mistgeek-shield' ),
				array(),
				'updates'
			);
		}

		if ( $inactive ) {
			$findings[] = Reports::finding(
				'configuration',
				'info',
				$is_plugin ? __( 'Inactive plugins installed', 'mistgeek-shield' ) : __( 'Inactive themes installed', 'mistgeek-shield' ),
				/* translators: %s: number of inactive installed packages. */
				sprintf( _n( '%s installed package is inactive.', '%s installed packages are inactive.', count( $inactive ), 'mistgeek-shield' ), number_format_i18n( count( $inactive ) ) ),
				$is_plugin ? __( 'Remove plugins you no longer need through WordPress.', 'mistgeek-shield' ) : __( 'Keep a trusted fallback theme and remove themes you no longer need.', 'mistgeek-shield' ),
				array_slice( $inactive, 0, 25 ),
				$is_plugin ? 'plugins' : 'themes'
			);
		}
		return $findings;
	}

	private static function describe( array $item ): string {
		$label = match ( $item['kind'] ?? '' ) {
			'must-use' => __( 'Must-use plugin', 'mistgeek-shield' ),
			'drop-in'  => __( 'Drop-in file', 'mistgeek-shield' ),
			default    => $item['active'] ? __( 'Active', 'mistgeek-shield' ) : __( 'Inactive', 'mistgeek-shield' ),
		};
		/* translators: %s: installed software version. */
		$version = '' !== $item['version'] ? sprintf( __( 'Installed %s', 'mistgeek-shield' ), $item['version'] ) : __( 'Version unavailable', 'mistgeek-shield' );
		/* translators: %s: version offered by the update provider. */
		$latest = '' !== $item['latest'] ? sprintf( __( 'Latest reported %s', 'mistgeek-shield' ), $item['latest'] ) : __( 'Update data unavailable', 'mistgeek-shield' );
		return implode( ' · ', array( $item['name'], $label, $version, $latest ) );
	}
}
