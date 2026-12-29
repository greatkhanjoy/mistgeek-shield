<?php
/**
 * Connection IP, device/browser/OS detection, and opt-in GeoIP country lookup.
 *
 * @package MistGeekShield
 */

namespace MistGeek\Shield;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Client_Info {
	public const GEOIP_CACHE = 'mistsh_geoip_cache';

	public static function ip(): string {
		$raw = isset( $_SERVER['REMOTE_ADDR'] ) && is_string( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
		$ip  = filter_var( $raw, FILTER_VALIDATE_IP );
		if ( ! $ip ) {
			return '';
		}
		$packed = inet_pton( $ip );
		if ( false !== $packed && str_starts_with( $packed, str_repeat( "\x00", 10 ) . "\xff\xff" ) ) {
			$mapped = inet_ntop( substr( $packed, 12 ) );
			if ( false !== $mapped ) {
				return $mapped;
			}
		}
		return $ip;
	}

	public static function is_private_ip( string $ip ): bool {
		if ( '' === $ip ) {
			return true;
		}
		return false === filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE );
	}

	public static function user_agent(): string {
		$ua = isset( $_SERVER['HTTP_USER_AGENT'] ) && is_string( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';
		return substr( $ua, 0, 255 );
	}

	/** Parse device type, browser, and OS cleanly without third-party dependencies. */
	public static function parse_agent( string $ua ): array {
		if ( '' === $ua ) {
			return array(
				'device_type' => 'Unknown',
				'browser'     => 'Unknown',
				'os'          => 'Unknown',
				'summary'     => __( 'Unknown device', 'mistgeek-shield' ),
			);
		}
		$device = 'Desktop';
		if ( preg_match( '/bot|crawl|spider|slurp|curl|wget|python|postman|wp-cli/i', $ua ) ) {
			$device = 'Bot / CLI';
		} elseif ( preg_match( '/ipad|tablet|playbook|silk/i', $ua ) ) {
			$device = 'Tablet';
		} elseif ( preg_match( '/mobile|iphone|ipod|android.*mobile|windows phone|blackberry/i', $ua ) ) {
			$device = 'Mobile';
		}

		$os = 'Unknown OS';
		if ( preg_match( '/iPhone|iPad|iPod/i', $ua ) ) {
			$os = 'iOS';
		} elseif ( preg_match( '/Android/i', $ua ) ) {
			$os = 'Android';
		} elseif ( preg_match( '/Windows NT 10\.0/i', $ua ) ) {
			$os = 'Windows 10/11';
		} elseif ( preg_match( '/Windows NT/i', $ua ) ) {
			$os = 'Windows';
		} elseif ( preg_match( '/CrOS/i', $ua ) ) {
			$os = 'ChromeOS';
		} elseif ( preg_match( '/Mac OS X|Macintosh/i', $ua ) ) {
			$os = 'macOS';
		} elseif ( preg_match( '/Linux/i', $ua ) ) {
			$os = 'Linux';
		}

		$browser = 'Unknown Browser';
		if ( preg_match( '/Edg\/([\d.]+)/i', $ua, $m ) ) {
			$browser = 'Edge ' . self::major( $m[1] );
		} elseif ( preg_match( '/OPR\/([\d.]+)/i', $ua, $m ) ) {
			$browser = 'Opera ' . self::major( $m[1] );
		} elseif ( preg_match( '/Firefox\/([\d.]+)/i', $ua, $m ) ) {
			$browser = 'Firefox ' . self::major( $m[1] );
		} elseif ( preg_match( '/Chrome\/([\d.]+)/i', $ua, $m ) ) {
			$browser = 'Chrome ' . self::major( $m[1] );
		} elseif ( preg_match( '/Version\/([\d.]+).*Safari/i', $ua, $m ) ) {
			$browser = 'Safari ' . self::major( $m[1] );
		} elseif ( preg_match( '/curl\/([\d.]+)/i', $ua, $m ) ) {
			$browser = 'cURL ' . self::major( $m[1] );
		} elseif ( preg_match( '/WP-CLI/i', $ua ) ) {
			$browser = 'WP-CLI';
		}

		$summary = substr( $browser . ' · ' . $os . ' (' . $device . ')', 0, 100 );
		return array(
			'device_type' => $device,
			'browser'     => $browser,
			'os'          => $os,
			'summary'     => $summary,
		);
	}

	private static function major( string $version ): string {
		$parts = explode( '.', $version );
		return preg_replace( '/[^0-9]/', '', $parts[0] ?? '' );
	}

	/**
	 * Resolve country for an IP. Performs an outbound request only when the admin enables GeoIP.
	 *
	 * @return array{country: string, code: string}
	 */
	public static function country( string $ip ): array {
		if ( '' === $ip ) {
			return array(
				'country' => __( 'Unknown', 'mistgeek-shield' ),
				'code'    => '',
			);
		}
		if ( self::is_private_ip( $ip ) ) {
			return array(
				'country' => __( 'Local / Private Network', 'mistgeek-shield' ),
				'code'    => '',
			);
		}
		if ( empty( Store::settings()['geoip'] ) ) {
			return array(
				'country' => '',
				'code'    => '',
			);
		}
		$cache = (array) get_option( self::GEOIP_CACHE, array() );
		$key   = hash( 'sha256', $ip );
		if ( isset( $cache[ $key ] ) && (int) ( $cache[ $key ]['expires'] ?? 0 ) > time() ) {
			return array(
				'country' => (string) ( $cache[ $key ]['country'] ?? '' ),
				'code'    => (string) ( $cache[ $key ]['code'] ?? '' ),
			);
		}

		$url      = 'https://ipwho.is/' . rawurlencode( $ip ) . '?fields=success,country,country_code';
		$response = wp_safe_remote_get(
			$url,
			array(
				'timeout'             => 3,
				'redirection'         => 0,
				'limit_response_size' => 4096,
				'user-agent'          => 'MistGeekShield/' . MISTSH_VERSION,
			)
		);
		if ( is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			return array(
				'country' => '',
				'code'    => '',
			);
		}
		$data = json_decode( wp_remote_retrieve_body( $response ), true );
		if ( ! is_array( $data ) || empty( $data['success'] ) ) {
			return array(
				'country' => '',
				'code'    => '',
			);
		}
		$code    = strtoupper( preg_replace( '/[^A-Za-z]/', '', (string) ( $data['country_code'] ?? '' ) ) );
		$code    = 2 === strlen( $code ) ? $code : '';
		$country = sanitize_text_field( (string) ( $data['country'] ?? '' ) );
		$result  = array(
			'country' => substr( $country, 0, 80 ),
			'code'    => $code,
		);
		$cache[ $key ] = array(
			'country' => $result['country'],
			'code'    => $result['code'],
			'expires' => time() + WEEK_IN_SECONDS,
		);
		if ( count( $cache ) > 500 ) {
			$cache = array_slice( $cache, -500, null, true );
		}
		update_option( self::GEOIP_CACHE, $cache, false );
		return $result;
	}

	public static function current(): array {
		$ip    = self::ip();
		$ua    = self::user_agent();
		$agent = self::parse_agent( $ua );
		$geo   = self::country( $ip );
		return array(
			'ip'           => $ip,
			'user_agent'   => $ua,
			'device_type'  => $agent['device_type'],
			'browser'      => $agent['browser'],
			'os'           => $agent['os'],
			'summary'      => $agent['summary'],
			'country'      => $geo['country'],
			'country_code' => $geo['code'],
		);
	}
}
