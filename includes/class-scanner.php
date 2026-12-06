<?php
/**
 * Resumable security and health scan orchestration.
 *
 * @package MistGeekShield
 */

namespace MistGeek\Shield;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Scanner {
	public const DAILY_HOOK = 'mistsh_daily_scan';
	public const STEP_HOOK  = 'mistsh_scan_step';
	private const STAGES    = array( 'configuration', 'plugins', 'themes', 'accounts', 'health', 'integrity', 'directory', 'advisories', 'complete' );

	public static function start( string $trigger ): bool {
		if ( ! Store::lock() ) {
			return false;
		}
		try {
			if ( self::active( self::state() ) ) {
				self::queue( 1 );
				return false;
			}
			$job = array(
				'id'               => wp_generate_uuid4(),
				'trigger'          => $trigger,
				'status'           => 'running',
				'stage'            => 0,
				'cursor'           => 0,
				'due'              => time(),
				'touched'          => time(),
				'findings'         => array(),
				'inventory'        => array(),
				'inventory_totals' => array(),
				'integrity'        => array(),
			);
			if ( ! update_option( Store::STATE, $job, false ) ) {
				return false;
			}
			self::queue( 1 );
			return true;
		} finally {
			Store::unlock();
		}
	}

	public static function daily(): void {
		Store::prune();
		if ( Store::settings()['daily'] ) {
			self::start( 'scheduled' );
		}
	}

	public static function resume(): void {
		if ( self::active( self::state() ) ) {
			self::queue( 1 );
		}
	}

	public static function state(): array {
		return (array) get_option( Store::STATE, array() );
	}

	private static function active( array $job ): bool {
		return 'running' === ( $job['status'] ?? '' ) && ( $job['touched'] ?? 0 ) >= time() - 6 * HOUR_IN_SECONDS;
	}

	public static function public_state(): array {
		$job     = self::state();
		$stage   = self::STAGES[ $job['stage'] ?? 0 ] ?? 'complete';
		$status  = $job['status'] ?? 'idle';
		$labels  = array(
			'configuration' => __( 'Checking WordPress configuration', 'mistgeek-shield' ),
			'plugins'       => __( 'Checking installed plugins', 'mistgeek-shield' ),
			'themes'        => __( 'Checking installed themes', 'mistgeek-shield' ),
			'accounts'      => __( 'Reviewing administrator accounts', 'mistgeek-shield' ),
			'health'        => __( 'Checking site health', 'mistgeek-shield' ),
			'integrity'     => __( 'Verifying WordPress core files', 'mistgeek-shield' ),
			'directory'     => __( 'Checking package maintenance dates', 'mistgeek-shield' ),
			'advisories'    => __( 'Checking published vulnerability advisories', 'mistgeek-shield' ),
			'complete'      => __( 'Saving the report', 'mistgeek-shield' ),
		);
		$partial = 0;
		$total   = 0;
		if ( 'integrity' === $stage ) {
			$total = $job['core_total'] ?? 0;
		} elseif ( 'directory' === $stage ) {
			$total = count( $job['inventory'] ?? array() );
		} elseif ( 'advisories' === $stage ) {
			$total = count( $job['advisory_packages'] ?? array() );
		}
		if ( $total ) {
			$partial = min( 0.99, $job['cursor'] / $total );
			/* translators: 1: scan stage, 2: items processed, 3: items queued. */
			$labels[ $stage ] = sprintf( __( '%1$s (%2$s of %3$s processed)', 'mistgeek-shield' ), $labels[ $stage ], number_format_i18n( $job['cursor'] ), number_format_i18n( $total ) );
		}
		if ( 'running' === $status && ! self::active( $job ) ) {
			$status = 'failed';
		}
		return array(
			'id'       => $job['id'] ?? '',
			'status'   => $status,
			'label'    => $labels[ $stage ],
			'progress' => 'complete' === $status ? 100 : (int) floor( ( ( $job['stage'] ?? 0 ) + $partial ) * 100 / count( self::STAGES ) ),
			'wait'     => min( 15, max( 0, ( $job['due'] ?? 0 ) - time() ) ),
		);
	}

	public static function cancel( string $run_id ): bool {
		if ( ! Store::lock() ) {
			return false;
		}
		try {
			$job = self::state();
			if ( 'running' !== ( $job['status'] ?? '' ) || ( $job['id'] ?? '' ) !== $run_id ) {
				return false;
			}
			return self::finish( $job, 'cancelled' );
		} finally {
			Store::unlock();
		}
	}

	public static function step( ?string $run_id = null ): void {
		if ( ! Store::lock() ) {
			if ( self::active( self::state() ) ) {
				self::queue( 2 );
			}
			return;
		}
		try {
			$job = self::state();
			if ( 'running' !== ( $job['status'] ?? '' ) || ( null !== $run_id && ( $job['id'] ?? '' ) !== $run_id ) ) {
				return;
			}
			if ( ! self::active( $job ) ) {
				self::finish( $job, 'failed' );
				return;
			}
			if ( $job['due'] > time() ) {
				self::queue( $job['due'] - time() );
				return;
			}
			// WP-Cron removes a single event before invoking it. Keep a retry queued if the worker exits early.
			self::queue( 1 );
			$delay = self::advance( $job );
			if ( null === $delay ) {
				return;
			}
			$job['due']     = time() + $delay;
			$job['touched'] = time();
			update_option( Store::STATE, $job, false );
			self::queue( $delay );
		} catch ( \Throwable $exception ) {
			if ( ! empty( $job['id'] ) ) {
				self::finish( $job, 'failed' );
			}
		} finally {
			Store::unlock();
		}
	}

	private static function advance( array &$job ): ?int {
		$settings = Store::settings();
		switch ( self::STAGES[ $job['stage'] ] ) {
			case 'configuration':
				$job['findings'][] = Inventory::core();
				array_push( $job['findings'], ...Local_Checks::configuration() );
				break;
			case 'plugins':
				self::inventory( $job, 'plugin' );
				break;
			case 'themes':
				self::inventory( $job, 'theme' );
				break;
			case 'accounts':
				array_push( $job['findings'], ...Local_Checks::users() );
				break;
			case 'health':
				array_push( $job['findings'], ...Local_Checks::health() );
				break;
			case 'integrity':
				if ( $settings['checksums'] ) {
					if ( ! isset( $job['core_key'] ) ) {
						$checksums = Core_Integrity::start();
						if ( ! $checksums ) {
							$job['findings'][] = Reports::finding( 'security', 'skipped', __( 'Official core checksums were unavailable', 'mistgeek-shield' ), __( 'WordPress.org did not return checksums for this installation. Try again later.', 'mistgeek-shield' ) );
							break;
						}
						$job['core_key']   = get_bloginfo( 'version' ) . ':' . get_locale();
						$job['core_total'] = count( $checksums );
					}
					if ( ! Core_Integrity::check_batch( $job ) ) {
						return 0;
					}
				} else {
					self::disabled( $job, __( 'Core integrity check is off', 'mistgeek-shield' ) );
				}
				break;
			case 'directory':
				if ( $settings['directory'] ) {
					if ( ! Directory_Checks::batch( $job ) ) {
						return 1;
					}
				} else {
					self::disabled( $job, __( 'Package maintenance lookup is off', 'mistgeek-shield' ), 'updates' );
				}
				break;
			case 'advisories':
				if ( $settings['advisories'] ) {
					if ( ! isset( $job['advisory_packages'] ) ) {
						Advisories::prepare( $job );
					}
					$delay = Advisories::batch( $job, new Nvd_Provider() );
					if ( null !== $delay ) {
						return $delay;
					}
				} else {
					self::disabled( $job, __( 'Vulnerability advisory lookup is off', 'mistgeek-shield' ) );
				}
				break;
			case 'complete':
				$report = Reports::complete( $job );
				if ( ! Store::save_report( $report ) ) {
					self::finish( $job, 'failed' );
					return null;
				}
				self::finish( $job, 'complete' );
				Store::prune();
				return null;
		}
		++$job['stage'];
		$job['cursor'] = 0;
		return 0;
	}

	private static function inventory( array &$job, string $type ): void {
		$items = Inventory::packages( $type );
		array_push( $job['findings'], ...Inventory::summarize( $items, $type ) );
		$job['inventory_totals'][ $type ] = count( $items );
		array_push( $job['inventory'], ...$items );
	}

	private static function disabled( array &$job, string $title, string $category = 'security' ): void {
		$job['findings'][] = Reports::finding( $category, 'skipped', $title, __( 'You can enable this external lookup in Settings.', 'mistgeek-shield' ), '', array(), 'settings' );
	}

	private static function queue( int $delay ): void {
		if ( ! wp_next_scheduled( self::STEP_HOOK ) ) {
			wp_schedule_single_event( time() + max( 1, $delay ), self::STEP_HOOK );
		}
	}

	private static function finish( array $job, string $status ): bool {
		$saved = update_option(
			Store::STATE,
			array(
				'id'      => $job['id'],
				'status'  => $status,
				'stage'   => $job['stage'],
				'touched' => time(),
			),
			false
		);
		if ( ! $saved ) {
			self::queue( 1 );
			return false;
		}
		wp_clear_scheduled_hook( self::STEP_HOOK );
		Store::event( 'scan_' . $status );
		return true;
	}
}
