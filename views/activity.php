<?php
/**
 * Site-local security activity.
 *
 * @package MistGeekShield
 */

namespace MistGeek\Shield;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- View variables are local to Admin::render().

$event_names = array(
	'scan_complete'  => __( 'Health scan completed', 'mistgeek-shield' ),
	'scan_failed'    => __( 'Health scan stopped', 'mistgeek-shield' ),
	'scan_cancelled' => __( 'Health scan cancelled', 'mistgeek-shield' ),
	'login_limited'  => __( 'Repeated sign-in attempts limited', 'mistgeek-shield' ),
	'admin_login'    => __( 'Administrator signed in', 'mistgeek-shield' ),
	'settings_saved' => __( 'Shield settings saved', 'mistgeek-shield' ),
);
$kind        = self::query( 'event' );
$kind        = isset( $event_names[ $kind ] ) ? $kind : '';
$events      = Store::activity( $kind );
?>
<section class="mistsh-section" aria-labelledby="mistsh-activity-heading">
	<div class="mistsh-section-head">
		<h2 id="mistsh-activity-heading"><?php esc_html_e( 'Security activity', 'mistgeek-shield' ); ?></h2>
		<p><?php esc_html_e( 'Review recent scans, rate-limit alerts, administrator sign-ins, and settings changes.', 'mistgeek-shield' ); ?></p>
	</div>
	<form class="mistsh-card mistsh-filters" method="get" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>">
		<input type="hidden" name="page" value="<?php echo esc_attr( Admin::SLUG ); ?>">
		<input type="hidden" name="view" value="activity">
		<div class="mistsh-filter">
			<label for="mistsh-event-filter"><?php esc_html_e( 'Event type', 'mistgeek-shield' ); ?></label>
			<select id="mistsh-event-filter" name="event">
				<option value=""><?php esc_html_e( 'All event types', 'mistgeek-shield' ); ?></option>
				<?php foreach ( $event_names as $value => $label ) : ?>
					<option value="<?php echo esc_attr( $value ); ?>" <?php selected( $value, $kind ); ?>><?php echo esc_html( $label ); ?></option>
				<?php endforeach; ?>
			</select>
		</div>
		<button class="mistsh-button mistsh-button-dark" type="submit"><?php esc_html_e( 'Apply filter', 'mistgeek-shield' ); ?></button>
	</form>
	<?php if ( $events ) : ?>
		<div class="mistsh-card mistsh-table-wrap">
			<table class="mistsh-table">
				<caption class="screen-reader-text"><?php esc_html_e( 'Latest 50 matching events', 'mistgeek-shield' ); ?></caption>
				<thead><tr><th scope="col"><?php esc_html_e( 'Event', 'mistgeek-shield' ); ?></th><th scope="col"><?php esc_html_e( 'When', 'mistgeek-shield' ); ?></th></tr></thead>
				<tbody>
					<?php foreach ( $events as $event ) : ?>
						<tr>
							<td><?php echo esc_html( $event_names[ $event['kind'] ] ?? __( 'Security event', 'mistgeek-shield' ) ); ?></td>
							<td><time datetime="<?php echo esc_attr( gmdate( DATE_W3C, (int) $event['occurred'] ) ); ?>"><?php echo esc_html( wp_date( get_option( 'date_format' ) . ', ' . get_option( 'time_format' ), (int) $event['occurred'] ) ); ?></time></td>
						</tr>
					<?php endforeach; ?>
				</tbody>
			</table>
		</div>
	<?php else : ?>
		<p class="mistsh-card mistsh-empty"><?php esc_html_e( 'No matching events yet.', 'mistgeek-shield' ); ?></p>
	<?php endif; ?>
</section>
