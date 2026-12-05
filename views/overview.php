<?php
/**
 * Scan overview and onboarding.
 *
 * @package MistGeekShield
 */

namespace MistGeek\Shield;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- View variables are local to Admin::render().

$running   = 'running' === $state['status'];
$counts    = $report['counts'] ?? array();
$critical  = (int) ( $counts['critical'] ?? 0 );
$attention = $critical + (int) ( $counts['high'] ?? 0 ) + (int) ( $counts['medium'] ?? 0 ) + (int) ( $counts['low'] ?? 0 );
$score     = $report ? min( 100, max( 0, (int) $report['score'] ) ) : 0;
$lead      = __( 'Run your first health scan', 'mistgeek-shield' );
$summary   = __( 'Get a clear picture of your WordPress installation, including software updates, administrator accounts, site configuration, and performance settings.', 'mistgeek-shield' );
$alerts    = Store::settings()['login'] ? Store::activity( 'login_limited' ) : array();
if ( $report ) {
	if ( $attention ) {
		$lead = __( 'Your site needs attention', 'mistgeek-shield' );
	} elseif ( ! empty( $counts['skipped'] ) ) {
		$lead = __( 'Some checks need more information', 'mistgeek-shield' );
	} else {
		$lead = __( 'Completed checks look good', 'mistgeek-shield' );
	}
	/* translators: %s: date and time of the latest completed scan. */
	$summary = sprintf( __( 'Last scan on %s. See the report for recommended actions and checks that were unavailable.', 'mistgeek-shield' ), wp_date( get_option( 'date_format' ) . ', ' . get_option( 'time_format' ), $report['finished'] ) );
}
?>
<section class="mistsh-hero" aria-labelledby="mistsh-hero-heading">
	<div class="mistsh-hero-body">
		<p class="mistsh-eyebrow"><?php esc_html_e( 'Website Doctor', 'mistgeek-shield' ); ?></p>
		<h2 id="mistsh-hero-heading"><?php echo esc_html( $lead ); ?></h2>
		<p class="mistsh-hero-copy"><?php echo esc_html( $summary ); ?></p>
		<div class="mistsh-actions">
			<form id="mistsh-scan-form" method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" data-status="<?php echo esc_attr( $state['status'] ); ?>" data-wait="<?php echo esc_attr( $state['wait'] ); ?>" data-run-id="<?php echo esc_attr( $state['id'] ); ?>">
				<input type="hidden" name="action" value="mistsh_start_scan">
				<?php wp_nonce_field( Admin::NONCE ); ?>
				<button type="submit" class="mistsh-button mistsh-button-mint" <?php disabled( $running ); ?>><span class="dashicons dashicons-search" aria-hidden="true"></span><?php esc_html_e( 'Run health scan', 'mistgeek-shield' ); ?></button>
			</form>
			<?php if ( $report ) : ?>
				<a class="mistsh-button mistsh-button-glass" href="<?php echo esc_url( Admin::url( 'findings', $attention ? array( 'status' => 'attention' ) : array() ) ); ?>"><?php echo $attention ? esc_html__( 'Review issues', 'mistgeek-shield' ) : esc_html__( 'View report', 'mistgeek-shield' ); ?></a>
			<?php endif; ?>
		</div>
	</div>
	<div class="mistsh-gauge" style="--mistsh-score: <?php echo esc_attr( $score ); ?>%">
		<div class="mistsh-gauge-core">
			<strong><?php echo $report ? esc_html( number_format_i18n( $score ) ) : '—'; ?></strong>
			<span><?php echo $report ? esc_html__( 'Health score / 100', 'mistgeek-shield' ) : esc_html__( 'Awaiting scan', 'mistgeek-shield' ); ?></span>
		</div>
	</div>
</section>
<section class="mistsh-card mistsh-progress" id="mistsh-progress-card" <?php echo $running ? '' : 'hidden'; ?>>
	<div class="mistsh-progress-row">
		<label id="mistsh-stage-label" for="mistsh-progress-bar" aria-live="polite"><?php echo esc_html( $state['label'] ); ?></label>
		<form id="mistsh-cancel-form" method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
			<input type="hidden" name="action" value="mistsh_cancel_scan">
			<input type="hidden" name="run_id" value="<?php echo esc_attr( $state['id'] ); ?>">
			<?php wp_nonce_field( Admin::NONCE, 'mistsh_cancel_nonce', false ); ?>
			<button type="submit" id="mistsh-cancel" class="mistsh-text-button"><?php esc_html_e( 'Cancel scan', 'mistgeek-shield' ); ?></button>
		</form>
	</div>
	<progress id="mistsh-progress-bar" max="100" value="<?php echo esc_attr( $state['progress'] ); ?>"></progress>
</section>
<div id="mistsh-scan-message" role="status" aria-live="polite" class="mistsh-notice" <?php echo in_array( $state['status'], array( 'failed', 'cancelled' ), true ) ? '' : 'hidden'; ?>>
	<?php if ( 'failed' === $state['status'] ) : ?>
		<?php esc_html_e( 'The scan stopped before it could finish. Run it again to retry.', 'mistgeek-shield' ); ?>
	<?php elseif ( 'cancelled' === $state['status'] ) : ?>
		<?php esc_html_e( 'Scan cancelled.', 'mistgeek-shield' ); ?>
	<?php endif; ?>
</div>
<noscript><p class="mistsh-notice"><?php esc_html_e( 'WordPress runs queued scans in the background. Refresh the overview to check progress.', 'mistgeek-shield' ); ?></p></noscript>
<?php if ( (int) ( $alerts[0]['occurred'] ?? 0 ) >= time() - DAY_IN_SECONDS ) : ?>
	<p class="mistsh-notice">
		<?php esc_html_e( 'Login protection limited repeated sign-in failures in the last 24 hours.', 'mistgeek-shield' ); ?>
		<a href="<?php echo esc_url( Admin::url( 'activity', array( 'event' => 'login_limited' ) ) ); ?>"><?php esc_html_e( 'View login activity', 'mistgeek-shield' ); ?></a>
	</p>
<?php endif; ?>
<?php if ( $report ) : ?>
	<section class="mistsh-stat-grid" aria-label="<?php esc_attr_e( 'Scan totals', 'mistgeek-shield' ); ?>">
		<?php
		$stats = array(
			array( __( 'Critical issues', 'mistgeek-shield' ), $critical, 'critical', 'warning' ),
			array( __( 'Other issues', 'mistgeek-shield' ), $attention - $critical, 'attention', 'flag' ),
			array( __( 'Passed checks', 'mistgeek-shield' ), $counts['passed'], 'passed', 'yes-alt' ),
			array( __( 'Unchecked', 'mistgeek-shield' ), $counts['skipped'], 'skipped', 'minus' ),
		);
		foreach ( $stats as list( $label, $value, $kind, $icon ) ) :
			?>
			<a class="mistsh-card mistsh-stat" href="<?php echo esc_url( Admin::url( 'findings', array( 'status' => 'attention' === $kind ? 'warnings' : $kind ) ) ); ?>">
				<span class="mistsh-stat-icon mistsh-tone-<?php echo esc_attr( $kind ); ?> dashicons dashicons-<?php echo esc_attr( $icon ); ?>" aria-hidden="true"></span>
				<span class="mistsh-stat-label"><?php echo esc_html( $label ); ?></span>
				<strong><?php echo esc_html( number_format_i18n( $value ) ); ?></strong>
			</a>
		<?php endforeach; ?>
	</section>
	<div class="mistsh-overview-grid">
		<section class="mistsh-card mistsh-home-section">
			<h3><?php esc_html_e( 'Score breakdown', 'mistgeek-shield' ); ?></h3>
			<?php foreach ( Reports::categories() as $key => $category ) : ?>
				<?php $category_score = $report['categories'][ $key ] ?? null; ?>
				<div class="mistsh-score-row">
					<label for="mistsh-score-<?php echo esc_attr( $key ); ?>"><?php echo esc_html( $category ); ?></label>
					<?php if ( null !== $category_score ) : ?>
						<meter id="mistsh-score-<?php echo esc_attr( $key ); ?>" min="0" max="100" value="<?php echo esc_attr( $category_score ); ?>"><?php echo esc_html( number_format_i18n( $category_score ) ); ?></meter>
						<strong><?php echo esc_html( number_format_i18n( $category_score ) ); ?></strong>
					<?php else : ?>
						<span id="mistsh-score-<?php echo esc_attr( $key ); ?>" class="mistsh-unscored"><?php esc_html_e( 'Unchecked', 'mistgeek-shield' ); ?></span>
					<?php endif; ?>
				</div>
			<?php endforeach; ?>
		</section>
		<section class="mistsh-card mistsh-home-section">
			<h3><?php esc_html_e( 'Scan history', 'mistgeek-shield' ); ?></h3>
			<ul class="mistsh-timeline">
				<?php foreach ( array_slice( $history, 0, 5 ) as $past ) : ?>
					<li><a href="<?php echo esc_url( Admin::url( 'findings', array( 'scan' => $past['run_id'] ) ) ); ?>"><span><?php echo esc_html( wp_date( get_option( 'date_format' ) . ', ' . get_option( 'time_format' ), (int) $past['finished'] ) ); ?></span><strong><?php echo esc_html( number_format_i18n( (int) $past['score'] ) ); ?> <span aria-hidden="true">→</span></strong></a></li>
				<?php endforeach; ?>
			</ul>
		</section>
	</div>
<?php else : ?>
	<div class="mistsh-overview-grid mistsh-first-run">
		<section class="mistsh-card mistsh-home-section">
			<h3><?php esc_html_e( 'What the scan covers', 'mistgeek-shield' ); ?></h3>
			<p><?php esc_html_e( 'Review WordPress, plugins, themes, administrator accounts, and configuration. Use the results to decide what to fix first.', 'mistgeek-shield' ); ?></p>
		</section>
		<section class="mistsh-card mistsh-home-section">
			<h3><?php esc_html_e( 'Extend your coverage', 'mistgeek-shield' ); ?></h3>
			<p><?php esc_html_e( 'Enable official core checksums and published vulnerability lookups in Settings.', 'mistgeek-shield' ); ?></p>
			<a href="<?php echo esc_url( Admin::url( 'settings' ) ); ?>"><?php esc_html_e( 'Open settings', 'mistgeek-shield' ); ?></a>
		</section>
	</div>
<?php endif; ?>
