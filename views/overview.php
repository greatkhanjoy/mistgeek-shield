<?php
/**
 * Glassmorphism overview command center.
 *
 * @package MistGeekShield
 */

namespace MistGeek\Shield;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound
$running         = 'running' === $state['status'];
$counts          = $report['counts'] ?? array();
$critical        = (int) ( $counts['critical'] ?? 0 );
$attention       = $critical + (int) ( $counts['high'] ?? 0 ) + (int) ( $counts['medium'] ?? 0 ) + (int) ( $counts['low'] ?? 0 );
$score           = $report ? min( 100, max( 0, (int) $report['score'] ) ) : 0;
$malware_counts  = Malware_Queries::counts();
$active_sessions = Audit_Queries::active_session_count();
$blocked_ips     = Hardening::active_block_count();
$recent_audit    = Audit_Queries::events( array( 'per_page' => 10 ) )['rows'];
$lead            = __( 'Command your WordPress security', 'mistgeek-shield' );
$summary         = __( 'Monitor logins, devices, countries, audit activity, malware threats, and brute-force defense from one glass cockpit.', 'mistgeek-shield' );
if ( $report ) {
	if ( $malware_counts['open'] > 0 ) {
		$lead = __( 'Suspicious items need review', 'mistgeek-shield' );
	} elseif ( $attention > 0 ) {
		$lead = __( 'Your site needs attention', 'mistgeek-shield' );
	} elseif ( ! empty( $counts['skipped'] ) ) {
		$lead = __( 'Some checks need opt-in data', 'mistgeek-shield' );
	} else {
		$lead = __( 'Completed checks look strong', 'mistgeek-shield' );
	}
	/* translators: %s: latest scan timestamp. */
	$summary = sprintf( __( 'Last health scan: %s. Review health findings, malware results, and user session logs below.', 'mistgeek-shield' ), wp_date( get_option( 'date_format' ) . ', ' . get_option( 'time_format' ), (int) $report['finished'] ) );
}
?>
<section class="mistsh-hero mistsh-glass" aria-labelledby="mistsh-hero-heading">
	<div class="mistsh-hero-body">
		<p class="mistsh-eyebrow"><?php esc_html_e( 'Website Security & Health Cockpit', 'mistgeek-shield' ); ?></p>
		<h2 id="mistsh-hero-heading"><?php echo esc_html( $lead ); ?></h2>
		<p class="mistsh-hero-copy"><?php echo esc_html( $summary ); ?></p>
		<div class="mistsh-actions">
			<form id="mistsh-scan-form" method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" data-action="mistsh_scan" data-status="<?php echo esc_attr( $state['status'] ); ?>" data-wait="<?php echo esc_attr( $state['wait'] ); ?>" data-run-id="<?php echo esc_attr( $state['id'] ); ?>">
				<input type="hidden" name="action" value="mistsh_start_scan">
				<?php wp_nonce_field( Admin::NONCE ); ?>
				<button type="submit" class="mistsh-button mistsh-button-mint" <?php disabled( $running ); ?>>
					<span class="dashicons dashicons-search" aria-hidden="true"></span><?php esc_html_e( 'Run Health Scan', 'mistgeek-shield' ); ?>
				</button>
			</form>
			<a class="mistsh-button mistsh-button-glass" href="<?php echo esc_url( Admin::url( 'malware' ) ); ?>">
				<span class="dashicons dashicons-shield" aria-hidden="true"></span><?php esc_html_e( 'Malware Scanner', 'mistgeek-shield' ); ?>
			</a>
			<a class="mistsh-button mistsh-button-glass" href="<?php echo esc_url( Admin::url( 'sessions' ) ); ?>">
				<span class="dashicons dashicons-visibility" aria-hidden="true"></span><?php esc_html_e( 'Sessions & Audit', 'mistgeek-shield' ); ?>
			</a>
		</div>
	</div>
	<div class="mistsh-gauge" style="--mistsh-score: <?php echo esc_attr( $score ); ?>%">
		<div class="mistsh-gauge-core">
			<strong><?php echo $report ? esc_html( number_format_i18n( $score ) ) : '—'; ?></strong>
			<span><?php echo $report ? esc_html__( 'Health / 100', 'mistgeek-shield' ) : esc_html__( 'Awaiting scan', 'mistgeek-shield' ); ?></span>
		</div>
	</div>
</section>

<section class="mistsh-glass mistsh-progress" id="mistsh-progress-card" <?php echo $running ? '' : 'hidden'; ?>>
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

<div id="mistsh-scan-message" role="status" aria-live="polite" class="mistsh-notice <?php echo 'failed' === $state['status'] ? 'mistsh-notice-error' : ''; ?>" <?php echo in_array( $state['status'], array( 'failed', 'cancelled' ), true ) ? '' : 'hidden'; ?>>
	<?php if ( 'failed' === $state['status'] ) : ?>
		<?php esc_html_e( 'The scan stopped before it could finish. Run it again to retry.', 'mistgeek-shield' ); ?>
	<?php elseif ( 'cancelled' === $state['status'] ) : ?>
		<?php esc_html_e( 'Scan cancelled.', 'mistgeek-shield' ); ?>
	<?php endif; ?>
</div>

<section class="mistsh-stat-grid" aria-label="<?php esc_attr_e( 'Security KPIs', 'mistgeek-shield' ); ?>">
	<a class="mistsh-glass mistsh-stat" href="<?php echo esc_url( Admin::url( 'malware' ) ); ?>">
		<span class="mistsh-stat-icon mistsh-tone-<?php echo $malware_counts['open'] > 0 ? 'critical' : 'passed'; ?> dashicons dashicons-shield" aria-hidden="true"></span>
		<span class="mistsh-stat-label"><?php esc_html_e( 'Open Malware Alerts', 'mistgeek-shield' ); ?></span>
		<strong><?php echo esc_html( number_format_i18n( $malware_counts['open'] ) ); ?></strong>
	</a>
	<a class="mistsh-glass mistsh-stat" href="<?php echo esc_url( Admin::url( 'sessions', array( 'sub' => 'sessions' ) ) ); ?>">
		<span class="mistsh-stat-icon mistsh-tone-info dashicons dashicons-admin-users" aria-hidden="true"></span>
		<span class="mistsh-stat-label"><?php esc_html_e( 'Active Sessions', 'mistgeek-shield' ); ?></span>
		<strong><?php echo esc_html( number_format_i18n( $active_sessions ) ); ?></strong>
	</a>
	<a class="mistsh-glass mistsh-stat" href="<?php echo esc_url( Admin::url( 'protection' ) ); ?>">
		<span class="mistsh-stat-icon mistsh-tone-medium dashicons dashicons-lock" aria-hidden="true"></span>
		<span class="mistsh-stat-label"><?php esc_html_e( 'Blocked IPs', 'mistgeek-shield' ); ?></span>
		<strong><?php echo esc_html( number_format_i18n( $blocked_ips ) ); ?></strong>
	</a>
	<a class="mistsh-glass mistsh-stat" href="<?php echo esc_url( Admin::url( 'findings', array( 'status' => 'attention' ) ) ); ?>">
		<span class="mistsh-stat-icon mistsh-tone-<?php echo $attention > 0 ? 'high' : 'passed'; ?> dashicons dashicons-warning" aria-hidden="true"></span>
		<span class="mistsh-stat-label"><?php esc_html_e( 'Health Issues', 'mistgeek-shield' ); ?></span>
		<strong><?php echo esc_html( number_format_i18n( $attention ) ); ?></strong>
	</a>
</section>

<div class="mistsh-overview-grid">
	<section class="mistsh-glass mistsh-panel">
		<div class="mistsh-panel-head">
			<h3><?php esc_html_e( 'Score Breakdown', 'mistgeek-shield' ); ?></h3>
			<?php if ( $report ) : ?>
				<a href="<?php echo esc_url( Admin::url( 'findings' ) ); ?>"><?php esc_html_e( 'View report →', 'mistgeek-shield' ); ?></a>
			<?php endif; ?>
		</div>
		<?php if ( $report ) : ?>
			<?php foreach ( Reports::categories() as $key => $category ) : ?>
				<?php $category_score = $report['categories'][ $key ] ?? null; ?>
				<div class="mistsh-score-row">
					<label for="mistsh-score-<?php echo esc_attr( $key ); ?>"><?php echo esc_html( $category ); ?></label>
					<?php if ( null !== $category_score ) : ?>
						<meter id="mistsh-score-<?php echo esc_attr( $key ); ?>" min="0" max="100" value="<?php echo esc_attr( $category_score ); ?>"><?php echo esc_html( number_format_i18n( $category_score ) ); ?></meter>
						<strong><?php echo esc_html( number_format_i18n( $category_score ) ); ?></strong>
					<?php else : ?>
						<span class="mistsh-unscored"><?php esc_html_e( 'Unchecked', 'mistgeek-shield' ); ?></span>
					<?php endif; ?>
				</div>
			<?php endforeach; ?>
		<?php else : ?>
			<p class="mistsh-muted"><?php esc_html_e( 'Run your first health scan to compute category scores.', 'mistgeek-shield' ); ?></p>
		<?php endif; ?>
	</section>

	<section class="mistsh-glass mistsh-panel">
		<div class="mistsh-panel-head">
			<h3><?php esc_html_e( 'Recent User Activity', 'mistgeek-shield' ); ?></h3>
			<a href="<?php echo esc_url( Admin::url( 'sessions', array( 'sub' => 'audit' ) ) ); ?>"><?php esc_html_e( 'Full audit log →', 'mistgeek-shield' ); ?></a>
		</div>
		<?php if ( $recent_audit ) : ?>
			<ul class="mistsh-timeline">
				<?php foreach ( array_slice( $recent_audit, 0, 6 ) as $ev ) : ?>
					<li>
						<span class="mistsh-timeline-main">
							<strong><?php echo esc_html( '' !== $ev['username'] ? $ev['username'] : __( 'Guest / System', 'mistgeek-shield' ) ); ?></strong>
							<?php echo esc_html( Audit_Queries::action_label( $ev['action'] ) ); ?>
							<?php if ( '' !== $ev['object_label'] ) : ?>
								<em>· <?php echo esc_html( $ev['object_label'] ); ?></em>
							<?php endif; ?>
						</span>
						<span class="mistsh-timeline-meta"><?php echo esc_html( wp_date( 'M j, H:i', (int) $ev['occurred'] ) ); ?></span>
					</li>
				<?php endforeach; ?>
			</ul>
		<?php else : ?>
			<p class="mistsh-muted"><?php esc_html_e( 'No activity logged yet. Sign-ins, logouts, and changes will appear here automatically.', 'mistgeek-shield' ); ?></p>
		<?php endif; ?>
	</section>
</div>
