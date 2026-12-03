<?php
/**
 * Historical reports, coverage and recommendations.
 *
 * @package MistGeekShield
 */

namespace MistGeek\Shield;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- View variables are local to Admin::render().

$categories      = Reports::categories();
$statuses        = Reports::statuses();
$filters         = array_merge(
	array(
		''          => __( 'All statuses', 'mistgeek-shield' ),
		'attention' => __( 'Needs attention', 'mistgeek-shield' ),
		'warnings'  => __( 'High, medium and low', 'mistgeek-shield' ),
	),
	$statuses
);
$selected_status = self::query( 'status' );
$selected_status = isset( $filters[ $selected_status ] ) ? $selected_status : '';
$category        = self::query( 'category' );
$category        = isset( $categories[ $category ] ) ? $category : '';
$filtered        = array_filter(
	$report['findings'] ?? array(),
	static function ( array $finding ) use ( $selected_status, $category ): bool {
		$matches = match ( $selected_status ) {
			''          => true,
			'attention' => in_array( $finding['status'], array( 'critical', 'high', 'medium', 'low' ), true ),
			'warnings'  => in_array( $finding['status'], array( 'high', 'medium', 'low' ), true ),
			default     => $finding['status'] === $selected_status,
		};
		return $matches && ( '' === $category || $category === $finding['category'] );
	}
);
?>
<section class="mgs-section" aria-labelledby="mgs-findings-heading">
	<div class="mgs-section-head">
		<h2 id="mgs-findings-heading"><?php esc_html_e( 'Scan findings', 'mistgeek-shield' ); ?></h2>
		<p><?php esc_html_e( 'Review each check, see why it matters, and open the relevant WordPress screen to act.', 'mistgeek-shield' ); ?></p>
	</div>
	<?php if ( $history ) : ?>
		<form class="mgs-card mgs-filters" method="get" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>">
			<input type="hidden" name="page" value="<?php echo esc_attr( Admin::SLUG ); ?>">
			<input type="hidden" name="view" value="findings">
			<div class="mgs-filter">
				<label for="mgs-report-filter"><?php esc_html_e( 'Report', 'mistgeek-shield' ); ?></label>
				<select id="mgs-report-filter" name="scan">
					<option value=""><?php esc_html_e( 'Latest scan', 'mistgeek-shield' ); ?></option>
					<?php foreach ( $history as $past ) : ?>
						<option value="<?php echo esc_attr( $past['run_id'] ); ?>" <?php selected( $past['run_id'], $selected ); ?>><?php echo esc_html( wp_date( get_option( 'date_format' ) . ', ' . get_option( 'time_format' ), (int) $past['finished'] ) ); ?></option>
					<?php endforeach; ?>
				</select>
			</div>
			<div class="mgs-filter">
				<label for="mgs-status-filter"><?php esc_html_e( 'Status', 'mistgeek-shield' ); ?></label>
				<select id="mgs-status-filter" name="status">
					<?php foreach ( $filters as $value => $label ) : ?>
						<option value="<?php echo esc_attr( $value ); ?>" <?php selected( $value, $selected_status ); ?>><?php echo esc_html( $label ); ?></option>
					<?php endforeach; ?>
				</select>
			</div>
			<div class="mgs-filter">
				<label for="mgs-category-filter"><?php esc_html_e( 'Category', 'mistgeek-shield' ); ?></label>
				<select id="mgs-category-filter" name="category">
					<option value=""><?php esc_html_e( 'All categories', 'mistgeek-shield' ); ?></option>
					<?php foreach ( $categories as $value => $label ) : ?>
						<option value="<?php echo esc_attr( $value ); ?>" <?php selected( $value, $category ); ?>><?php echo esc_html( $label ); ?></option>
					<?php endforeach; ?>
				</select>
			</div>
			<button class="mgs-button mgs-button-dark" type="submit"><?php esc_html_e( 'Apply filters', 'mistgeek-shield' ); ?></button>
		</form>
	<?php endif; ?>
	<?php if ( ! $report ) : ?>
		<div class="mgs-card mgs-empty">
			<h3><?php echo $selected ? esc_html__( 'This report is unavailable', 'mistgeek-shield' ) : esc_html__( 'No scan reports yet', 'mistgeek-shield' ); ?></h3>
			<a href="<?php echo esc_url( $selected ? Admin::url( 'findings' ) : Admin::url() ); ?>"><?php echo $selected ? esc_html__( 'Open latest report', 'mistgeek-shield' ) : esc_html__( 'Go to Overview to run a scan', 'mistgeek-shield' ); ?></a>
		</div>
	<?php else : ?>
		<div class="mgs-report-meta">
			<span>
				<?php
				/* translators: 1: date and time of the report, 2: number of plugins, 3: number of themes. */
				echo esc_html( sprintf( __( '%1$s · Plugins reviewed: %2$s · Themes reviewed: %3$s', 'mistgeek-shield' ), wp_date( get_option( 'date_format' ) . ', ' . get_option( 'time_format' ), $report['finished'] ), number_format_i18n( $report['inventory']['plugin'] ), number_format_i18n( $report['inventory']['theme'] ) ) );
				?>
			</span>
			<span><?php echo 'scheduled' === $report['trigger'] ? esc_html__( 'Scheduled scan', 'mistgeek-shield' ) : esc_html__( 'Manual scan', 'mistgeek-shield' ); ?></span>
		</div>
		<?php if ( ! $filtered ) : ?>
			<p class="mgs-card mgs-empty"><?php esc_html_e( 'No findings match these filters.', 'mistgeek-shield' ); ?> <a href="<?php echo esc_url( Admin::url( 'findings', $selected ? array( 'scan' => $selected ) : array() ) ); ?>"><?php esc_html_e( 'Clear filters', 'mistgeek-shield' ); ?></a></p>
		<?php endif; ?>
		<div class="mgs-finding-list">
			<?php foreach ( $filtered as $finding ) : ?>
				<details class="mgs-card mgs-finding">
					<summary>
						<span class="mgs-pill mgs-tone-<?php echo esc_attr( $finding['status'] ); ?>"><?php echo esc_html( $statuses[ $finding['status'] ] ); ?></span>
						<span class="mgs-finding-title"><?php echo esc_html( $finding['title'] ); ?> <small><?php echo esc_html( $categories[ $finding['category'] ] ); ?></small></span>
						<span class="dashicons dashicons-arrow-down-alt2" aria-hidden="true"></span>
					</summary>
					<div class="mgs-finding-body">
						<p><?php echo esc_html( $finding['detail'] ); ?></p>
						<?php if ( $finding['items'] ) : ?>
							<ul>
								<?php foreach ( $finding['items'] as $item ) : ?>
									<li>
										<?php if ( is_array( $item ) ) : ?>
											<a href="<?php echo esc_url( 'https://nvd.nist.gov/vuln/detail/' . rawurlencode( $item['cve'] ) ); ?>"><?php echo esc_html( $item['label'] ); ?></a>
										<?php else : ?>
											<?php echo esc_html( $item ); ?>
										<?php endif; ?>
									</li>
								<?php endforeach; ?>
							</ul>
						<?php endif; ?>
						<?php if ( $finding['recommendation'] ) : ?>
							<p class="mgs-recommendation"><strong><?php esc_html_e( 'Recommended action', 'mistgeek-shield' ); ?></strong><?php echo esc_html( $finding['recommendation'] ); ?></p>
						<?php endif; ?>
						<?php $action_link = Admin::action_url( $finding['action'] ); ?>
						<?php if ( $action_link ) : ?>
							<a class="mgs-button mgs-button-outline" href="<?php echo esc_url( $action_link ); ?>"><?php echo 'settings' === $finding['action'] ? esc_html__( 'Open settings', 'mistgeek-shield' ) : esc_html__( 'Review in WordPress', 'mistgeek-shield' ); ?></a>
						<?php endif; ?>
					</div>
				</details>
			<?php endforeach; ?>
		</div>
	<?php endif; ?>
</section>
