<?php
/**
 * User sessions (login, logout, IP, device, country) and detailed activity audit log.
 *
 * @package MistGeekShield
 */

namespace MistGeek\Shield;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound
$sub    = 'audit' === self::query( 'sub' ) ? 'audit' : 'sessions';
$search = self::query_text( 's_q' );
$order  = 'asc' === self::query( 'order' ) ? 'asc' : 'desc';
$per    = in_array( self::query_int( 'per_page', 20 ), array( 10, 20, 50 ), true ) ? self::query_int( 'per_page', 20 ) : 20;
$geo_on = ! empty( Store::settings()['geoip'] );
$fmt    = get_option( 'date_format' ) . ', ' . get_option( 'time_format' );

if ( 'audit' === $sub ) {
	$category = self::query( 'category' );
	$severity = self::query( 'severity' );
	$orderby  = self::query( 'orderby' ) ?: 'occurred';
	$paged    = Audit_Queries::events(
		array(
			'page'     => self::query_int( 'paged', 1 ),
			'per_page' => $per,
			'search'   => $search,
			'category' => $category,
			'severity' => $severity,
			'orderby'  => $orderby,
			'order'    => $order,
		)
	);
	$base_args = array_filter( array( 'sub' => 'audit', 's_q' => $search, 'category' => $category, 'severity' => $severity, 'orderby' => $orderby, 'order' => $order, 'per_page' => $per ) );
} else {
	$status  = self::query( 'status' );
	$orderby = self::query( 'orderby' ) ?: 'logged_in';
	$paged   = Audit_Queries::sessions(
		array(
			'page'     => self::query_int( 'paged', 1 ),
			'per_page' => $per,
			'search'   => $search,
			'status'   => $status,
			'orderby'  => $orderby,
			'order'    => $order,
		)
	);
	$base_args = array_filter( array( 'sub' => 'sessions', 's_q' => $search, 'status' => $status, 'orderby' => $orderby, 'order' => $order, 'per_page' => $per ) );
}
$base_view = 'sessions';
$ss_labels = array(
	'active'     => __( 'Active', 'mistgeek-shield' ),
	'logged_out' => __( 'Logged out', 'mistgeek-shield' ),
	'revoked'    => __( 'Revoked', 'mistgeek-shield' ),
	'expired'    => __( 'Expired', 'mistgeek-shield' ),
);
$sev_labels = array(
	'info'     => __( 'Info', 'mistgeek-shield' ),
	'low'      => __( 'Low', 'mistgeek-shield' ),
	'medium'   => __( 'Medium', 'mistgeek-shield' ),
	'high'     => __( 'High', 'mistgeek-shield' ),
	'critical' => __( 'Critical', 'mistgeek-shield' ),
);
?>
<section class="mistsh-section" aria-labelledby="mistsh-sessions-heading">
	<div class="mistsh-section-head mistsh-head-split">
		<div>
			<h2 id="mistsh-sessions-heading"><?php esc_html_e( 'Sessions & Activity Audit', 'mistgeek-shield' ); ?></h2>
			<p><?php esc_html_e( 'Track who logged in, when, from which IP, device, browser, OS, country, what actions they took, and when they logged out.', 'mistgeek-shield' ); ?></p>
		</div>
		<?php if ( 'audit' === $sub ) : ?>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" data-confirm="<?php esc_attr_e( 'Clear all activity audit log entries? This cannot be undone.', 'mistgeek-shield' ); ?>">
				<input type="hidden" name="action" value="mistsh_clear_audit">
				<?php wp_nonce_field( 'mistsh_clear_audit' ); ?>
				<button type="submit" class="mistsh-button mistsh-button-outline mistsh-button-sm"><?php esc_html_e( 'Clear Audit Log', 'mistgeek-shield' ); ?></button>
			</form>
		<?php endif; ?>
	</div>

	<div class="mistsh-subtabs" role="tablist">
		<a role="tab" href="<?php echo esc_url( Admin::url( 'sessions', array( 'sub' => 'sessions' ) ) ); ?>" aria-selected="<?php echo 'sessions' === $sub ? 'true' : 'false'; ?>"><?php esc_html_e( 'User Sessions', 'mistgeek-shield' ); ?></a>
		<a role="tab" href="<?php echo esc_url( Admin::url( 'sessions', array( 'sub' => 'audit' ) ) ); ?>" aria-selected="<?php echo 'audit' === $sub ? 'true' : 'false'; ?>"><?php esc_html_e( 'Activity Audit Log', 'mistgeek-shield' ); ?></a>
	</div>

	<?php if ( ! $geo_on ) : ?>
		<p class="mistsh-notice"><?php esc_html_e( 'Country lookup is currently disabled (local/private IPs still show as Local / Private Network).', 'mistgeek-shield' ); ?> <a href="<?php echo esc_url( Admin::url( 'settings' ) ); ?>"><?php esc_html_e( 'Enable GeoIP lookup in Settings →', 'mistgeek-shield' ); ?></a></p>
	<?php endif; ?>

	<form class="mistsh-glass mistsh-filters" method="get" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>">
		<input type="hidden" name="page" value="<?php echo esc_attr( Admin::SLUG ); ?>">
		<input type="hidden" name="view" value="sessions">
		<input type="hidden" name="sub" value="<?php echo esc_attr( $sub ); ?>">
		<div class="mistsh-filter mistsh-filter-grow">
			<label for="mistsh-sa-search"><?php esc_html_e( 'Search', 'mistgeek-shield' ); ?></label>
			<input type="search" id="mistsh-sa-search" name="s_q" value="<?php echo esc_attr( $search ); ?>" placeholder="<?php esc_attr_e( 'Username, IP, country, device…', 'mistgeek-shield' ); ?>">
		</div>
		<?php if ( 'sessions' === $sub ) : ?>
			<div class="mistsh-filter">
				<label for="mistsh-ss-status"><?php esc_html_e( 'Status', 'mistgeek-shield' ); ?></label>
				<select id="mistsh-ss-status" name="status">
					<option value=""><?php esc_html_e( 'All', 'mistgeek-shield' ); ?></option>
					<?php foreach ( $ss_labels as $val => $lbl ) : ?>
						<option value="<?php echo esc_attr( $val ); ?>" <?php selected( $val, $status ); ?>><?php echo esc_html( $lbl ); ?></option>
					<?php endforeach; ?>
				</select>
			</div>
			<div class="mistsh-filter">
				<label for="mistsh-ss-sort"><?php esc_html_e( 'Sort', 'mistgeek-shield' ); ?></label>
				<select id="mistsh-ss-sort" name="orderby">
					<option value="logged_in" <?php selected( 'logged_in', $orderby ); ?>><?php esc_html_e( 'Login Time', 'mistgeek-shield' ); ?></option>
					<option value="last_seen" <?php selected( 'last_seen', $orderby ); ?>><?php esc_html_e( 'Last Seen', 'mistgeek-shield' ); ?></option>
					<option value="logged_out" <?php selected( 'logged_out', $orderby ); ?>><?php esc_html_e( 'Logout Time', 'mistgeek-shield' ); ?></option>
					<option value="username" <?php selected( 'username', $orderby ); ?>><?php esc_html_e( 'User', 'mistgeek-shield' ); ?></option>
					<option value="country" <?php selected( 'country', $orderby ); ?>><?php esc_html_e( 'Country', 'mistgeek-shield' ); ?></option>
				</select>
			</div>
		<?php else : ?>
			<div class="mistsh-filter">
				<label for="mistsh-au-cat"><?php esc_html_e( 'Category', 'mistgeek-shield' ); ?></label>
				<select id="mistsh-au-cat" name="category">
					<option value=""><?php esc_html_e( 'All categories', 'mistgeek-shield' ); ?></option>
					<?php foreach ( Audit_Queries::categories() as $val => $lbl ) : ?>
						<option value="<?php echo esc_attr( $val ); ?>" <?php selected( $val, $category ); ?>><?php echo esc_html( $lbl ); ?></option>
					<?php endforeach; ?>
				</select>
			</div>
			<div class="mistsh-filter">
				<label for="mistsh-au-sev"><?php esc_html_e( 'Severity', 'mistgeek-shield' ); ?></label>
				<select id="mistsh-au-sev" name="severity">
					<option value=""><?php esc_html_e( 'All', 'mistgeek-shield' ); ?></option>
					<?php foreach ( $sev_labels as $val => $lbl ) : ?>
						<option value="<?php echo esc_attr( $val ); ?>" <?php selected( $val, $severity ); ?>><?php echo esc_html( $lbl ); ?></option>
					<?php endforeach; ?>
				</select>
			</div>
			<div class="mistsh-filter">
				<label for="mistsh-au-sort"><?php esc_html_e( 'Sort', 'mistgeek-shield' ); ?></label>
				<select id="mistsh-au-sort" name="orderby">
					<option value="occurred" <?php selected( 'occurred', $orderby ); ?>><?php esc_html_e( 'Time', 'mistgeek-shield' ); ?></option>
					<option value="username" <?php selected( 'username', $orderby ); ?>><?php esc_html_e( 'User', 'mistgeek-shield' ); ?></option>
					<option value="category" <?php selected( 'category', $orderby ); ?>><?php esc_html_e( 'Category', 'mistgeek-shield' ); ?></option>
					<option value="severity" <?php selected( 'severity', $orderby ); ?>><?php esc_html_e( 'Severity', 'mistgeek-shield' ); ?></option>
				</select>
			</div>
		<?php endif; ?>
		<button class="mistsh-button mistsh-button-dark" type="submit"><?php esc_html_e( 'Filter', 'mistgeek-shield' ); ?></button>
	</form>

	<?php if ( ! empty( $paged['rows'] ) ) : ?>
		<div class="mistsh-glass mistsh-table-wrap">
			<?php if ( 'sessions' === $sub ) : ?>
				<table class="mistsh-table">
					<thead>
						<tr>
							<th scope="col"><?php esc_html_e( 'User', 'mistgeek-shield' ); ?></th>
							<th scope="col"><?php esc_html_e( 'IP & Country', 'mistgeek-shield' ); ?></th>
							<th scope="col"><?php esc_html_e( 'Device / Browser / OS', 'mistgeek-shield' ); ?></th>
							<th scope="col"><?php esc_html_e( 'Login', 'mistgeek-shield' ); ?></th>
							<th scope="col"><?php esc_html_e( 'Logout / Last Seen', 'mistgeek-shield' ); ?></th>
							<th scope="col"><?php esc_html_e( 'Status', 'mistgeek-shield' ); ?></th>
							<th scope="col"><?php esc_html_e( 'Action', 'mistgeek-shield' ); ?></th>
						</tr>
					</thead>
					<tbody>
						<?php foreach ( $paged['rows'] as $row ) : ?>
							<tr>
								<td><strong><?php echo esc_html( $row['username'] ); ?></strong></td>
								<td>
									<code><?php echo esc_html( '' !== $row['ip_address'] ? $row['ip_address'] : '—' ); ?></code>
									<small class="mistsh-meta-line"><?php echo esc_html( '' !== $row['country'] ? $row['country'] . ( '' !== $row['country_code'] ? ' (' . $row['country_code'] . ')' : '' ) : __( 'Not resolved', 'mistgeek-shield' ) ); ?></small>
								</td>
								<td>
									<strong><?php echo esc_html( $row['browser'] . ' · ' . $row['os'] ); ?></strong>
									<small class="mistsh-meta-line"><?php echo esc_html( $row['device_type'] ); ?></small>
								</td>
								<td><time datetime="<?php echo esc_attr( gmdate( DATE_W3C, (int) $row['logged_in'] ) ); ?>"><?php echo esc_html( wp_date( $fmt, (int) $row['logged_in'] ) ); ?></time></td>
								<td>
									<?php if ( (int) $row['logged_out'] > 0 ) : ?>
										<time datetime="<?php echo esc_attr( gmdate( DATE_W3C, (int) $row['logged_out'] ) ); ?>"><?php echo esc_html( wp_date( $fmt, (int) $row['logged_out'] ) ); ?></time>
									<?php else : ?>
										<small class="mistsh-meta-line"><?php /* translators: %s: timestamp. */ echo esc_html( sprintf( __( 'Active · Last seen %s', 'mistgeek-shield' ), wp_date( 'M j, H:i', (int) $row['last_seen'] ) ) ); ?></small>
									<?php endif; ?>
								</td>
								<td><span class="mistsh-pill mistsh-tone-<?php echo 'active' === $row['status'] ? 'passed' : ( 'revoked' === $row['status'] ? 'high' : 'info' ); ?>"><?php echo esc_html( $ss_labels[ $row['status'] ] ?? $row['status'] ); ?></span></td>
								<td>
									<?php if ( 'active' === $row['status'] ) : ?>
										<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" data-confirm="<?php esc_attr_e( 'Force sign-out for all active sessions belonging to this user?', 'mistgeek-shield' ); ?>">
											<input type="hidden" name="action" value="mistsh_revoke_session">
											<input type="hidden" name="session_id" value="<?php echo esc_attr( $row['id'] ); ?>">
											<?php wp_nonce_field( 'mistsh_revoke_session' ); ?>
											<button type="submit" class="mistsh-button mistsh-button-danger mistsh-button-sm"><?php esc_html_e( 'Revoke', 'mistgeek-shield' ); ?></button>
										</form>
									<?php else : ?>
										<span class="mistsh-muted">—</span>
									<?php endif; ?>
								</td>
							</tr>
						<?php endforeach; ?>
					</tbody>
				</table>
			<?php else : ?>
				<table class="mistsh-table">
					<thead>
						<tr>
							<th scope="col"><?php esc_html_e( 'When', 'mistgeek-shield' ); ?></th>
							<th scope="col"><?php esc_html_e( 'User', 'mistgeek-shield' ); ?></th>
							<th scope="col"><?php esc_html_e( 'Action & Details', 'mistgeek-shield' ); ?></th>
							<th scope="col"><?php esc_html_e( 'IP & Device', 'mistgeek-shield' ); ?></th>
							<th scope="col"><?php esc_html_e( 'Severity', 'mistgeek-shield' ); ?></th>
						</tr>
					</thead>
					<tbody>
						<?php foreach ( $paged['rows'] as $row ) : ?>
							<tr>
								<td><time datetime="<?php echo esc_attr( gmdate( DATE_W3C, (int) $row['occurred'] ) ); ?>"><?php echo esc_html( wp_date( $fmt, (int) $row['occurred'] ) ); ?></time></td>
								<td><strong><?php echo esc_html( '' !== $row['username'] ? $row['username'] : __( 'Guest / System', 'mistgeek-shield' ) ); ?></strong></td>
								<td class="mistsh-cell-wide">
									<strong><?php echo esc_html( Audit_Queries::action_label( $row['action'] ) ); ?></strong>
									<span class="mistsh-tag"><?php echo esc_html( Audit_Queries::categories()[ $row['category'] ] ?? $row['category'] ); ?></span>
									<?php if ( '' !== $row['object_label'] || '' !== $row['detail'] ) : ?>
										<small class="mistsh-meta-line"><?php echo esc_html( trim( $row['object_label'] . ( '' !== $row['detail'] ? ' — ' . $row['detail'] : '' ) ) ); ?></small>
									<?php endif; ?>
								</td>
								<td>
									<code><?php echo esc_html( '' !== $row['ip_address'] ? $row['ip_address'] . ( '' !== $row['country_code'] ? ' (' . $row['country_code'] . ')' : '' ) : '—' ); ?></code>
									<?php if ( '' !== $row['device_summary'] ) : ?>
										<small class="mistsh-meta-line"><?php echo esc_html( $row['device_summary'] ); ?></small>
									<?php endif; ?>
								</td>
								<td><span class="mistsh-pill mistsh-tone-<?php echo 'info' === $row['severity'] ? 'info' : esc_attr( $row['severity'] ); ?>"><?php echo esc_html( $sev_labels[ $row['severity'] ] ?? $row['severity'] ); ?></span></td>
							</tr>
						<?php endforeach; ?>
					</tbody>
				</table>
			<?php endif; ?>
			<?php
			$paged_data = $paged;
			include MISTSH_PATH . 'views/pagination.php';
			?>
		</div>
	<?php else : ?>
		<div class="mistsh-glass mistsh-empty">
			<h3><?php esc_html_e( 'No records match your filters', 'mistgeek-shield' ); ?></h3>
			<p><?php esc_html_e( 'User logins, logouts, device metadata, and site changes appear automatically as they occur.', 'mistgeek-shield' ); ?></p>
		</div>
	<?php endif; ?>
</section>
