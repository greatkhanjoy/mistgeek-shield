<?php
/**
 * Brute-force protection, site hardening switches, and IP allowlist/blocklist manager.
 *
 * @package MistGeekShield
 */

namespace MistGeek\Shield;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound
$settings    = Store::settings();
$bypassed    = Login::bypassed();
$uploads_ok  = Hardening::uploads_has_php_protection();
$current_ip  = Client_Info::ip();
$rule_filter = self::query( 'rule_type' );
$rule_search = self::query_text( 'ip_q' );
$ip_paged    = Hardening::query_rules(
	array(
		'page'      => self::query_int( 'ip_page', 1 ),
		'per_page'  => 15,
		'rule_type' => $rule_filter,
		'search'    => $rule_search,
	)
);
$hardening_items = array(
	'disable_xmlrpc'    => array( __( 'Disable XML-RPC & pingback header', 'mistgeek-shield' ), __( 'Stops common XML-RPC amplification and credential-stuffing attacks.', 'mistgeek-shield' ) ),
	'block_user_enum'   => array( __( 'Block user enumeration', 'mistgeek-shield' ), __( 'Redirects ?author=N probes and hides anonymous REST API /wp/v2/users listings.', 'mistgeek-shield' ) ),
	'disable_file_edit' => array( __( 'Disable theme & plugin file editor', 'mistgeek-shield' ), __( 'Prevents editing PHP files directly from the WordPress dashboard if an account is compromised.', 'mistgeek-shield' ) ),
	'hide_wp_version'   => array( __( 'Hide WordPress version generator tag', 'mistgeek-shield' ), __( 'Removes wp_generator meta tags from HTML headers and RSS feeds.', 'mistgeek-shield' ) ),
	'security_headers'  => array( __( 'Send HTTP security headers', 'mistgeek-shield' ), __( 'Adds X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy, and HSTS (HTTPS).', 'mistgeek-shield' ) ),
);
?>
<section class="mistsh-section" aria-labelledby="mistsh-protection-heading">
	<div class="mistsh-section-head">
		<h2 id="mistsh-protection-heading"><?php esc_html_e( 'Brute Force & Hardening', 'mistgeek-shield' ); ?></h2>
		<p><?php esc_html_e( 'Configure login rate limits, automatic IP blocking, WordPress hardening rules, and allow/block lists.', 'mistgeek-shield' ); ?></p>
	</div>

	<?php if ( $bypassed ) : ?>
		<p class="mistsh-notice mistsh-notice-error"><?php esc_html_e( 'MISTSH_DISABLE_LOGIN_LIMIT is enabled in wp-config.php. Login rate limiting and sitewide IP blocking are temporarily bypassed.', 'mistgeek-shield' ); ?></p>
	<?php endif; ?>

	<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="mistsh-protection-grid">
		<input type="hidden" name="action" value="mistsh_protection">
		<?php wp_nonce_field( 'mistsh_protection' ); ?>

		<div class="mistsh-glass mistsh-panel">
			<div class="mistsh-panel-head">
				<h3><?php esc_html_e( 'Brute-Force Defense', 'mistgeek-shield' ); ?></h3>
				<span class="mistsh-pill mistsh-tone-<?php echo ! empty( $settings['login'] ) ? 'passed' : 'info'; ?>"><?php echo ! empty( $settings['login'] ) ? esc_html__( 'Active', 'mistgeek-shield' ) : esc_html__( 'Off', 'mistgeek-shield' ); ?></span>
			</div>
			<div class="mistsh-setting">
				<input type="checkbox" id="mistsh-p-login" name="login" value="1" <?php checked( ! empty( $settings['login'] ) ); ?>>
				<div>
					<label for="mistsh-p-login"><?php esc_html_e( 'Enable login rate limiting', 'mistgeek-shield' ); ?></label>
					<p><?php esc_html_e( 'Block repeated failed sign-ins on wp-login.php.', 'mistgeek-shield' ); ?></p>
				</div>
			</div>
			<div class="mistsh-field-row">
				<div class="mistsh-filter">
					<label for="mistsh-p-max"><?php esc_html_e( 'Max failures', 'mistgeek-shield' ); ?></label>
					<input type="number" id="mistsh-p-max" name="max_login_attempts" min="3" max="50" value="<?php echo esc_attr( (int) ( $settings['max_login_attempts'] ?? 10 ) ); ?>" required>
				</div>
				<div class="mistsh-filter">
					<label for="mistsh-p-win"><?php esc_html_e( 'Window (mins)', 'mistgeek-shield' ); ?></label>
					<input type="number" id="mistsh-p-win" name="login_window_minutes" min="5" max="60" value="<?php echo esc_attr( (int) ( $settings['login_window_minutes'] ?? 15 ) ); ?>" required>
				</div>
				<div class="mistsh-filter">
					<label for="mistsh-p-lock"><?php esc_html_e( 'Lockout (mins)', 'mistgeek-shield' ); ?></label>
					<input type="number" id="mistsh-p-lock" name="login_lockout_mins" min="5" max="1440" value="<?php echo esc_attr( (int) ( $settings['login_lockout_mins'] ?? 30 ) ); ?>" required>
				</div>
			</div>
			<div class="mistsh-setting">
				<input type="checkbox" id="mistsh-p-auto" name="auto_block_brute" value="1" <?php checked( ! empty( $settings['auto_block_brute'] ) ); ?>>
				<div>
					<label for="mistsh-p-auto"><?php esc_html_e( 'Auto-add abusive IPs to blocklist', 'mistgeek-shield' ); ?></label>
					<p><?php esc_html_e( 'Automatically inserts a timed IP block rule when an address crosses the failure limit.', 'mistgeek-shield' ); ?></p>
				</div>
			</div>
			<div class="mistsh-setting">
				<input type="checkbox" id="mistsh-p-site" name="block_ip_sitewide" value="1" <?php checked( ! empty( $settings['block_ip_sitewide'] ) ); ?>>
				<div>
					<label for="mistsh-p-site"><?php esc_html_e( 'Enforce IP blocklist sitewide', 'mistgeek-shield' ); ?></label>
					<p><?php esc_html_e( 'Returns HTTP 403 immediately for blocked IPs on frontend and admin requests (allowlist overrides).', 'mistgeek-shield' ); ?></p>
				</div>
			</div>
		</div>

		<div class="mistsh-glass mistsh-panel">
			<div class="mistsh-panel-head">
				<h3><?php esc_html_e( 'Site Hardening', 'mistgeek-shield' ); ?></h3>
			</div>
			<?php foreach ( $hardening_items as $key => $meta ) : ?>
				<div class="mistsh-setting mistsh-setting-toggle">
					<input type="checkbox" id="mistsh-h-<?php echo esc_attr( $key ); ?>" name="<?php echo esc_attr( $key ); ?>" value="1" <?php checked( ! empty( $settings[ $key ] ) ); ?>>
					<div class="mistsh-setting-body">
						<label for="mistsh-h-<?php echo esc_attr( $key ); ?>"><?php echo esc_html( $meta[0] ); ?></label>
						<p><?php echo esc_html( $meta[1] ); ?></p>
					</div>
					<span class="mistsh-pill mistsh-tone-<?php echo ! empty( $settings[ $key ] ) ? 'passed' : 'info'; ?>"><?php echo ! empty( $settings[ $key ] ) ? esc_html__( 'Active', 'mistgeek-shield' ) : esc_html__( 'Off', 'mistgeek-shield' ); ?></span>
				</div>
			<?php endforeach; ?>
		</div>

		<div class="mistsh-form-footer">
			<button type="submit" class="mistsh-button mistsh-button-mint"><?php esc_html_e( 'Save Protection Rules', 'mistgeek-shield' ); ?></button>
		</div>
	</form>

	<div class="mistsh-glass mistsh-panel mistsh-mt">
		<div class="mistsh-panel-head">
			<h3><?php esc_html_e( 'Uploads PHP Execution Guard', 'mistgeek-shield' ); ?></h3>
			<span class="mistsh-pill mistsh-tone-<?php echo $uploads_ok ? 'passed' : 'medium'; ?>"><?php echo $uploads_ok ? esc_html__( 'Protected (.htaccess)', 'mistgeek-shield' ) : esc_html__( 'Recommended', 'mistgeek-shield' ); ?></span>
		</div>
		<p class="mistsh-muted"><?php esc_html_e( 'Prevent uploaded PHP scripts from ever executing directly inside wp-content/uploads/. Add the snippet for your web server:', 'mistgeek-shield' ); ?></p>
		<div class="mistsh-code-grid">
			<div>
				<small class="mistsh-meta-line"><?php esc_html_e( 'Apache (wp-content/uploads/.htaccess)', 'mistgeek-shield' ); ?></small>
				<pre class="mistsh-code-block">&lt;FilesMatch "\.(?:php|phtml|phar)$"&gt;
    Require all denied
&lt;/FilesMatch&gt;</pre>
			</div>
			<div>
				<small class="mistsh-meta-line"><?php esc_html_e( 'Nginx (server block)', 'mistgeek-shield' ); ?></small>
				<pre class="mistsh-code-block">location ~* /wp-content/uploads/.*\.php$ {
    deny all;
}</pre>
			</div>
		</div>
	</div>

	<div class="mistsh-glass mistsh-panel mistsh-mt">
		<div class="mistsh-panel-head">
			<h3><?php esc_html_e( 'IP Allowlist & Blocklist', 'mistgeek-shield' ); ?></h3>
			<span class="mistsh-meta-line"><?php /* translators: %s: current IP. */ echo esc_html( sprintf( __( 'Your current IP: %s', 'mistgeek-shield' ), $current_ip ?: 'Unknown' ) ); ?></span>
		</div>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="mistsh-inline-form">
			<input type="hidden" name="action" value="mistsh_ip_rule">
			<input type="hidden" name="op" value="add">
			<?php wp_nonce_field( 'mistsh_ip_rule' ); ?>
			<div class="mistsh-filter mistsh-filter-grow">
				<label for="mistsh-ip-addr"><?php esc_html_e( 'IP Address (IPv4/IPv6)', 'mistgeek-shield' ); ?></label>
				<input type="text" id="mistsh-ip-addr" name="ip_address" required placeholder="203.0.113.10">
			</div>
			<div class="mistsh-filter">
				<label for="mistsh-ip-type"><?php esc_html_e( 'Rule', 'mistgeek-shield' ); ?></label>
				<select id="mistsh-ip-type" name="rule_type">
					<option value="block"><?php esc_html_e( 'Block', 'mistgeek-shield' ); ?></option>
					<option value="allow"><?php esc_html_e( 'Allowlist', 'mistgeek-shield' ); ?></option>
				</select>
			</div>
			<div class="mistsh-filter">
				<label for="mistsh-ip-dur"><?php esc_html_e( 'Duration (mins, 0 = perm)', 'mistgeek-shield' ); ?></label>
				<input type="number" id="mistsh-ip-dur" name="duration_minutes" min="0" max="525600" value="0">
			</div>
			<div class="mistsh-filter mistsh-filter-grow">
				<label for="mistsh-ip-note"><?php esc_html_e( 'Reason', 'mistgeek-shield' ); ?></label>
				<input type="text" id="mistsh-ip-note" name="reason" maxlength="190" placeholder="<?php esc_attr_e( 'Optional note…', 'mistgeek-shield' ); ?>">
			</div>
			<button type="submit" class="mistsh-button mistsh-button-dark"><?php esc_html_e( 'Add Rule', 'mistgeek-shield' ); ?></button>
		</form>

		<form class="mistsh-filters mistsh-filters-compact" method="get" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>">
			<input type="hidden" name="page" value="<?php echo esc_attr( Admin::SLUG ); ?>">
			<input type="hidden" name="view" value="protection">
			<div class="mistsh-filter mistsh-filter-grow">
				<label for="mistsh-ip-q"><?php esc_html_e( 'Search IP rules', 'mistgeek-shield' ); ?></label>
				<input type="search" id="mistsh-ip-q" name="ip_q" value="<?php echo esc_attr( $rule_search ); ?>" placeholder="<?php esc_attr_e( 'IP or reason…', 'mistgeek-shield' ); ?>">
			</div>
			<div class="mistsh-filter">
				<label for="mistsh-ip-rt"><?php esc_html_e( 'Type', 'mistgeek-shield' ); ?></label>
				<select id="mistsh-ip-rt" name="rule_type">
					<option value=""><?php esc_html_e( 'All', 'mistgeek-shield' ); ?></option>
					<option value="block" <?php selected( 'block', $rule_filter ); ?>><?php esc_html_e( 'Blocked', 'mistgeek-shield' ); ?></option>
					<option value="allow" <?php selected( 'allow', $rule_filter ); ?>><?php esc_html_e( 'Allowed', 'mistgeek-shield' ); ?></option>
				</select>
			</div>
			<button type="submit" class="mistsh-button mistsh-button-outline"><?php esc_html_e( 'Filter', 'mistgeek-shield' ); ?></button>
		</form>

		<?php if ( ! empty( $ip_paged['rows'] ) ) : ?>
			<div class="mistsh-table-wrap">
				<table class="mistsh-table">
					<thead>
						<tr>
							<th scope="col"><?php esc_html_e( 'IP Address', 'mistgeek-shield' ); ?></th>
							<th scope="col"><?php esc_html_e( 'Rule', 'mistgeek-shield' ); ?></th>
							<th scope="col"><?php esc_html_e( 'Reason & Source', 'mistgeek-shield' ); ?></th>
							<th scope="col"><?php esc_html_e( 'Hits', 'mistgeek-shield' ); ?></th>
							<th scope="col"><?php esc_html_e( 'Expires', 'mistgeek-shield' ); ?></th>
							<th scope="col"><?php esc_html_e( 'Action', 'mistgeek-shield' ); ?></th>
						</tr>
					</thead>
					<tbody>
						<?php foreach ( $ip_paged['rows'] as $rule ) : ?>
							<tr>
								<td><code><?php echo esc_html( $rule['ip_address'] ); ?></code></td>
								<td><span class="mistsh-pill mistsh-tone-<?php echo 'block' === $rule['rule_type'] ? 'critical' : 'passed'; ?>"><?php echo 'block' === $rule['rule_type'] ? esc_html__( 'Blocked', 'mistgeek-shield' ) : esc_html__( 'Allowed', 'mistgeek-shield' ); ?></span></td>
								<td>
									<?php echo esc_html( '' !== $rule['reason'] ? $rule['reason'] : '—' ); ?>
									<small class="mistsh-meta-line"><?php echo esc_html( $rule['source'] ); ?></small>
								</td>
								<td><?php echo esc_html( number_format_i18n( (int) $rule['hits'] ) ); ?></td>
								<td><?php echo (int) $rule['expires_at'] > 0 ? esc_html( wp_date( 'M j, H:i', (int) $rule['expires_at'] ) ) : esc_html__( 'Permanent', 'mistgeek-shield' ); ?></td>
								<td>
									<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" data-confirm="<?php esc_attr_e( 'Remove this IP rule?', 'mistgeek-shield' ); ?>">
										<input type="hidden" name="action" value="mistsh_ip_rule">
										<input type="hidden" name="op" value="remove">
										<input type="hidden" name="rule_id" value="<?php echo esc_attr( $rule['id'] ); ?>">
										<?php wp_nonce_field( 'mistsh_ip_rule' ); ?>
										<button type="submit" class="mistsh-button mistsh-button-outline mistsh-button-sm"><?php esc_html_e( 'Remove', 'mistgeek-shield' ); ?></button>
									</form>
								</td>
							</tr>
						<?php endforeach; ?>
					</tbody>
				</table>
				<?php
				$paged_data = $ip_paged;
				$base_view  = 'protection';
				$page_param = 'ip_page';
				$base_args  = array_filter( array( 'rule_type' => $rule_filter, 'ip_q' => $rule_search ) );
				include MISTSH_PATH . 'views/pagination.php';
				?>
			</div>
		<?php else : ?>
			<p class="mistsh-muted"><?php esc_html_e( 'No IP rules configured yet.', 'mistgeek-shield' ); ?></p>
		<?php endif; ?>
	</div>
</section>
