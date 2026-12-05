<?php
/**
 * Scan schedule, outbound lookups and rate-limiter settings.
 *
 * @package MistGeekShield
 */

namespace MistGeek\Shield;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- View variables are local to Admin::render().

$settings = Store::settings();
$next     = wp_next_scheduled( Scanner::DAILY_HOOK );
$options  = array(
	'daily'      => array( __( 'Run a daily health scan', 'mistgeek-shield' ), __( 'WordPress runs this scan in the background. Low-traffic sites may need a host-managed cron schedule.', 'mistgeek-shield' ) ),
	'checksums'  => array( __( 'Verify WordPress core checksums', 'mistgeek-shield' ), __( 'Allow lookups at WordPress.org. The installed WordPress version and locale are sent to retrieve checksums. Core files are compared on your site.', 'mistgeek-shield' ) ),
	'directory'  => array( __( 'Check plugin and theme maintenance dates', 'mistgeek-shield' ), __( 'Send eligible plugin and theme slugs to WordPress.org to see when each package was last updated. Each scan looks up to 20 uncached packages.', 'mistgeek-shield' ) ),
	'advisories' => array( __( 'Check published vulnerability advisories', 'mistgeek-shield' ), __( 'Allow NIST NVD lookups for the installed WordPress version and eligible plugin and theme slugs and versions. Each scan checks up to 20 uncached components. The report shows lookup coverage.', 'mistgeek-shield' ) ),
	'login'      => array( __( 'Limit repeated WordPress sign-in failures', 'mistgeek-shield' ), __( 'After ten failures from the same connection in a 15-minute window, the standard WordPress login form temporarily blocks sign-ins from that connection. If a proxy shares one connection address among visitors, verify the server exposes their real addresses before enabling this.', 'mistgeek-shield' ) ),
);
?>
<section class="mistsh-section" aria-labelledby="mistsh-settings-heading">
	<div class="mistsh-section-head">
		<h2 id="mistsh-settings-heading"><?php esc_html_e( 'Settings', 'mistgeek-shield' ); ?></h2>
		<p><?php esc_html_e( 'Choose how often Shield scans and which services and protections it uses.', 'mistgeek-shield' ); ?></p>
	</div>
	<form action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" method="post" class="mistsh-settings-form">
		<input type="hidden" name="action" value="mistsh_settings">
		<?php wp_nonce_field( 'mistsh_settings' ); ?>
		<div class="mistsh-card mistsh-settings-card">
			<?php foreach ( $options as $key => $option ) : ?>
				<div class="mistsh-setting">
					<input type="checkbox" id="mistsh-setting-<?php echo esc_attr( $key ); ?>" name="<?php echo esc_attr( $key ); ?>" value="1" <?php checked( $settings[ $key ] ); ?> aria-describedby="mistsh-setting-help-<?php echo esc_attr( $key ); ?>">
					<div>
						<label for="mistsh-setting-<?php echo esc_attr( $key ); ?>"><?php echo esc_html( $option[0] ); ?></label>
						<p id="mistsh-setting-help-<?php echo esc_attr( $key ); ?>"><?php echo esc_html( $option[1] ); ?></p>
						<?php if ( 'daily' === $key && $settings['daily'] && $next ) : ?>
							<p><?php /* translators: %s: next scheduled time. */ echo esc_html( sprintf( __( 'Next scheduled run: %s', 'mistgeek-shield' ), wp_date( get_option( 'date_format' ) . ', ' . get_option( 'time_format' ), $next ) ) ); ?></p>
						<?php elseif ( in_array( $key, array( 'checksums', 'directory' ), true ) ) : ?>
							<a href="https://wordpress.org/about/privacy/"><?php esc_html_e( 'WordPress.org privacy policy', 'mistgeek-shield' ); ?></a>
						<?php elseif ( 'advisories' === $key ) : ?>
							<a href="https://nvd.nist.gov/developers/start-here"><?php esc_html_e( 'NVD API documentation and terms', 'mistgeek-shield' ); ?></a>
							<span aria-hidden="true"> · </span><a href="https://www.nist.gov/privacy-policy"><?php esc_html_e( 'NIST privacy policy', 'mistgeek-shield' ); ?></a>
						<?php elseif ( 'login' === $key && Login::bypassed() ) : ?>
							<p class="mistsh-setting-note"><?php esc_html_e( 'A wp-config.php setting currently disables the login limiter.', 'mistgeek-shield' ); ?></p>
						<?php endif; ?>
					</div>
				</div>
			<?php endforeach; ?>
		</div>
		<button class="mistsh-button mistsh-button-dark" type="submit"><?php esc_html_e( 'Save settings', 'mistgeek-shield' ); ?></button>
	</form>
	<p class="mistsh-footnote"><?php esc_html_e( 'This product uses data from the NVD API but is not endorsed or certified by the NVD.', 'mistgeek-shield' ); ?></p>
</section>
