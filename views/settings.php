<?php
/**
 * Scan schedule, privacy, audit, malware DB scanning, and outbound lookup settings.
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
	'daily'           => array( __( 'Run a daily health scan', 'mistgeek-shield' ), __( 'WordPress runs this scan in the background. Low-traffic sites may need a host-managed cron schedule.', 'mistgeek-shield' ) ),
	'audit_enabled'   => array( __( 'Track user sessions & activity audit log', 'mistgeek-shield' ), __( 'Records login/logout times, IP address, browser/OS/device type, and key content, plugin, theme, user, and option changes locally. Retained for 30 days (sessions 90 days).', 'mistgeek-shield' ) ),
	'malware_scan_db' => array( __( 'Include database content in malware scans', 'mistgeek-shield' ), __( 'Checks posts, options, and comments for suspicious script injections, eval/iframe payloads, and known malware patterns.', 'mistgeek-shield' ) ),
	'checksums'       => array( __( 'Verify WordPress core checksums', 'mistgeek-shield' ), __( 'Allow lookups at WordPress.org. The installed WordPress version and locale are sent to retrieve checksums. Core files are compared on your site.', 'mistgeek-shield' ) ),
	'directory'       => array( __( 'Check plugin and theme maintenance dates', 'mistgeek-shield' ), __( 'Send eligible plugin and theme slugs to WordPress.org to see when each package was last updated. Each scan looks up to 20 uncached packages.', 'mistgeek-shield' ) ),
	'advisories'      => array( __( 'Check published vulnerability advisories', 'mistgeek-shield' ), __( 'Allow NIST NVD lookups for the installed WordPress version and eligible plugin and theme slugs and versions. Each scan checks up to 20 uncached components. The report shows lookup coverage.', 'mistgeek-shield' ) ),
	'geoip'           => array( __( 'Resolve login country via ipwho.is (optional)', 'mistgeek-shield' ), __( 'When enabled, public sign-in IP addresses are sent to ipwho.is to resolve country name and ISO code. Results are cached locally for 7 days. Private/loopback IPs are never sent.', 'mistgeek-shield' ) ),
);
?>
<section class="mistsh-section" aria-labelledby="mistsh-settings-heading">
	<div class="mistsh-section-head">
		<h2 id="mistsh-settings-heading"><?php esc_html_e( 'Settings & Privacy', 'mistgeek-shield' ); ?></h2>
		<p><?php esc_html_e( 'Control scan schedules, audit logging, malware DB inspection, and opt-in external lookups. All external calls are OFF by default.', 'mistgeek-shield' ); ?></p>
	</div>
	<form action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" method="post" class="mistsh-settings-form">
		<input type="hidden" name="action" value="mistsh_settings">
		<?php wp_nonce_field( 'mistsh_settings' ); ?>
		<div class="mistsh-glass mistsh-settings-card">
			<?php foreach ( $options as $key => $option ) : ?>
				<div class="mistsh-setting mistsh-setting-toggle">
					<input type="checkbox" id="mistsh-setting-<?php echo esc_attr( $key ); ?>" name="<?php echo esc_attr( $key ); ?>" value="1" <?php checked( ! empty( $settings[ $key ] ) ); ?> aria-describedby="mistsh-setting-help-<?php echo esc_attr( $key ); ?>">
					<div class="mistsh-setting-body">
						<label for="mistsh-setting-<?php echo esc_attr( $key ); ?>"><?php echo esc_html( $option[0] ); ?></label>
						<p id="mistsh-setting-help-<?php echo esc_attr( $key ); ?>"><?php echo esc_html( $option[1] ); ?></p>
						<?php if ( 'daily' === $key && ! empty( $settings['daily'] ) && $next ) : ?>
							<p class="mistsh-setting-note"><?php /* translators: %s: next scheduled time. */ echo esc_html( sprintf( __( 'Next scheduled run: %s', 'mistgeek-shield' ), wp_date( get_option( 'date_format' ) . ', ' . get_option( 'time_format' ), $next ) ) ); ?></p>
						<?php elseif ( in_array( $key, array( 'checksums', 'directory' ), true ) ) : ?>
							<a href="https://wordpress.org/about/privacy/"><?php esc_html_e( 'WordPress.org privacy policy', 'mistgeek-shield' ); ?></a>
						<?php elseif ( 'advisories' === $key ) : ?>
							<a href="https://nvd.nist.gov/developers/start-here"><?php esc_html_e( 'NVD API documentation and terms', 'mistgeek-shield' ); ?></a>
							<span aria-hidden="true"> · </span><a href="https://www.nist.gov/privacy-policy"><?php esc_html_e( 'NIST privacy policy', 'mistgeek-shield' ); ?></a>
						<?php elseif ( 'geoip' === $key ) : ?>
							<a href="https://ipwhois.io/documentation"><?php esc_html_e( 'ipwho.is documentation', 'mistgeek-shield' ); ?></a>
							<span aria-hidden="true"> · </span><a href="https://ipwhois.io/privacy"><?php esc_html_e( 'ipwho.is privacy policy', 'mistgeek-shield' ); ?></a>
						<?php endif; ?>
					</div>
					<span class="mistsh-pill mistsh-tone-<?php echo ! empty( $settings[ $key ] ) ? 'passed' : 'info'; ?>"><?php echo ! empty( $settings[ $key ] ) ? esc_html__( 'On', 'mistgeek-shield' ) : esc_html__( 'Off', 'mistgeek-shield' ); ?></span>
				</div>
			<?php endforeach; ?>
		</div>
		<button class="mistsh-button mistsh-button-mint" type="submit"><?php esc_html_e( 'Save Settings', 'mistgeek-shield' ); ?></button>
	</form>
	<p class="mistsh-footnote"><?php esc_html_e( 'Brute-force rate limiting, IP rules, and WordPress hardening switches are available under the Protection tab. This product uses data from the NVD API but is not endorsed or certified by the NVD.', 'mistgeek-shield' ); ?></p>
</section>
