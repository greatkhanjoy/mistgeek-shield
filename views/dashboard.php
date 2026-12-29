<?php
/**
 * Shared glassmorphism dashboard shell and notices.
 *
 * @package MistGeekShield
 */

namespace MistGeek\Shield;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- View variables are local to Admin::render().

$notices = array(
	'saved'       => array( 'success', __( 'Settings saved.', 'mistgeek-shield' ) ),
	'busy'        => array( 'error', __( 'A scan step is busy. Try again in a moment.', 'mistgeek-shield' ) ),
	'stale'       => array( 'error', __( 'This tab was showing a different scan. Review the current scan below.', 'mistgeek-shield' ) ),
	'error'       => array( 'error', __( 'The action could not be completed. Please verify the inputs and try again.', 'mistgeek-shield' ) ),
	'quarantined' => array( 'success', __( 'Suspicious file moved safely to quarantine.', 'mistgeek-shield' ) ),
	'restored'    => array( 'success', __( 'File restored from quarantine.', 'mistgeek-shield' ) ),
	'deleted'     => array( 'success', __( 'Quarantined file deleted permanently.', 'mistgeek-shield' ) ),
	'ignored'     => array( 'success', __( 'Finding marked as ignored.', 'mistgeek-shield' ) ),
	'reopened'    => array( 'success', __( 'Finding reopened for review.', 'mistgeek-shield' ) ),
	'revoked'     => array( 'success', __( 'User session terminated.', 'mistgeek-shield' ) ),
	'cleared'     => array( 'success', __( 'Audit log cleared.', 'mistgeek-shield' ) ),
	'ip_saved'    => array( 'success', __( 'IP rule saved.', 'mistgeek-shield' ) ),
	'ip_removed'  => array( 'success', __( 'IP rule removed.', 'mistgeek-shield' ) ),
	'invalid_ip'  => array( 'error', __( 'Enter a valid IPv4 or IPv6 address (you cannot block your own IP).', 'mistgeek-shield' ) ),
);
$settings = Store::settings();
$active_hardening = (int) ! empty( $settings['login'] )
	+ (int) ! empty( $settings['disable_xmlrpc'] )
	+ (int) ! empty( $settings['block_user_enum'] )
	+ (int) ! empty( $settings['disable_file_edit'] )
	+ (int) ! empty( $settings['hide_wp_version'] )
	+ (int) ! empty( $settings['security_headers'] );
?>
<div class="wrap mistsh-dashboard">
	<div class="mistsh-ambient" aria-hidden="true"></div>
	<header class="mistsh-header">
		<div class="mistsh-brand">
			<span class="mistsh-mark dashicons dashicons-shield-alt" aria-hidden="true"></span>
			<div>
				<div class="mistsh-brand-title">
					<h1><?php esc_html_e( 'MistGeek Shield', 'mistgeek-shield' ); ?></h1>
					<span class="mistsh-version">v<?php echo esc_html( MISTSH_VERSION ); ?></span>
				</div>
				<p><?php echo esc_html( get_bloginfo( 'name' ) . ' · ' . wp_parse_url( home_url(), PHP_URL_HOST ) ); ?></p>
			</div>
		</div>
		<div class="mistsh-header-meta">
			<span class="mistsh-shield-chip <?php echo $active_hardening > 0 ? 'mistsh-chip-ok' : 'mistsh-chip-warn'; ?>">
				<span class="mistsh-dot" aria-hidden="true"></span>
				<?php
				/* translators: %d: number of enabled protections. */
				echo esc_html( sprintf( __( '%d / 6 Protections Active', 'mistgeek-shield' ), $active_hardening ) );
				?>
			</span>
		</div>
	</header>

	<nav class="mistsh-nav" aria-label="<?php esc_attr_e( 'MistGeek Shield navigation', 'mistgeek-shield' ); ?>">
		<?php foreach ( $tabs as $key => $nav_tab ) : ?>
			<a href="<?php echo esc_url( Admin::url( $key ) ); ?>" <?php echo $key === $view ? 'aria-current="page"' : ''; ?>>
				<span class="dashicons dashicons-<?php echo esc_attr( $nav_tab[1] ); ?>" aria-hidden="true"></span>
				<span><?php echo esc_html( $nav_tab[0] ); ?></span>
			</a>
		<?php endforeach; ?>
	</nav>

	<?php if ( isset( $notices[ $notice ] ) ) : ?>
		<p class="mistsh-notice mistsh-notice-<?php echo esc_attr( $notices[ $notice ][0] ); ?>" role="status"><?php echo esc_html( $notices[ $notice ][1] ); ?></p>
	<?php endif; ?>

	<?php
	$template = match ( $view ) {
		'findings'   => 'views/findings.php',
		'malware'    => 'views/malware.php',
		'sessions'   => 'views/sessions.php',
		'protection' => 'views/protection.php',
		'settings'   => 'views/settings.php',
		default      => 'views/overview.php',
	};
	include MISTSH_PATH . $template;
	?>
</div>
