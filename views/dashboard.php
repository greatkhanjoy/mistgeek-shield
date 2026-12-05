<?php
/**
 * Shared dashboard layout.
 *
 * @package MistGeekShield
 */

namespace MistGeek\Shield;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- View variables are local to Admin::render().

$notices = array(
	'saved' => __( 'Settings saved. Run a scan to refresh your report.', 'mistgeek-shield' ),
	'busy'  => __( 'A scan step is busy. Try again in a moment.', 'mistgeek-shield' ),
	'stale' => __( 'This tab was showing a different scan. Review the current scan below.', 'mistgeek-shield' ),
	'error' => __( 'The settings could not be saved. Please try again.', 'mistgeek-shield' ),
);
?>
<div class="wrap mistsh-dashboard">
	<header class="mistsh-header">
		<div class="mistsh-brand">
			<span class="mistsh-mark dashicons dashicons-shield-alt" aria-hidden="true"></span>
			<div>
				<h1><?php esc_html_e( 'MistGeek Shield', 'mistgeek-shield' ); ?></h1>
				<p><?php echo esc_html( get_bloginfo( 'name' ) ); ?></p>
			</div>
		</div>
	</header>
	<nav class="mistsh-nav" aria-label="<?php esc_attr_e( 'MistGeek Shield navigation', 'mistgeek-shield' ); ?>">
		<?php foreach ( $tabs as $key => $nav_tab ) : ?>
			<a href="<?php echo esc_url( Admin::url( $key ) ); ?>" <?php echo $key === $view ? 'aria-current="page"' : ''; ?>>
				<span class="dashicons dashicons-<?php echo esc_attr( $nav_tab[1] ); ?>" aria-hidden="true"></span><?php echo esc_html( $nav_tab[0] ); ?>
			</a>
		<?php endforeach; ?>
	</nav>
	<?php if ( isset( $notices[ $notice ] ) ) : ?>
		<p class="mistsh-notice <?php echo 'saved' === $notice ? 'mistsh-notice-success' : 'mistsh-notice-error'; ?>" role="status"><?php echo esc_html( $notices[ $notice ] ); ?></p>
	<?php endif; ?>
	<?php if ( 'overview' === $view ) : ?>
		<?php include MISTSH_PATH . 'views/overview.php'; ?>
	<?php elseif ( 'findings' === $view ) : ?>
		<?php include MISTSH_PATH . 'views/findings.php'; ?>
	<?php elseif ( 'activity' === $view ) : ?>
		<?php include MISTSH_PATH . 'views/activity.php'; ?>
	<?php else : ?>
		<?php include MISTSH_PATH . 'views/settings.php'; ?>
	<?php endif; ?>
</div>
