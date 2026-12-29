<?php
/**
 * Reusable server-side pagination bar for data tables.
 * Expects $paged_data (total, page, pages, per_page), $base_view, and $base_args.
 *
 * @package MistGeekShield
 */

namespace MistGeek\Shield;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound
$total_items = (int) ( $paged_data['total'] ?? 0 );
$cur_page    = (int) ( $paged_data['page'] ?? 1 );
$total_pages = (int) ( $paged_data['pages'] ?? 1 );
if ( $total_pages <= 1 && $total_items <= 0 ) {
	return;
}
$page_param = $page_param ?? 'paged';
?>
<div class="mistsh-pagination">
	<span class="mistsh-page-meta">
		<?php
		/* translators: 1: total records, 2: current page, 3: total pages. */
		echo esc_html( sprintf( __( '%1$s record(s) · Page %2$s of %3$s', 'mistgeek-shield' ), number_format_i18n( $total_items ), number_format_i18n( $cur_page ), number_format_i18n( $total_pages ) ) );
		?>
	</span>
	<?php if ( $total_pages > 1 ) : ?>
		<div class="mistsh-page-links">
			<?php if ( $cur_page > 1 ) : ?>
				<a class="mistsh-button mistsh-button-glass mistsh-button-sm" href="<?php echo esc_url( Admin::url( $base_view, array_merge( $base_args, array( $page_param => $cur_page - 1 ) ) ) ); ?>"><?php esc_html_e( '← Prev', 'mistgeek-shield' ); ?></a>
			<?php endif; ?>
			<?php if ( $cur_page < $total_pages ) : ?>
				<a class="mistsh-button mistsh-button-glass mistsh-button-sm" href="<?php echo esc_url( Admin::url( $base_view, array_merge( $base_args, array( $page_param => $cur_page + 1 ) ) ) ); ?>"><?php esc_html_e( 'Next →', 'mistgeek-shield' ); ?></a>
			<?php endif; ?>
		</div>
	<?php endif; ?>
</div>
