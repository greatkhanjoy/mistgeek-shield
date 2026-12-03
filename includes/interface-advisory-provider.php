<?php
/**
 * Interface for advisory data sources.
 *
 * @package MistGeekShield
 */

namespace MistGeek\Shield;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

interface Advisory_Provider {
	/** Return normalized matches, a coverage flag and an optional retry delay. */
	public function lookup( array $package ): array;
}
