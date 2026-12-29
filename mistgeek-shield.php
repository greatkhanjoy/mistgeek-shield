<?php
/**
 * Plugin Name: MistGeek Shield
 * Description: WordPress security, malware scanner, user session & activity audit log, brute-force protection, and site health platform.
 * Version: 1.1.0
 * Requires at least: 6.6
 * Requires PHP: 8.2
 * Author: mistgeek
 * Author URI: https://mistgeek.com
 * License: GPL-2.0-or-later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: mistgeek-shield
 *
 * @package MistGeekShield
 */

namespace MistGeek\Shield;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'MISTSH_VERSION', '1.1.0' );
define( 'MISTSH_FILE', __FILE__ );
define( 'MISTSH_PATH', plugin_dir_path( __FILE__ ) );

require_once MISTSH_PATH . 'includes/class-lock.php';
require_once MISTSH_PATH . 'includes/class-store.php';
require_once MISTSH_PATH . 'includes/class-legacy-storage.php';
require_once MISTSH_PATH . 'includes/class-client-info.php';
require_once MISTSH_PATH . 'includes/class-audit.php';
require_once MISTSH_PATH . 'includes/class-audit-queries.php';
require_once MISTSH_PATH . 'includes/class-hardening.php';
require_once MISTSH_PATH . 'includes/class-reports.php';
require_once MISTSH_PATH . 'includes/class-inventory.php';
require_once MISTSH_PATH . 'includes/class-local-checks.php';
require_once MISTSH_PATH . 'includes/class-core-integrity.php';
require_once MISTSH_PATH . 'includes/class-directory-checks.php';
require_once MISTSH_PATH . 'includes/interface-advisory-provider.php';
require_once MISTSH_PATH . 'includes/class-nvd-provider.php';
require_once MISTSH_PATH . 'includes/class-advisories.php';
require_once MISTSH_PATH . 'includes/class-scanner.php';
require_once MISTSH_PATH . 'includes/class-malware-signatures.php';
require_once MISTSH_PATH . 'includes/class-quarantine.php';
require_once MISTSH_PATH . 'includes/class-malware-scanner.php';
require_once MISTSH_PATH . 'includes/class-malware-queries.php';
require_once MISTSH_PATH . 'includes/class-login.php';
require_once MISTSH_PATH . 'includes/class-privacy.php';
require_once MISTSH_PATH . 'includes/class-admin-actions.php';
require_once MISTSH_PATH . 'includes/class-admin.php';
require_once MISTSH_PATH . 'includes/class-plugin.php';

Plugin::register();
