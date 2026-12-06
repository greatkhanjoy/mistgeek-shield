=== MistGeek Shield ===
Tags: security, site health, vulnerability, login protection, core integrity
Requires at least: 6.6
Tested up to: 7.1
Requires PHP: 8.2
Stable tag: 1.0.3
License: GPL-2.0-or-later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Review WordPress security and site health, see what needs attention, and limit repeated sign-in failures.

== Description ==

MistGeek Shield checks your WordPress installation and gives you a health score, prioritized findings, and recommendations you can review in the dashboard.

* Check WordPress configuration, installed plugins and themes, administrator accounts, PHP, database size, autoloaded options, and WP-Cron. The installed software inventory also lists detected must-use plugins and drop-ins.
* Run a manual scan or let WordPress schedule one daily. Reports show actual scan progress, items that need attention, and checks whose coverage was incomplete.
* Review up to 20 reports, filter findings by category and severity, and open the relevant WordPress screen to act.
* Optionally verify WordPress core files using official checksums, review plugin and theme maintenance dates, and compare installed versions against eligible NVD vulnerability advisories.
* Optionally rate-limit repeated failures on the standard WordPress login form and review alerts in the activity log.

The health score summarizes the checks the plugin was able to evaluate. Coverage varies by installation, current update metadata, and advisory availability. MistGeek Shield supports single-site WordPress installations.

== Installation ==

1. Install and activate **MistGeek Shield** in the Plugins screen.
2. Open **MistGeek Shield** and select **Run health scan**.
3. Review the **Findings** screen. Use **Settings** to choose daily scanning, optional external lookups, and sign-in protection.

== Frequently Asked Questions ==

= What if I see an Unchecked finding? =

Shield could not evaluate that check, for example because an optional service was off, WordPress update information was stale, or data was incomplete. The finding explains the reason. The dashboard tracks unchecked findings separately from passed checks.

= How do I get back in if login rate limiting blocks me? =

Wait until the current 15-minute window ends. For emergency access, add `define( 'MISTSH_DISABLE_LOGIN_LIMIT', true );` to `wp-config.php` above the line that loads `wp-settings.php`. Sign in, then turn off or reconfigure login protection before removing the constant. On sites using a reverse proxy, check that the server sets each visitor's actual connection address before enabling this feature.

= Can the plugin make changes to my site? =

The scanner reads system and configuration information. Recommendations link to the appropriate WordPress screens so you can decide how to act. Enabling login protection changes how the standard WordPress login form handles repeated failures.

= How are vulnerability matches determined? =

Shield uses NVD version ranges and available product identifiers. It checks up to 20 uncached components per scan, including WordPress core and eligible plugins and themes with a recognizable WordPress.org identity. It rotates the lookup queue on larger sites. The report marks incomplete results when the feed lacks applicability data or lists conditions beyond the scan. Confirm the affected component, version, and configuration in the advisory and check your vendors' advisories directly when necessary.

== External services ==

External lookups are disabled until an administrator enables them in Settings. The receiving service can see the connection IP address. WordPress update findings use WordPress's existing update metadata.

* **WordPress.org Checksums API** supplies official checksums for a core version and locale. Shield sends the installed WordPress version and locale to `api.wordpress.org` and compares the files locally. [Service documentation](https://developer.wordpress.org/reference/functions/get_core_checksums/) · [WordPress.org Terms of Service](https://wordpress.org/about/terms/) · [WordPress.org Privacy Policy](https://wordpress.org/about/privacy/).
* **WordPress.org Plugin and Theme APIs** supply last update dates for supported directory packages. Shield sends eligible plugin and theme slugs to `api.wordpress.org`. It caches dates locally for up to one week. [Plugin API documentation](https://developer.wordpress.org/reference/functions/plugins_api/) · [Theme API documentation](https://developer.wordpress.org/reference/functions/themes_api/) · [WordPress.org Terms of Service](https://wordpress.org/about/terms/) · [WordPress.org Privacy Policy](https://wordpress.org/about/privacy/).
* **NIST National Vulnerability Database** supplies public advisory data. Shield sends the names of supported software components as CPE product identifiers and their installed versions to `services.nvd.nist.gov`. It matches findings and caches lookups locally for up to 24 hours. [Service documentation and terms](https://nvd.nist.gov/developers/start-here) · [NIST Privacy Policy](https://www.nist.gov/privacy-policy).

This product uses data from the NVD API but is not endorsed or certified by the NVD.

== Privacy ==

MistGeek Shield stores scan results, activity events, and the most recent observed administrator login timestamp on the site. WordPress's personal data export and erasure tools can retrieve or remove the timestamp. Login protection uses a site-keyed hash of the connection IP address and stores neither raw IP addresses nor credentials. Activity is pruned after 30 days and capped at 10,000 events during scheduled maintenance. Deactivation keeps site data. Deletion removes the plugin's stored data and scheduled jobs.

== Changelog ==

= 1.0.3 =

* Replaced MySQL-specific locking, report upsert, login rate-limit counter, table migration, and database size queries with portable behavior for SQLite and WordPress Playground.
* Finalized expired background scan jobs cleanly when a scan step resumes after the active window.

= 1.0.2 =

* Adopted a distinct plugin prefix for WordPress hooks, options, database tables, and other identifiers. Existing settings and security history carry over automatically.

= 1.0.1 =

* Protected scans from stale dashboard controls and added cancellation without JavaScript.
* Improved scheduled scan recovery, installed software inventory, and WordPress maintenance update reporting.
* Rotated external lookup queues and tightened validation of advisory and checksum responses.
* Improved login rate-limit compatibility and added WordPress personal data export and erasure support.

= 1.0.0 =

* Initial release with scan history, actionable findings, optional integrity and advisory checks, scheduled scans, and login rate limiting.
