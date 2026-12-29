=== MistGeek Shield ===
Tags: security, malware scanner, audit log, brute force, hardening
Requires at least: 6.6
Tested up to: 7.2
Requires PHP: 8.2
Stable tag: 1.1.0
License: GPL-2.0-or-later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

WordPress security cockpit with user session & audit logs, malware scanner, brute-force protection, hardening, and site health checks.

== Description ==

MistGeek Shield protects your WordPress installation through a unified glassmorphism security cockpit that combines site health scanning, user session tracking, activity auditing, malware scanning, brute-force defense, and hardening controls.

* **User Sessions & Activity Audit Log** — Track which user logged in, when, from which IP address, browser, OS, device type, and country (optional GeoIP lookup), what actions they performed (posts, media, plugins, themes, users, core options, security events), and when they logged out. Revoke active sessions directly from the dashboard.
* **Malware & Virus Scanner** — Run a bounded, resumable full-website scan across files (PHP, JS, HTML, dotfiles, double extensions, PHP inside uploads) and optionally database tables (posts, options, comments) to detect webshells and malicious injections. Quarantine suspicious files safely inside a protected vault, restore them anytime, ignore false positives, or delete quarantined copies permanently.
* **Brute-Force Protection & IP Manager** — Configure maximum failed login attempts, detection window, lockout duration, optional automatic IP blocking, and sitewide IP blocklist enforcement. Manage manual IPv4/IPv6 allowlist and blocklist rules with expiration timers.
* **WordPress Hardening** — One-click toggles to disable XML-RPC and pingback headers, block author/?author=N and anonymous REST user enumeration, disable the theme/plugin file editor, hide the WordPress generator version tag, and send HTTP security headers (including HSTS on HTTPS).
* **Site Health & Vulnerability Checks** — Check WordPress configuration, plugins, themes, administrator accounts, PHP, database size, autoloaded options, WP-Cron, and optional core checksums, directory maintenance dates, and NIST NVD vulnerability advisories.

All external lookups are disabled by default until explicitly enabled in Settings. MistGeek Shield supports single-site WordPress installations and works on both MySQL and SQLite.

== Installation ==

1. Install and activate **MistGeek Shield** in the Plugins screen.
2. Open **MistGeek Shield** to view your security cockpit.
3. Run a **Health Scan** or open **Malware Scanner** to scan files and database content.
4. Use **Sessions & Audit** to review user login/logout history, devices, IPs, countries, and site changes.
5. Configure brute-force limits, hardening toggles, and IP rules under **Protection**.
6. Manage scan schedules and opt-in external services under **Settings**.

== Frequently Asked Questions ==

= What if I see an Unchecked finding? =

Shield could not evaluate that check, for example because an optional service was off, WordPress update information was stale, or data was incomplete. The finding explains the reason. The dashboard tracks unchecked findings separately from passed checks.

= How do I get back in if login rate limiting or IP blocking blocks me? =

Wait until the lockout expires. For emergency access, add `define( 'MISTSH_DISABLE_LOGIN_LIMIT', true );` to `wp-config.php` above the line that loads `wp-settings.php`. Sign in, then turn off or reconfigure login protection before removing the constant. On sites using a reverse proxy, check that the server sets each visitor's actual connection address before enabling this feature.

= What does Quarantine do? =

Quarantine moves a flagged file out of its active path into `wp-content/mistsh-quarantine/` protected by `.htaccess`, `web.config`, and `index.php` deny rules. You can restore quarantined files anytime or delete them permanently from the Malware Scanner tab. Core bootstrap files (`wp-config.php`, `.htaccess`, `index.php`, `wp-load.php`, `wp-settings.php`, `wp-login.php`) and MistGeek Shield itself are protected from automatic quarantine.

= How are vulnerability matches determined? =

Shield uses NVD version ranges and available product identifiers. It checks up to 20 uncached components per scan, including WordPress core and eligible plugins and themes with a recognizable WordPress.org identity. It rotates the lookup queue on larger sites. Confirm the affected component, version, and configuration in the advisory and check your vendors' advisories directly when necessary.

== External services ==

External lookups are disabled until an administrator enables them in Settings. The receiving service can see the connection IP address. WordPress update findings use WordPress's existing update metadata.

* **WordPress.org Checksums API** supplies official checksums for a core version and locale. Shield sends the installed WordPress version and locale to `api.wordpress.org` and compares the files locally. [Service documentation](https://developer.wordpress.org/reference/functions/get_core_checksums/) · [WordPress.org Terms of Service](https://wordpress.org/about/terms/) · [WordPress.org Privacy Policy](https://wordpress.org/about/privacy/).
* **WordPress.org Plugin and Theme APIs** supply last update dates for supported directory packages. Shield sends eligible plugin and theme slugs to `api.wordpress.org`. It caches dates locally for up to one week. [Plugin API documentation](https://developer.wordpress.org/reference/functions/plugins_api/) · [Theme API documentation](https://developer.wordpress.org/reference/functions/themes_api/) · [WordPress.org Terms of Service](https://wordpress.org/about/terms/) · [WordPress.org Privacy Policy](https://wordpress.org/about/privacy/).
* **NIST National Vulnerability Database** supplies public advisory data. Shield sends the names of supported software components as CPE product identifiers and their installed versions to `services.nvd.nist.gov`. It matches findings and caches lookups locally for up to 24 hours. [Service documentation and terms](https://nvd.nist.gov/developers/start-here) · [NIST Privacy Policy](https://www.nist.gov/privacy-policy).
* **ipwho.is GeoIP API** (optional, off by default) resolves country names and ISO codes for public sign-in IP addresses when enabled in Settings. Private and loopback addresses are never sent. Results are cached locally for 7 days. [Service documentation](https://ipwhois.io/documentation) · [Privacy Policy](https://ipwhois.io/privacy).

This product uses data from the NVD API but is not endorsed or certified by the NVD.

== Privacy ==

MistGeek Shield stores scan results, malware findings, user session logs (username, IP address, optional country, browser/OS/device summary, login/logout timestamps), activity audit events, IP allow/block rules, and the most recent observed administrator login timestamp locally on the site. WordPress's personal data export and erasure tools retrieve or remove stored user timestamps, sessions, and audit records. Sessions are pruned after 90 days, audit events after 30 days (capped at 10,000 events), and expired IP rules during scheduled maintenance. Deactivation keeps site data. Deletion removes the plugin's stored data, quarantine vault, and scheduled jobs.

== Changelog ==

= 1.1.0 =

* Added User Sessions & Activity Audit Log tracking login/logout times, IP address, browser/OS/device type, optional country lookup (`ipwho.is`, opt-in OFF by default), session revocation, and site activity events with server-side search, filtering, sorting, and pagination.
* Added bounded, resumable Malware & Virus Scanner for website files (including uploads PHP detection, double extensions, and hidden dotfiles) and optional database content scanning, with safe quarantine, restore, ignore, and permanent delete controls.
* Added configurable brute-force protection (attempts, window, lockout duration, optional auto-blocking), IPv4/IPv6 allowlist & blocklist manager, sitewide IP blocking option, uploads PHP execution guard guidance, and one-click WordPress hardening switches (disable XML-RPC, block user enumeration, disable file editor, hide WP version, HTTP security headers).
* Redesigned the entire admin dashboard with a responsive, scoped glassmorphism UI across 6 tabs.
* Expanded WordPress privacy exporter and eraser to cover session and audit records.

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
