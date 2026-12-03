# MistGeek Shield development

The `main` branch contains the plugin source and regression tests. The `wordpress-org` branch contains the files for the WordPress.org submission. The development workspace keeps the product roadmap and handoff notes outside this repository.

Run `tests/mistgeek-shield-regressions.php` with WP-CLI `eval-file` on an isolated WordPress installation using an `mgsqa_` table prefix. Activate the plugin and use a test administrator named `mgsfixture`.

The release tree contains `assets/`, `includes/`, `views/`, `license.txt`, `mistgeek-shield.php`, `readme.txt`, and `uninstall.php`. Verify the plugin header version and readme stable tag agree. Generate the ZIP from the release commit and run Plugin Check on its extracted folder.

```sh
git archive --format=zip --prefix=mistgeek-shield/ --output=mistgeek-shield.zip wordpress-org
```
