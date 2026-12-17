---
section: Tests
---
Rewrite stale CI comments: Key and Encrypt declare ^12,
security-supported Drupal minors on 2026-12-17 are 12.0,
11.5 and 11.4, and GitLab PREVIOUS_MINOR is 11.4. A Drupal
12 PHPUnit job is still not added: Drush 13 does not resolve
against Drupal 12's Symfony 8. The 11.3 and FIPS legs turn
off Composer advisory blocking so the last 11.3 release can
still install. That minor is out of security support.
