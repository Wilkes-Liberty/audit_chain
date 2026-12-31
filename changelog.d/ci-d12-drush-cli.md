---
section: Tests
---
The Drupal 12 GitHub PHPUnit job still skips the recovery CLI: Drush 14 has no tagged release, so `drush/drush:^14` does not install against that scaffold's `minimum-stability: stable` (only `14.x-dev` exists). Comments now name that blocker. The unused FIPS Drush require is gone. GitLab's Drupal 12 MCP skip names the published Tool API constraint, not MCP Sentinel.
