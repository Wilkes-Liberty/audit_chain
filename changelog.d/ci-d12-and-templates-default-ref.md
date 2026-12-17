---
section: Tests
---
Run the Drupal 12 PHPUnit job an earlier unreleased note still
describes as omitted. GitHub covers the base module (core installed
from source so tests/bootstrap.php is present). The Drush CLI leg
stays off, because Drush 13 does not resolve against Drupal 12.
GitLab opts into next-major testing against Drupal 12. GitLab
Templates follow the Drupal Association recommended ref instead of
main. Key and Encrypt now declare Drupal 12; comments that said they
had not are gone. PHPUnit 12 fails the run when a mock has no
expectations, so doubles that only stub return values are stubs.
Drupal 12 also requires every kernel test class to run in its own
process. The 11.3 and FIPS legs turn off Composer advisory blocking
so the last 11.3 release can still install.
