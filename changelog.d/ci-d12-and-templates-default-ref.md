---
section: Tests
---
Run Drupal 12 PHPUnit on GitHub for the base module (core installed
from source so tests/bootstrap.php is present), and opt GitLab into
next-major testing against Drupal 12. GitLab Templates follow the
Drupal Association recommended ref instead of main. Key and Encrypt
now declare Drupal 12; comments that said they had not are gone.
PHPUnit 12 fails the run when a mock has no expectations, so doubles
that only stub return values are stubs. Drupal 12 also requires every
kernel test class to run in its own process. The 11.3 and FIPS legs
turn off Composer advisory blocking so the last 11.3 release can
still install.
