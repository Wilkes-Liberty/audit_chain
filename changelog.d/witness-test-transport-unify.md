---
section: Tests
---
Share one scripted witness HTTP double between unit and kernel tests.
The unit FIFO stub omitted host matching and max-bytes checks, so the
two doubles could drift. Kernel tests import the Unit helper; there is
no Drupal kernel in the double itself.
