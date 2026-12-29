---
section: Changed
---
The optional MCP submodule supports MCP Sentinel 2.22 or later and 3.x (`>=2.22.0, <4.0.0`), and CI tests both. It now requires Sentinel's exfiltration-guard service, so a missing guard stops the tool instead of skipping the profile's response-size cap. Comments name the published Tool API release (`^10.5 || ^11`) as the Drupal 12 blocker. CI installs `drupal/core` in place of `drupal/core-recommended`, which pins a `masterminds/html5` version that Composer blocks over security advisories.
