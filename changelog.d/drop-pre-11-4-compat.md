---
section: Removed
---
The procedural `hook_requirements()` bridge for Drupal 10.6. Drupal 11.4
calls only `hook_runtime_requirements()`, so the bridge never ran.
- The integer fallback for status-report severities. They are always
  `RequirementSeverity` values now.
- Tests, CI configuration, and coding-standards and static-analysis
  configuration from release packages (`.gitattributes` `export-ignore`).
