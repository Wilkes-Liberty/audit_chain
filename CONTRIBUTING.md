# Contributing

Module bugs and features belong in the Drupal.org project issue queue.
GitHub-specific workflow work uses this repository's GitHub issues.
Run the existing project checks before opening a pull request.

For release-worthy changes, follow [the changelog workflow](.github/CHANGELOG.md).

## Verification across hosts

I use [Drupal.org CI](https://git.drupalcode.org/project/audit_chain/-/pipelines)
for the shared Drupal checks. GitHub adds MCP tools, SQLite, PostgreSQL, MySQL and OpenSSL FIPS coverage.

Compare the full commit IDs before using a result from another host.
Record any pending or failed checks in the review. After an approved
merge, mirror the reviewed branch without force and verify that revision
on Drupal.org before packaging. Review skipped and allowed failures separately.
