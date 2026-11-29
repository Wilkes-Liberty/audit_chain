---
section: Fixed
---
On PostgreSQL, verification, prefix sealing and exports no longer sort the
whole `audit_chain_log` table. Drupal's pgsql driver renders `orderBy('id',
'ASC')` as `ASC NULLS FIRST`, which the primary key cannot serve. Those reads
now walk closed id ranges through the primary key on every driver. Sites that
added an `(id DESC NULLS LAST)` workaround index can drop it after this
release; use `DROP INDEX CONCURRENTLY`. This release does not create, rename,
adopt or drop that index.
