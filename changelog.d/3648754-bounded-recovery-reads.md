---
section: Fixed
---
Successor recovery verification, recovery snapshots and surviving-anchor
checks read `audit_chain_log` in closed id ranges of 1,000 rows instead of
one result set. Scheduled verification runs successor verification from cron.
On PostgreSQL the driver buffers a whole result set in client memory outside
PHP's `memory_limit`, so a successor of a few million rows could get the cron
process killed for running out of memory. The cron lock then stayed held and
no later hook ran. Each batch is still read `FOR UPDATE` under the append
mutex, so locking is unchanged.
