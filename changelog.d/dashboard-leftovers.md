---
section: Changed
---
The dashboard stylesheet drops the unused `.audit-chain-tile--crit` rule;
status tiles only render `ok` and `warn`. The skip-guarded Charts kernel test
that CI never ran is removed. The successor-segments design note now describes
the shipped `drush audit-chain:recovery-export` contract.
