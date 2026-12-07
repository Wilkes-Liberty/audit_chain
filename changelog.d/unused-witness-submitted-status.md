---
section: Changed
---
Drop the unused witness receipt status `submitted`. Production backends
only persist `pending` or `confirmed`; the archival contract now matches.
The receipt table's `submitted` column remains the submission timestamp.
