---
section: Fixed
---
Successor verification no longer holds the append mutex or locks rows while it reads the log. Scheduled verification runs it from cron, so on a site with a recovery segment every request that wrote an audit row waited until the whole log had been read. Rows appended during a run are checked by the next one. Preparation, activation, recovery export and archive checkpoints still hold the mutex.
