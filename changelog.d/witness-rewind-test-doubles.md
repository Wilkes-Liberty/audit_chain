---
section: Tests
---
Point ChainRewindTest at the shared ScriptedWitnessTransport and
MapWitnessDns doubles. The file-local RewindScriptTransport and
RewindMapDns copies are deleted. Queued items stay first-in,
first-out with status and body only.
