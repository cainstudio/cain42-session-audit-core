# Agent Session Audit Core (Open Core)

## Security fixes, 24 December 2026 (version 0.2.0)

Version 0.1.0 should not be used. These problems were found and fixed by CAIN after an outside scan listed this repository as unchanged. **Nobody outside CAIN has retested it yet.** The attacks are kept in `tests/test_hardening.py`.

- **Breaking.** The chain is keyed (`SessionAudit(key=...)`), so someone without the key cannot rebuild it.
- Events after `close` are refused. Changes to the agent, metadata or status, and removed events, are now noticed.
- `verify(session_id, expected_head)` compares with a head you kept elsewhere.

**Limits.** The log is kept in memory. Whoever holds the key and the log can rewrite it. Only a head stored elsewhere shows that.
