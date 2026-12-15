# Known Data & Privacy Pitfalls (Regression-Tested)

Every pitfall below is locked into `tests/test_pitfalls.py`:

1. **Shared SQLite `bytes` Fan-Out**: Never multiply a shared DB size across sessions; record `sources_bytes` once per physical file.
2. **Live WAL Torn Snapshots**: Always snapshot SQLite via `sqlite3.Connection.backup()` + `PRAGMA quick_check(1)`, never raw copy or `immutable=1`.
3. **OS Home Directory as Top Project**: Exclude `/home/<u>`, `/Users/<u>`, `C:\Users\<u>`, `/root`, drive roots, temp, and UUID dirs.
4. **Mixed Timezone Derivation**: Derive `daily`, `monthly`, `weekdays`, and `hourly` exclusively from one `report_tz`.
5. **Skill Catalog False Positives**: Never grep prompt text for `Available skills`; count structured `tool_use`/`Skill` events only.
6. **Cumulative Counter Carryover & Resets**: Normalize `tok_mode="cumulative"` in a single core pass, detecting negative resets and quarantining parent-child carryover spikes.
7. **Fork / `--resume` Duplication**: Deduplicate at event key `k` and attribute duplicates to the earliest `first_t` session.
8. **WSL `/mnt/c` vs Windows `C:\` Double Counting**: Canonicalize paths before tracking seen files.
9. **Korean Particle Leaks (`Project에서`)**: Use ASCII identifier boundaries `(?<![A-Za-z0-9_])...(?![A-Za-z0-9_])` instead of Unicode `\b`.
10. **Compressed IPv6 (`::1`, `fe80::1`) & `http://` Path False Positives**: Explicitly test both.
11. **Common-Word Project Names (`web`, `app`, `claude`)**: Solved structurally by Positive Token Verification.
12. **Internal Model / Bedrock ARN / Azure Deployment Leaks**: Filtered by closed registry + closed vocabulary grammar.
13. **Variable Blur Width Side-Channel**: All public blur bars are fixed at `132px` and verified by Non-Interference.
14. **Official Rounded Figure Over-Counting**: Guarded by `Figure` disjointness checks.
