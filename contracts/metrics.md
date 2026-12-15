# Metrics & Derivation Specification (`aiyear`)

1. **Single Timezone Derivation**: All event timestamps are stored in UTC (`Z`). Annual window clipping (`[year-01-01 00:00, (year+1)-01-01 00:00)` in `report_tz`) and derivation of `daily`, `monthly`, `weekdays` (Mon=0..Sun=6), `hourly` (0..23), and 15-minute bucket caches happen exclusively in `aiyear.core.timezone`.
2. **Token Semantics**:
   - Each usage event declares `tok_incl.cache_in_input` and `tok_incl.reason_in_output`.
   - Total tokens per event = `in + (0 if cache_in_input else cache_r + cache_w) + out + (0 if reason_in_output else reason)`.
   - `null` means unavailable/unmeasured; `0` means observed zero.
3. **Cumulative-to-Delta**:
   - Events with `tok_mode = "cumulative"` are ordered by `(session_uid, counter_scope, t, k)` in `aiyear.core.counters`.
   - Negative delta indicates a counter reset (new baseline); non-monotonic/unbounded carryover jumps are flagged in `reconciliation.PRIVATE.json`.
4. **Cross-Machine & Fork Deduplication**:
   - Event key `k = HMAC(K_dedup, harness | native_msg_or_req_id)` is merged by SQLite `UNIQUE(k)`.
   - When the same `k` appears in forked/resumed sessions, it stays attributed to the session with the earliest `first_t`.
5. **Project Attribution**:
   - Working directories equal to OS home roots (`/home/<u`, `/Users/<u`, `C:\Users\<u`, `/root`), drive roots (`C:\`, `/`), or temp/UUID sandbox paths are classified as `(unassigned)` and excluded from Top Productions.
6. **Official Dashboard Figures**:
   - Wrapped in `Figure{value, provenance, precision, lo, hi, metric_def, covers, as_of}`.
   - Summable with local measurements only when `covers` are provably disjoint and `metric_def` matches; otherwise displayed side-by-side.
