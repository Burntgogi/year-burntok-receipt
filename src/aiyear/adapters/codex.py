"""T0 Built-in Adapter: OpenAI Codex (~/.codex/sessions & archived_sessions, .jsonl + .zst)."""

from __future__ import annotations

import io
import json
import re
import shutil
import subprocess
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from aiyear.adapters.base import (
    AdapterCapabilities,
    AdapterResult,
    IdentityCollector,
    ShardWriter,
    in_buffered_year_window,
    parse_iso_to_utc_str,
)
from aiyear.core.projects import attribute_project, canonicalize_path_str
from aiyear.crypto import KeyRing
from aiyear.discover import safe_walk_files

_UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE)
_CODEX_EXT_RE = re.compile(r"\.(?:jsonl\.zst|jsonl|zst)$", re.IGNORECASE)
_MAX_DECOMPRESSED_BYTES = 512 * 1024 * 1024  # 512 MB safety ceiling per compressed rollout


class ZstDecoderUnavailableError(RuntimeError):
    """Raised when a .zst file cannot be decoded because no zstd backend is installed."""


def _detect_zst_backend() -> str | None:
    try:
        from compression import zstd as _stdlib_zstd  # type: ignore  # noqa: F401
        return "stdlib"
    except ImportError:
        pass
    try:
        import zstandard as _zstandard  # type: ignore  # noqa: F401
        return "zstandard"
    except ImportError:
        pass
    if shutil.which("zstd"):
        return "cli"
    return None


@contextmanager
def _iter_codex_lines(fp: Path, zst_backend: str | None) -> Iterator[Iterator[str]]:
    """Stream UTF-8 lines from plain .jsonl or zstd-compressed .jsonl.zst/.zst files."""
    is_zst = fp.suffix.lower() == ".zst"
    if not is_zst:
        with fp.open("r", encoding="utf-8", errors="replace") as fh:
            yield fh
        return

    if zst_backend is None:
        raise ZstDecoderUnavailableError("No zstd decoder available (Python <3.14 without zstandard or zstd CLI).")

    if zst_backend == "stdlib":
        from compression import zstd  # type: ignore

        with zstd.open(fp, mode="rt", encoding="utf-8", errors="replace") as fh:
            yield fh
        return

    if zst_backend == "zstandard":
        import zstandard  # type: ignore

        dctx = zstandard.ZstdDecompressor()

        def _gen_zstd_lines() -> Iterator[str]:
            obj = dctx.decompressobj()
            pending: list[bytes] = []
            saw_bytes = False

            def _emit_bytes(data: bytes) -> Iterator[str]:
                if not data:
                    return
                if b"\n" not in data:
                    pending.append(data)
                    return
                parts = data.split(b"\n")
                if pending:
                    pending.append(parts[0])
                    first = b"".join(pending)
                    pending.clear()
                else:
                    first = parts[0]
                yield first.decode("utf-8", errors="replace") + "\n"
                for mid in parts[1:-1]:
                    yield mid.decode("utf-8", errors="replace") + "\n"
                if parts[-1]:
                    pending.append(parts[-1])

            with fp.open("rb") as raw_fh:
                while True:
                    chunk = raw_fh.read(262144)
                    if not chunk:
                        break
                    saw_bytes = True
                    buf_in = chunk
                    while buf_in:
                        if obj.eof:
                            # Exact chunk-boundary concatenated frame: start a fresh frame decompressor
                            obj = dctx.decompressobj()
                        out = obj.decompress(buf_in)
                        yield from _emit_bytes(out)
                        if obj.eof:
                            flushed = obj.flush()
                            yield from _emit_bytes(flushed)
                            rem = obj.unused_data
                            if rem:
                                obj = dctx.decompressobj()
                                buf_in = rem
                            else:
                                buf_in = b""
                        else:
                            buf_in = b""
            flushed = obj.flush()
            yield from _emit_bytes(flushed)
            if saw_bytes and not obj.eof:
                raise OSError("Truncated zstd frame (missing end-of-frame marker)")
            if pending:
                rem = b"".join(pending)
                for part in rem.split(b"\n"):
                    if part:
                        yield part.decode("utf-8", errors="replace") + "\n"

        yield _gen_zstd_lines()
        return

    # CLI fallback: `zstd -dc`
    proc = subprocess.Popen(
        ["zstd", "-dc", "--", str(fp)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.stdout is not None
    try:
        text_stream = io.TextIOWrapper(proc.stdout, encoding="utf-8", errors="replace")
        yield text_stream
    finally:
        try:
            proc.stdout.close()
        except Exception:
            pass
        proc.wait(timeout=15)
        if proc.returncode != 0:
            raise OSError(f"zstd CLI failed with exit code {proc.returncode} on {fp.name}")


def _extract_fallback_sid(fp: Path) -> str:
    base = _CODEX_EXT_RE.sub("", fp.name)
    m = _UUID_RE.search(base)
    return m.group(0) if m else base


def _extract_parent_ref(payload: dict) -> str | None:
    for key in ("parent_thread_id", "parent_session_id", "forked_from_id"):
        val = payload.get(key)
        if val:
            return str(val)
    src = payload.get("source")
    if isinstance(src, dict):
        sub = src.get("subagent")
        if isinstance(sub, dict):
            ts = sub.get("thread_spawn")
            if isinstance(ts, dict) and ts.get("parent_thread_id"):
                return str(ts["parent_thread_id"])
    return None


def _is_subagent_source(payload: dict, parent_ref: str | None) -> bool:
    if parent_ref:
        return True
    src = payload.get("source")
    if isinstance(src, dict):
        return "subagent" in src
    return "subagent" in str(src or "").lower()


def _parse_iso_dt(ts: Any) -> datetime | None:
    """Parse ISO string or epoch seconds/ms into UTC datetime preserving sub-second precision."""
    if ts is None:
        return None
    if isinstance(ts, (int, float)):
        val = float(ts)
        if val <= 0:
            return None
        if val > 1e12:
            val /= 1000.0
        try:
            dt = datetime.fromtimestamp(val, tz=timezone.utc)
            return dt if 2015 <= dt.year <= 2100 else None
        except (OSError, OverflowError, ValueError):
            return None
    if isinstance(ts, str):
        s = ts.strip()
        if not s:
            return None
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(s)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            dt_utc = dt.astimezone(timezone.utc)
            return dt_utc if 2015 <= dt_utc.year <= 2100 else None
        except ValueError:
            return None
    return None


def _usage_tuple(obj: dict) -> tuple[int, int, int, int, int]:
    return (
        max(0, int(obj.get("input_tokens") or 0)),
        max(0, int(obj.get("output_tokens") or 0)),
        max(0, int(obj.get("cached_input_tokens") or 0)),
        max(0, int(obj.get("cache_write_input_tokens") or 0)),
        max(0, int(obj.get("reasoning_output_tokens") or 0)),
    )


class CodexAdapter:
    harness = "codex"
    adapter_ver = "2.1.0"
    origin = "builtin"
    capabilities = AdapterCapabilities(tokens=True, models=True, skills=True, tools=True, projects=True)

    def collect(
        self,
        roots: list[Path],
        *,
        year: int,
        host_ref: str,
        keyring: KeyRing,
        writer: ShardWriter,
        identity: IdentityCollector,
        seen_realpaths: set[str],
    ) -> AdapterResult:
        files: list[Path] = []
        for root in roots:
            files.extend(safe_walk_files(root, lambda fp: bool(_CODEX_EXT_RE.search(fp.name))))

        deduped_files: list[Path] = []
        total_bytes = 0
        for fp in sorted(set(files)):
            canon = (canonicalize_path_str(str(fp.resolve())) or str(fp.resolve())).lower()
            if canon in seen_realpaths:
                continue
            seen_realpaths.add(canon)
            deduped_files.append(fp)
            try:
                total_bytes += fp.stat().st_size
            except OSError:
                pass

        zst_backend = _detect_zst_backend()
        unreadable_zst_count = 0
        corrupted_zst_count = 0
        truncated_limit_count = 0
        ambiguous_initial_total_count = 0

        res = AdapterResult(
            harness=self.harness,
            adapter_ver=self.adapter_ver,
            origin=self.origin,
            evidence_state="configured" if deduped_files else "installed",
            files_seen=len(deduped_files),
            sources_bytes=total_bytes,
        )
        source_id = f"src_{self.harness}_01"
        observed = False

        for fp in deduped_files:
            fallback_sid = _extract_fallback_sid(fp)
            native_sid = fallback_sid
            root_sid = fallback_sid
            cwd: str | None = None
            cur_model: str | None = None
            cur_tier: str | None = None
            parent_sid: str | None = None
            is_subagent = False
            meta_seen = False
            meta_dt: datetime | None = None
            first_t: str | None = None
            last_t: str | None = None
            file_had_error = False

            # Track cumulative totals across ALL rows in file order (including prior-year rows)
            # so year-boundary sessions emit only in-year deltas and never overcount carried totals.
            prev_tot: tuple[int, int, int, int, int] | None = None
            prev_sum: int | None = None
            pending_last: tuple[int, int, int, int, int] = (0, 0, 0, 0, 0)
            tc_seen_count = 0
            first_tc_dt: datetime | None = None
            first_tc_inherited = False
            first_tc_missing_last = False
            prefix_le_meta_count = 0
            still_in_meta_prefix = True
            reset_gen = 0
            usage_rows: list[dict] = []
            act_rows: list[dict] = []
            bytes_read = 0
            hit_size_limit = False

            try:
                with _iter_codex_lines(fp, zst_backend) as fh:
                    for line_idx, line in enumerate(fh):
                        bytes_read += len(line)
                        if bytes_read > _MAX_DECOMPRESSED_BYTES:
                            file_had_error = True
                            hit_size_limit = True
                            break
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            rec = json.loads(line)
                        except json.JSONDecodeError:
                            file_had_error = True
                            continue
                        if not isinstance(rec, dict):
                            continue

                        ts = parse_iso_to_utc_str(rec.get("timestamp"))
                        rtype = rec.get("type")
                        payload = rec.get("payload")
                        if not isinstance(payload, dict):
                            payload = {}

                        if rtype == "session_meta":
                            if meta_seen:
                                # Forked subagents repeat the parent's session_meta on line 2; never overwrite own id.
                                continue
                            meta_seen = True
                            parent_ref = _extract_parent_ref(payload)
                            is_subagent = _is_subagent_source(payload, parent_ref)
                            own_id = payload.get("id")
                            sess_root = payload.get("session_id")
                            if own_id:
                                native_sid = str(own_id)
                            elif is_subagent:
                                native_sid = fallback_sid
                            elif sess_root:
                                native_sid = str(sess_root)
                            root_sid = str(sess_root or parent_ref or native_sid)
                            if parent_ref and str(parent_ref) != native_sid:
                                parent_sid = str(parent_ref)
                            if payload.get("cwd"):
                                cwd = str(payload["cwd"])
                            meta_ts = parse_iso_to_utc_str(payload.get("timestamp"))
                            ts = ts or meta_ts
                            meta_dts = [d for d in (_parse_iso_dt(rec.get("timestamp")), _parse_iso_dt(payload.get("timestamp"))) if d is not None]
                            if meta_dts:
                                meta_dt = max(meta_dts)

                        elif rtype == "turn_context":
                            if payload.get("model"):
                                cur_model = str(payload["model"])
                            if payload.get("cwd") and not cwd:
                                cwd = str(payload["cwd"])
                            if payload.get("service_tier"):
                                cur_tier = str(payload["service_tier"]).lower()

                        elif rtype == "event_msg":
                            ptype = payload.get("type")
                            if ptype == "thread_settings_applied":
                                settings = payload.get("thread_settings")
                                if isinstance(settings, dict):
                                    if settings.get("model"):
                                        cur_model = str(settings["model"])
                                    if settings.get("cwd") and not cwd:
                                        cwd = str(settings["cwd"])
                                    if settings.get("service_tier"):
                                        cur_tier = str(settings["service_tier"]).lower()
                                    if cur_tier in ("priority", "fast", "ultrafast") and ts and in_buffered_year_window(ts, year):
                                        act_rows.append(
                                            {
                                                "native_id": f"{native_sid}:tier:{line_idx}",
                                                "t": ts,
                                                "kind": "fast_mode",
                                                "name": cur_tier,
                                            }
                                        )
                            elif ptype == "token_count":
                                info = payload.get("info")
                                if isinstance(info, dict):
                                    tot = info.get("total_token_usage")
                                    last = info.get("last_token_usage")
                                    inc_reason = bool(info.get("last_usage_includes_reasoning", True))
                                    if isinstance(tot, dict) and tot.get("total_tokens") is not None:
                                        cur_tot = _usage_tuple(tot)
                                        cur_sum = max(0, int(tot.get("total_tokens") or 0))
                                        last_tot = _usage_tuple(last) if isinstance(last, dict) else None

                                        # Skip duplicate identical total_token_usage re-emissions
                                        if prev_tot is not None and cur_tot == prev_tot:
                                            continue

                                        # Compute delta strictly in file order:
                                        # - Ambiguous distinct-subagent initial cumulative without last_token_usage -> quarantine baseline
                                        # - First reading or counter reset -> emit at most last_token_usage minus pending_last
                                        # - Normal advance -> emit cur_tot - prev_tot minus any already-emitted last-only usage
                                        row_dt = _parse_iso_dt(rec.get("timestamp"))
                                        is_sub_now = bool(is_subagent and native_sid != root_sid)
                                        if prev_tot is None or prev_sum is None:
                                            if last_tot is None and is_sub_now and cur_sum > 0:
                                                # Quarantine ambiguous inherited baseline so parent tokens are never re-added
                                                ambiguous_initial_total_count += 1
                                                prev_tot = cur_tot
                                                prev_sum = cur_sum
                                                pending_last = (0, 0, 0, 0, 0)
                                                tc_idx = tc_seen_count
                                                tc_seen_count += 1
                                                if tc_idx == 0:
                                                    first_tc_dt = row_dt
                                                    first_tc_missing_last = True
                                                if still_in_meta_prefix:
                                                    if meta_dt is not None and row_dt is not None and row_dt <= meta_dt:
                                                        prefix_le_meta_count += 1
                                                    else:
                                                        still_in_meta_prefix = False
                                                continue
                                            if last_tot is not None:
                                                delta_tot = tuple(
                                                    min(last_tot[j], max(0, cur_tot[j] - pending_last[j])) for j in range(5)
                                                )
                                            else:
                                                delta_tot = tuple(max(0, cur_tot[j] - pending_last[j]) for j in range(5))
                                            pending_last = (0, 0, 0, 0, 0)
                                        elif cur_sum < prev_sum or cur_tot[0] < prev_tot[0] or cur_tot[1] < prev_tot[1]:
                                            reset_gen += 1
                                            if last_tot is not None:
                                                delta_tot = tuple(
                                                    min(last_tot[j], max(0, cur_tot[j] - pending_last[j])) for j in range(5)
                                                )
                                            else:
                                                delta_tot = tuple(max(0, cur_tot[j] - pending_last[j]) for j in range(5))
                                            pending_last = (0, 0, 0, 0, 0)
                                        else:
                                            raw_diff = (
                                                max(0, cur_tot[0] - prev_tot[0]),
                                                max(0, cur_tot[1] - prev_tot[1]),
                                                max(0, cur_tot[2] - prev_tot[2]),
                                                max(0, cur_tot[3] - prev_tot[3]),
                                                max(0, cur_tot[4] - prev_tot[4]),
                                            )
                                            delta_tot = tuple(max(0, raw_diff[j] - pending_last[j]) for j in range(5))
                                            pending_last = (0, 0, 0, 0, 0)

                                        prev_tot = cur_tot
                                        prev_sum = cur_sum

                                        if sum(delta_tot) == 0:
                                            continue

                                        tc_idx = tc_seen_count
                                        tc_seen_count += 1
                                        if tc_idx == 0:
                                            first_tc_dt = row_dt
                                            first_tc_inherited = bool(last_tot is not None and cur_tot != last_tot)
                                            first_tc_missing_last = bool(last_tot is None and cur_sum > 0)
                                        if still_in_meta_prefix:
                                            if meta_dt is not None and row_dt is not None and row_dt <= meta_dt:
                                                prefix_le_meta_count += 1
                                            else:
                                                still_in_meta_prefix = False

                                        if ts and in_buffered_year_window(ts, year):
                                            l_sig = last_tot if last_tot is not None else delta_tot
                                            usage_rows.append(
                                                {
                                                    "native_id": None,
                                                    "is_last_only": False,
                                                    "tc_idx": tc_idx,
                                                    "row_dt": row_dt,
                                                    "reset_gen": reset_gen,
                                                    "cur_tot": cur_tot,
                                                    "l_sig": l_sig,
                                                    "dedup": "strong",
                                                    "t": ts,
                                                    "seq": line_idx,
                                                    "model_raw": cur_model,
                                                    "in": delta_tot[0],
                                                    "out": delta_tot[1],
                                                    "cache_r": delta_tot[2],
                                                    "cache_w": delta_tot[3],
                                                    "reason": delta_tot[4],
                                                    "cache_in_input": True,
                                                    "reason_in_output": inc_reason,
                                                    "tok_mode": "delta",
                                                    "cum": cur_sum,
                                                    "counter_scope": None,
                                                    "service_tier": cur_tier,
                                                }
                                            )
                                    elif isinstance(last, dict) and last.get("total_tokens") is not None:
                                        last_tot = _usage_tuple(last)
                                        if sum(last_tot) > 0:
                                            row_dt = _parse_iso_dt(rec.get("timestamp"))
                                            tc_idx = tc_seen_count
                                            tc_seen_count += 1
                                            if tc_idx == 0:
                                                first_tc_dt = row_dt
                                            if still_in_meta_prefix:
                                                if meta_dt is not None and row_dt is not None and row_dt <= meta_dt:
                                                    prefix_le_meta_count += 1
                                                else:
                                                    still_in_meta_prefix = False
                                            pending_last = tuple(pending_last[j] + last_tot[j] for j in range(5))
                                            ord_val = payload.get("ordinal") if payload.get("ordinal") is not None else rec.get("ordinal")
                                            if ts and in_buffered_year_window(ts, year):
                                                usage_rows.append(
                                                    {
                                                        "native_id": None,
                                                        "is_last_only": True,
                                                        "tc_idx": tc_idx,
                                                        "row_dt": row_dt,
                                                        "reset_gen": reset_gen,
                                                        "l_sig": last_tot,
                                                        "ordinal": ord_val,
                                                        "dedup": "strong" if ord_val is not None else "weak",
                                                        "t": ts,
                                                        "seq": line_idx,
                                                        "model_raw": cur_model,
                                                        "in": last_tot[0],
                                                        "out": last_tot[1],
                                                        "cache_r": last_tot[2],
                                                        "cache_w": last_tot[3],
                                                        "reason": last_tot[4],
                                                        "cache_in_input": True,
                                                        "reason_in_output": inc_reason,
                                                        "tok_mode": "delta",
                                                        "cum": None,
                                                        "counter_scope": None,
                                                        "service_tier": cur_tier,
                                                    }
                                                )
                            elif ptype == "user_message" and ts and in_buffered_year_window(ts, year):
                                act_rows.append(
                                    {
                                        "native_id": f"{native_sid}:prompt:{rec.get('ordinal', line_idx)}",
                                        "t": ts,
                                        "kind": "prompt",
                                        "name": None,
                                    }
                                )

                        elif rtype == "response_item":
                            ptype = payload.get("type")
                            if ptype in ("function_call", "custom_tool_call") and ts and in_buffered_year_window(ts, year):
                                tname = str(payload.get("name") or "").strip()
                                call_id = str(payload.get("call_id") or f"{native_sid}:tool:{line_idx}")
                                if tname:
                                    act_rows.append(
                                        {
                                            "native_id": call_id,
                                            "t": ts,
                                            "kind": "tool",
                                            "name": tname,
                                        }
                                    )

                        if ts and in_buffered_year_window(ts, year):
                            if first_t is None or ts < first_t:
                                first_t = ts
                            if last_t is None or ts > last_t:
                                last_t = ts
            except ZstDecoderUnavailableError:
                unreadable_zst_count += 1
                continue
            except Exception:
                # Truncated/corrupted zst frame or IO error: keep rows already read before the break
                file_had_error = True
                if fp.suffix.lower() == ".zst":
                    corrupted_zst_count += 1

            if hit_size_limit:
                truncated_limit_count += 1
            if file_had_error:
                res.parse_errors += 1
            res.files_parsed += 1

            if first_t is None or last_t is None:
                continue

            observed = True
            sid = keyring.session_uid(self.harness, native_sid)
            p_uid = keyring.session_uid(self.harness, parent_sid) if parent_sid else None
            pkey, pname, ckey = attribute_project(cwd, host_ref, keyring)
            identity.record(pkey, pname, ckey)

            writer.write_session(
                session_uid=sid,
                project_key=pkey,
                source_id=source_id,
                first_t=first_t,
                last_t=last_t,
                parent_uid=p_uid,
                is_subagent=is_subagent,
                service_tier=cur_tier,
            )
            res.sessions += 1

            # Root sessions always emit root-scoped content keys so copied child/sibling prefixes dedup
            # against them. Subagent sessions use root-scoped keys ONLY for copied/inherited prefix rows
            # and session-scoped keys for their own independent turns, preventing false collisions when
            # two independent subagents under the same parent record identical usage tuples.
            is_distinct_subagent = is_subagent and native_sid != root_sid
            has_older_prefix = (
                prefix_le_meta_count >= 1
                and meta_dt is not None
                and first_tc_dt is not None
                and first_tc_dt < meta_dt
            )
            copied_prefix_len = (
                prefix_le_meta_count
                if (prefix_le_meta_count >= 2 or has_older_prefix or first_tc_inherited or first_tc_missing_last)
                else 0
            )

            last_only_occ: dict[tuple[int, str, tuple[int, int, int, int, int]], int] = {}
            for u in usage_rows:
                native_id = u["native_id"]
                if native_id is None:
                    l_sig = u["l_sig"]
                    is_copied_prefix_row = (
                        (not is_distinct_subagent)
                        or (u["tc_idx"] == 0 and (first_tc_inherited or first_tc_missing_last))
                        or (u["tc_idx"] < copied_prefix_len)
                    )
                    if u.get("is_last_only"):
                        ord_val = u.get("ordinal")
                        if ord_val is not None:
                            lt_sig = f"lt:{u['t']}|o:{ord_val}|l:{l_sig[0]}:{l_sig[1]}:{l_sig[2]}:{l_sig[3]}:{l_sig[4]}"
                        else:
                            occ_key = (int(u["reset_gen"]), str(u["t"]), l_sig)
                            occ_idx = last_only_occ.get(occ_key, 0)
                            last_only_occ[occ_key] = occ_idx + 1
                            lt_sig = f"lt:{u['t']}|n:{occ_idx}|l:{l_sig[0]}:{l_sig[1]}:{l_sig[2]}:{l_sig[3]}:{l_sig[4]}"
                        if is_copied_prefix_row:
                            native_id = f"root|{root_sid}|g:{u['reset_gen']}|{lt_sig}"
                        else:
                            ord_tok = ord_val if ord_val is not None else u["seq"]
                            native_id = f"sess|{native_sid}|g:{u['reset_gen']}|ltok:{ord_tok}:{u['t']}"
                    else:
                        cur_tot = u["cur_tot"]
                        sig = (
                            f"c:{cur_tot[0]}:{cur_tot[1]}:{cur_tot[2]}:{cur_tot[3]}:{cur_tot[4]}|"
                            f"l:{l_sig[0]}:{l_sig[1]}:{l_sig[2]}:{l_sig[3]}:{l_sig[4]}"
                        )
                        if is_copied_prefix_row:
                            native_id = f"root|{root_sid}|g:{u['reset_gen']}|{sig}"
                        else:
                            native_id = f"sess|{native_sid}|g:{u['reset_gen']}|{sig}"
                writer.write_usage(
                    k=keyring.event_key(self.harness, native_id),
                    dedup=u["dedup"],
                    session_uid=sid,
                    t=u["t"],
                    model_raw=u["model_raw"],
                    tok_in=u["in"],
                    tok_out=u["out"],
                    cache_r=u["cache_r"],
                    cache_w=u["cache_w"],
                    reason=u["reason"],
                    cache_in_input=u["cache_in_input"],
                    reason_in_output=u["reason_in_output"],
                    tok_mode=u["tok_mode"],
                    cum=u["cum"],
                    counter_scope=u["counter_scope"],
                    service_tier=u["service_tier"],
                    seq=u["seq"],
                )
                res.usage_events += 1

            for a in act_rows:
                writer.write_act(
                    k=keyring.act_key(self.harness, a["native_id"]),
                    session_uid=sid,
                    t=a["t"],
                    kind=a["kind"],
                    name=a["name"],
                )
                res.act_events += 1

        if unreadable_zst_count > 0:
            res.warnings.append(
                f"zst_decoder_missing: {unreadable_zst_count} compressed .zst Codex logs skipped "
                "(install `pip install zstandard`, Python 3.14+, or `zstd` CLI)"
            )
        if corrupted_zst_count > 0:
            res.warnings.append(f"codex_corrupted_zst: {corrupted_zst_count} compressed .zst Codex log(s) failed or truncated")
        if truncated_limit_count > 0:
            res.warnings.append(f"codex_decompression_limit_exceeded: {truncated_limit_count} Codex log(s) exceeded safety ceiling")
        if ambiguous_initial_total_count > 0:
            res.warnings.append(
                f"codex_ambiguous_initial_total: {ambiguous_initial_total_count} subagent rollout(s) lacked initial last_token_usage"
            )
        plain_parse_errs = max(0, res.parse_errors - corrupted_zst_count - truncated_limit_count)
        if plain_parse_errs > 0:
            res.warnings.append(f"codex_parse_errors: {plain_parse_errs} Codex log(s) contained malformed lines")
        if observed:
            res.evidence_state = "collected"
        writer.write_source(
            source_id=source_id,
            bytes_total=total_bytes,
            files_seen=res.files_seen,
            files_parsed=res.files_parsed,
            parse_errors=res.parse_errors,
            evidence_state=res.evidence_state,
            warnings=res.warnings,
        )
        return res
