"""Triple Public Verification Gate: Positive Token Verification + Non-Interference + Canary/Denylist/PNG."""

from __future__ import annotations

import hashlib
import json
import re
import struct
import unicodedata
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

from aiyear import CANARY_PREFIX, SCHEMA_PUBLIC
from aiyear.privacy.model_filter import (
    is_closed_vocab_public_model,
    load_public_registry,
    validate_explicit_allow_model,
    validate_explicit_allow_skill,
)
from aiyear.privacy.projection import UNIFORM_BLUR_WIDTH_PX

# High-confidence leak patterns (with http:// excluded from Windows drive letter match)
_WIN_PATH_RE = re.compile(r"(?<![A-Za-z0-9_/:])[A-Za-z]:[\\/][A-Za-z0-9_.\-\\/\s]{2,}")
_POSIX_HOME_RE = re.compile(r"(?:/Users/[A-Za-z0-9._\-]+|/home/[A-Za-z0-9._\-]+|file:///)")
_IPV4_RE = re.compile(r"(?<![0-9.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![0-9.])")
_IPV6_RE = re.compile(
    r"(?<![A-Za-z0-9:])(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}(?![A-Za-z0-9:])"
    r"|(?<![A-Za-z0-9:])(?:[0-9a-fA-F]{0,4}:){1,6}:[0-9a-fA-F]{0,4}(?![A-Za-z0-9:])"
)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_CANARY_RE = re.compile(re.escape(CANARY_PREFIX) + r"[A-Za-z0-9_\-]+")
_PROJECT_ALIAS_RE = re.compile(r"^project-(\d{2})$", re.IGNORECASE)
_OTHER_MODEL_RE = re.compile(r"^other-model-(\d{2})$", re.IGNORECASE)
_OTHER_ALIAS_RE = re.compile(r"^other-(?:model|harness)-(\d{2})$", re.IGNORECASE)
_OTHER_HARNESS_KEY_RE = re.compile(r"^other_harness_(\d{2})$", re.IGNORECASE)
_OTHER_HARNESS_LABEL_RE = re.compile(r"^OTHER-HARNESS-(\d{2})$")
_SKILL_ALIAS_RE = re.compile(r"^skill-(\d{2})$", re.IGNORECASE)

_PUBLIC_ROOT_KEYS = frozenset({
    "schema_version", "edition", "year", "timezone", "as_of", "profile", "hero",
    "summary", "daily", "monthly", "weekdays", "hourly", "harnesses", "models",
    "models_meta", "skills", "skills_meta", "projects", "speed_modes",
    "speed_modes_sessions", "records", "coverage",
})
_SCHEMA_DICT_KEYS: dict[str, frozenset[str]] = {
    "profile": frozenset({"display_name", "handle", "tagline"}),
    "hero": frozenset({"mode", "headline_tokens", "is_approximate", "local_measured_tokens", "official_tokens", "segments"}),
    "hero.segment": frozenset({"label", "tokens", "style", "provenance"}),
    "summary": frozenset({
        "sessions", "main_sessions", "subagent_sessions", "tokens_measured", "tokens_input",
        "tokens_cached", "tokens_output", "tokens_reasoning", "tokens_other", "cache_hit_pct",
        "events", "active_days", "longest_streak", "current_streak", "observed_harnesses", "total_projects",
    }),
    "daily": frozenset({"date", "month", "weekday", "sessions", "main_sessions", "tokens", "events"}),
    "monthly": frozenset({"month", "label", "sessions", "tokens", "events", "active_days"}),
    "weekdays": frozenset({"weekday", "label", "sessions", "tokens", "events"}),
    "hourly": frozenset({"hour", "label", "sessions", "tokens"}),
    "harnesses": frozenset({
        "harness", "label", "sessions", "main_sessions", "subagent_sessions", "tokens",
        "tokens_input", "tokens_cached", "tokens_output", "tokens_reasoning", "events",
    }),
    "models": frozenset({"model", "tokens", "events", "sessions"}),
    "models_meta": frozenset({"distinct_count", "tail_tokens"}),
    "skills": frozenset({"name", "count", "sessions"}),
    "skills_meta": frozenset({"total_invocations", "unique"}),
    "projects": frozenset({
        "rank", "label", "redacted", "blur_width", "sessions", "tokens", "events",
        "active_days", "harness_count", "model_count",
    }),
    "speed_modes": frozenset({"fast", "ultrafast", "priority"}),
    "speed_modes_sessions": frozenset({"fast", "ultrafast", "priority"}),
    "records": frozenset({"peak_session_tokens", "longest_session_sec"}),
    "coverage": frozenset({"observed_harnesses", "files_parsed", "parse_errors"}),
}


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _is_num(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


_FIELD_TYPES: dict[str, dict[str, str]] = {
    "root": {"schema_version": "str", "edition": "str", "year": "int", "timezone": "str", "as_of": "str"},
    "profile": {"display_name": "str", "handle": "str", "tagline": "str"},
    "hero": {
        "mode": "str", "headline_tokens": "int", "is_approximate": "bool",
        "local_measured_tokens": "int", "official_tokens": "int", "segments": "list",
    },
    "hero.segment": {"label": "str", "tokens": "int", "style": "str", "provenance": "str"},
    "summary": {
        "sessions": "int", "main_sessions": "int", "subagent_sessions": "int", "tokens_measured": "int",
        "tokens_input": "int", "tokens_cached": "int", "tokens_output": "int", "tokens_reasoning": "int",
        "tokens_other": "int", "cache_hit_pct": "num_or_none", "events": "int", "active_days": "int",
        "longest_streak": "int", "current_streak": "int", "observed_harnesses": "int", "total_projects": "int",
    },
    "daily": {"date": "str", "month": "int", "weekday": "int", "sessions": "int", "main_sessions": "int", "tokens": "int", "events": "int"},
    "monthly": {"month": "int", "label": "str", "sessions": "int", "tokens": "int", "events": "int", "active_days": "int"},
    "weekdays": {"weekday": "int", "label": "str", "sessions": "int", "tokens": "int", "events": "int"},
    "hourly": {"hour": "int", "label": "str", "sessions": "int", "tokens": "int"},
    "harnesses": {
        "harness": "str", "label": "str", "sessions": "int", "main_sessions": "int", "subagent_sessions": "int",
        "tokens": "int", "tokens_input": "int", "tokens_cached": "int", "tokens_output": "int",
        "tokens_reasoning": "int", "events": "int",
    },
    "models": {"model": "str", "tokens": "int", "events": "int", "sessions": "int"},
    "models_meta": {"distinct_count": "int", "tail_tokens": "int"},
    "skills": {"name": "str", "count": "int", "sessions": "int"},
    "skills_meta": {"total_invocations": "int", "unique": "int"},
    "projects": {
        "rank": "int", "label": "str", "redacted": "bool", "blur_width": "int", "sessions": "int",
        "tokens": "int", "events": "int", "active_days": "int", "harness_count": "int", "model_count": "int",
    },
    "speed_modes": {"fast": "int", "ultrafast": "int", "priority": "int"},
    "speed_modes_sessions": {"fast": "int", "ultrafast": "int", "priority": "int"},
    "records": {"peak_session_tokens": "int", "longest_session_sec": "int"},
    "coverage": {"observed_harnesses": "int", "files_parsed": "int", "parse_errors": "int"},
}


def _check_field_types(obj: dict[str, Any], schema_key: str, fp_name: str, errors: list[str]) -> None:
    spec = _FIELD_TYPES.get(schema_key, {})
    for k, expected in spec.items():
        if k not in obj:
            continue
        v = obj[k]
        ok = (
            (expected == "str" and isinstance(v, str))
            or (expected == "int" and _is_int(v))
            or (expected == "bool" and isinstance(v, bool))
            or (expected == "num_or_none" and (v is None or _is_num(v)))
            or (expected == "list" and isinstance(v, list))
        )
        if not ok:
            errors.append(f"{fp_name}: invalid type for {schema_key}.{k} (expected {expected}, got {type(v).__name__})")


def _validate_closed_public_schema(data: Any, fp_name: str, errors: list[str]) -> None:
    """Enforce closed additionalProperties=false and strict scalar types across aiyear.public/1.0 JSON DTO."""
    if not isinstance(data, dict):
        errors.append(f"{fp_name}: public JSON root must be an object")
        return
    extra_root = sorted(set(data.keys()) - _PUBLIC_ROOT_KEYS)
    if extra_root:
        errors.append(f"{fp_name}: unexpected top-level keys in public JSON: {extra_root}")
    _check_field_types(data, "root", fp_name, errors)

    for obj_key in ("profile", "hero", "summary", "models_meta", "skills_meta", "speed_modes", "speed_modes_sessions", "records", "coverage"):
        val = data.get(obj_key)
        if isinstance(val, dict):
            extra = sorted(set(val.keys()) - _SCHEMA_DICT_KEYS[obj_key])
            if extra:
                errors.append(f"{fp_name}: unexpected keys in {obj_key}: {extra}")
            _check_field_types(val, obj_key, fp_name, errors)
        elif val is not None:
            errors.append(f"{fp_name}: {obj_key} must be an object")

    hero = data.get("hero")
    if isinstance(hero, dict) and isinstance(hero.get("segments"), list):
        for seg in hero["segments"]:
            if not isinstance(seg, dict):
                errors.append(f"{fp_name}: hero.segments entry must be an object")
                continue
            extra = sorted(set(seg.keys()) - _SCHEMA_DICT_KEYS["hero.segment"])
            if extra:
                errors.append(f"{fp_name}: unexpected keys in hero.segments: {extra}")
            _check_field_types(seg, "hero.segment", fp_name, errors)

    for arr_key in ("daily", "monthly", "weekdays", "hourly", "harnesses", "models", "skills", "projects"):
        arr = data.get(arr_key)
        if arr is None:
            continue
        if not isinstance(arr, list):
            errors.append(f"{fp_name}: {arr_key} must be a list")
            continue
        allowed = _SCHEMA_DICT_KEYS[arr_key]
        for item in arr:
            if not isinstance(item, dict):
                errors.append(f"{fp_name}: {arr_key} item must be an object")
                continue
            extra = sorted(set(item.keys()) - allowed)
            if extra:
                errors.append(f"{fp_name}: unexpected keys in {arr_key} item: {extra}")
            _check_field_types(item, arr_key, fp_name, errors)
_NUMERIC_TOKEN_RE = re.compile(r"^[~≈+\-]?\d[\d.,:%kmb+]*$", re.IGNORECASE)
_DATE_TOKEN_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_FORBIDDEN_PNG_CHUNKS = {b"tEXt", b"zTXt", b"iTXt", b"eXIf"}


class _HTMLTokenExtractor(HTMLParser):
    """Extract visible text, comments, data-* attributes, title/aria attributes, and blur widths."""

    def __init__(self) -> None:
        super().__init__()
        self.text_chunks: list[str] = []
        self.comments: list[str] = []
        self.attr_values: list[str] = []
        self.blur_widths: list[int] = []
        self.embedded_json: str | None = None
        self._in_style_or_script = False
        self._in_facts_script = False
        self._facts_buf: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        if tag in ("style", "script"):
            self._in_style_or_script = True
            if tag == "script" and attr_map.get("id") == "aiyear-data":
                self._in_facts_script = True
                self._facts_buf = []
        for k, v in attrs:
            if v is None:
                continue
            if k == "data-blur-width":
                try:
                    self.blur_widths.append(int(v))
                except ValueError:
                    self.blur_widths.append(-1)
            if k in ("title", "aria-label", "alt") or k.startswith("data-"):
                self.attr_values.append(v)

    def handle_endtag(self, tag: str) -> None:
        if tag in ("style", "script"):
            if self._in_facts_script:
                self.embedded_json = "".join(self._facts_buf).strip()
                self._in_facts_script = False
            self._in_style_or_script = False

    def handle_data(self, data: str) -> None:
        if self._in_facts_script:
            self._facts_buf.append(data)
        elif not self._in_style_or_script:
            if data.strip():
                self.text_chunks.append(data)

    def handle_comment(self, data: str) -> None:
        self.comments.append(data)


def _norm(text: str) -> str:
    return unicodedata.normalize("NFKC", text).casefold()


def _tokenize_words(text: str) -> set[str]:
    norm = _norm(text)
    return {tok for tok in re.findall(r"[a-z0-9가-힣][a-z0-9가-힣._:@/\-]*", norm) if tok}


def _reject_dup_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON object key: {k!r}")
        out[k] = v
    return out


def _collect_json_strings(obj: Any, out: list[str]) -> None:
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                out.append(k)
            _collect_json_strings(v, out)
    elif isinstance(obj, list):
        for item in obj:
            _collect_json_strings(item, out)


def ascii_boundary_contains(haystack: str, needle: str) -> bool:
    """Detect needle even when followed by Korean particles (e.g. 'ProjectAlpha에서')."""
    h = _norm(haystack)
    n = _norm(needle).strip()
    if not n:
        return False
    pat = re.compile(r"(?<![A-Za-z0-9_])" + re.escape(n) + r"(?![A-Za-z0-9_])")
    return pat.search(h) is not None


def verify_png_clean(png_path: Path, expected_width: int = 1600, expected_height: int = 2000) -> list[str]:
    """Inspect PNG signature, IHDR dimensions, non-blank size, and absence of metadata chunks."""
    errors: list[str] = []
    raw = png_path.read_bytes()
    if len(raw) < 33 or raw[:8] != b"\x89PNG\r\n\x1a\n":
        return [f"{png_path.name}: invalid PNG header"]
    pos = 8
    width = height = 0
    while pos + 8 <= len(raw):
        length = struct.unpack(">I", raw[pos : pos + 4])[0]
        ctype = raw[pos + 4 : pos + 8]
        cdata = raw[pos + 8 : pos + 8 + length]
        if ctype == b"IHDR" and len(cdata) >= 8:
            width, height = struct.unpack(">II", cdata[:8])
        if ctype in _FORBIDDEN_PNG_CHUNKS:
            errors.append(f"{png_path.name}: forbidden PNG metadata chunk {ctype.decode('ascii', 'ignore')}")
        pos += 12 + length
        if ctype == b"IEND":
            break
    if width != expected_width or height != expected_height:
        errors.append(f"{png_path.name}: expected {expected_width}x{expected_height}, got {width}x{height}")
    if len(raw) < 10_000:
        errors.append(f"{png_path.name}: suspiciously tiny/blank PNG ({len(raw)} bytes)")
    # Raw byte canary check
    if CANARY_PREFIX.encode("ascii") in raw:
        errors.append(f"{png_path.name}: private canary found in raw PNG bytes")
    return errors


def strip_png_metadata(png_path: Path) -> None:
    """Remove tEXt, zTXt, iTXt, and eXIf chunks from a PNG file using stdlib only."""
    raw = png_path.read_bytes()
    if raw[:8] != b"\x89PNG\r\n\x1a\n":
        return
    out = bytearray(raw[:8])
    pos = 8
    while pos + 8 <= len(raw):
        length = struct.unpack(">I", raw[pos : pos + 4])[0]
        ctype = raw[pos + 4 : pos + 8]
        chunk_end = pos + 12 + length
        if ctype not in _FORBIDDEN_PNG_CHUNKS:
            out.extend(raw[pos:chunk_end])
        pos = chunk_end
        if ctype == b"IEND":
            break
    png_path.write_bytes(bytes(out))


def verify_public_bundle(
    public_dir: Path,
    *,
    baseline_tokens: set[str],
    private_denylist: set[str],
    explicit_allow_models: list[str] | None = None,
    explicit_allow_skills: list[str] | None = None,
    require_png: bool = False,
) -> dict[str, Any]:
    """Run Triple Public Verification Gate on a staged dist/public directory.

    1. Positive Token Verification (against synthetic template baseline + closed registry + numeric/date grammar)
    2. Structural & Constant-Mask-Width Verification (schema, additionalProperties, blur variance == 0)
    3. High-Confidence Canary & Denylist Scan (paths, IPv4, compressed IPv6, emails, Korean-particle leaks, PNG)
    """
    errors: list[str] = []
    warnings: list[str] = []
    collisions: list[str] = []
    files_hashed: dict[str, str] = {}

    registry = load_public_registry()
    allowed_vocab: set[str] = set(baseline_tokens)
    for h in registry.get("harnesses", {}).get("allowed", []):
        allowed_vocab.update(_tokenize_words(h))
    for lbl in registry.get("harness_labels", {}).values():
        allowed_vocab.update(_tokenize_words(lbl))
    for m in registry.get("models", {}).get("exact", {}).values():
        allowed_vocab.update(_tokenize_words(m))
    grammar = registry.get("models", {}).get("grammar", {})
    for p in grammar.get("prefixes", []):
        allowed_vocab.add(_norm(p))
    for t in (*grammar.get("allowed_tokens", []), *grammar.get("shared_tokens", [])):
        allowed_vocab.add(_norm(t))
    for pref, extras in registry.get("models", {}).get("provider_tokens", {}).items():
        allowed_vocab.add(_norm(pref))
        for t in extras:
            allowed_vocab.add(_norm(t))

    validated_explicit_models: set[str] = set()
    for em in explicit_allow_models or []:
        ok, val = validate_explicit_allow_model(em, private_denylist)
        if ok:
            validated_explicit_models.add(val)

    validated_explicit_skills: set[str] = set()
    for es in explicit_allow_skills or []:
        ok, val = validate_explicit_allow_skill(es, private_denylist)
        if ok:
            validated_explicit_skills.add(val.lower())

    allowed_harnesses = set(registry.get("harnesses", {}).get("allowed", []))
    harness_labels = dict(registry.get("harness_labels", {}))

    # Add expected static UI & timezone/calendar tokens
    for static_word in (
        "public", "measured", "official", "rounded", "solid", "hatched", "local", "dashboard",
        "mon", "tue", "wed", "thu", "fri", "sat", "sun", "utc", "kst", "asia/seoul",
        "aiyear.public/1.0", "measured_only", "disjoint_combined", "juxtaposed",
        "non-overlapping", "projects", "harnesses", "models", "skills", "tokens", "sessions",
    ):
        allowed_vocab.update(_tokenize_words(static_word))
    for schema_k in _PUBLIC_ROOT_KEYS:
        allowed_vocab.update(_tokenize_words(schema_k))
    for key_set in _SCHEMA_DICT_KEYS.values():
        for schema_k in key_set:
            allowed_vocab.update(_tokenize_words(schema_k))

    html_files = [public_dir / "index.html", public_dir / "poster.html"]
    for fp in html_files:
        if not fp.exists():
            errors.append(f"Missing required public artifact: {fp.name}")
            continue
        raw_text = fp.read_text(encoding="utf-8")
        files_hashed[fp.name] = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()

        # Check filename for private markers
        if "PRIVATE" in fp.name.upper():
            errors.append(f"Private filename found in public bundle: {fp.name}")

        # 3a. High-confidence canary & pattern scans across entire raw HTML/JS/CSS
        if _CANARY_RE.search(raw_text):
            errors.append(f"{fp.name}: private canary token detected")
        if _WIN_PATH_RE.search(raw_text):
            errors.append(f"{fp.name}: Windows absolute path pattern detected")
        if _POSIX_HOME_RE.search(raw_text):
            errors.append(f"{fp.name}: POSIX home/file URI path detected")
        if _IPV4_RE.search(raw_text):
            errors.append(f"{fp.name}: IPv4 address detected")
        # Scan outside CSS rules for IPv6 (CSS uses ::after / ::before; exclude those pseudo-elements)
        non_css = re.sub(r"<style[^>]*>.*?</style>", "", raw_text, flags=re.DOTALL | re.IGNORECASE)
        if _IPV6_RE.search(non_css):
            errors.append(f"{fp.name}: IPv6 address detected")
        if _EMAIL_RE.search(non_css):
            errors.append(f"{fp.name}: email address detected")

        # Parse HTML & embedded JSON
        parser = _HTMLTokenExtractor()
        parser.feed(raw_text)

        # 2. Structural & Constant-Width Blur Check
        if parser.embedded_json is None:
            errors.append(f"{fp.name}: missing embedded #aiyear-data JSON")
            continue
        try:
            data = json.loads(parser.embedded_json, object_pairs_hook=_reject_dup_json_keys)
        except (json.JSONDecodeError, ValueError) as exc:
            errors.append(f"{fp.name}: invalid embedded JSON: {exc}")
            continue

        if data.get("schema_version") != SCHEMA_PUBLIC or data.get("edition") != "public":
            errors.append(f"{fp.name}: invalid public schema_version or edition")
        if "canary" in data:
            errors.append(f"{fp.name}: private canary field present in public JSON")
        _validate_closed_public_schema(data, fp.name, errors)

        # Verify all projects are strictly PROJECT-NN with identical constant blur width
        blur_widths_json: set[int] = set()
        for idx, proj in enumerate(data.get("projects", [])):
            expected_lbl = f"PROJECT-{idx + 1:02d}"
            if proj.get("label") != expected_lbl or proj.get("redacted") is not True:
                errors.append(f"{fp.name}: non-redacted project label {proj.get('label')!r}")
            bw = proj.get("blur_width")
            if bw != UNIFORM_BLUR_WIDTH_PX:
                errors.append(f"{fp.name}: non-constant blur width {bw} != {UNIFORM_BLUR_WIDTH_PX}")
            blur_widths_json.add(int(bw or -1))
        if len(blur_widths_json) > 1:
            errors.append(f"{fp.name}: blur width variance > 0 ({blur_widths_json})")
        if parser.blur_widths and len(set(parser.blur_widths)) > 1:
            errors.append(f"{fp.name}: DOM blur width variance > 0 ({set(parser.blur_widths)})")

        # Allow profile, timezone, verified models, skills from schema-validated slots into positive set
        slot_allowed = set(allowed_vocab)
        prof = data.get("profile", {})
        for k in ("display_name", "handle", "tagline"):
            slot_allowed.update(_tokenize_words(str(prof.get(k, ""))))
        slot_allowed.update(_tokenize_words(str(data.get("timezone", ""))))
        seen_other_models: set[int] = set()
        models_list = data.get("models", []) if isinstance(data.get("models"), list) else []
        for m in models_list:
            m_lbl = str(m.get("model", "")).strip()
            if not m_lbl:
                continue
            m_low = m_lbl.lower()
            mm_other = _OTHER_MODEL_RE.match(m_lbl)
            is_valid_other = False
            if mm_other is not None:
                ord_num = int(mm_other.group(1))
                if 1 <= ord_num <= max(len(models_list), 99) and ord_num not in seen_other_models:
                    seen_other_models.add(ord_num)
                    is_valid_other = True
            is_valid_model = (
                is_valid_other
                or m_low in validated_explicit_models
                or is_closed_vocab_public_model(m_low, registry, private_tokens=private_denylist) is not None
            )
            if not is_valid_model:
                errors.append(f"{fp.name}: unverified model label in public JSON: {m_lbl!r}")
            else:
                slot_allowed.update(_tokenize_words(m_lbl))

        skills_list = data.get("skills", []) if isinstance(data.get("skills"), list) else []
        for s_idx, s in enumerate(skills_list):
            s_name = str(s.get("name", "")).strip()
            if not s_name:
                continue
            ms = _SKILL_ALIAS_RE.match(s_name)
            if (ms and int(ms.group(1)) == s_idx + 1) or s_name.lower() in validated_explicit_skills:
                slot_allowed.update(_tokenize_words(s_name))
            else:
                errors.append(f"{fp.name}: unverified skill label in public JSON: {s_name!r}")

        seen_other_harnesses: set[int] = set()
        harnesses_list = data.get("harnesses", []) if isinstance(data.get("harnesses"), list) else []
        other_harness_expected = 0
        for h in harnesses_list:
            h_key = str(h.get("harness", "")).strip()
            h_lbl = str(h.get("label", "")).strip()
            if h_key in allowed_harnesses:
                expected_lbl = harness_labels.get(h_key, h_key)
                if h_lbl != expected_lbl:
                    errors.append(f"{fp.name}: mismatched harness label {h_lbl!r} for {h_key!r}")
                else:
                    slot_allowed.update(_tokenize_words(h_key))
                    slot_allowed.update(_tokenize_words(h_lbl))
            else:
                other_harness_expected += 1
                mk = _OTHER_HARNESS_KEY_RE.match(h_key)
                ml = _OTHER_HARNESS_LABEL_RE.match(h_lbl)
                if (
                    mk
                    and ml
                    and mk.group(1) == ml.group(1)
                    and int(mk.group(1)) == other_harness_expected
                    and int(mk.group(1)) not in seen_other_harnesses
                ):
                    seen_other_harnesses.add(int(mk.group(1)))
                    slot_allowed.update(_tokenize_words(h_key))
                    slot_allowed.update(_tokenize_words(h_lbl))
                else:
                    errors.append(f"{fp.name}: unverified harness entry in public JSON: ({h_key!r}, {h_lbl!r})")

        # 1. Positive Token Verification on visible HTML text, attributes, comments, and embedded JSON strings
        json_strings: list[str] = []
        _collect_json_strings(data, json_strings)
        observed_texts = [*parser.text_chunks, *parser.attr_values, *parser.comments, *json_strings]
        unexpected_tokens: list[str] = []
        for chunk in observed_texts:
            for tok in _tokenize_words(chunk):
                if tok in slot_allowed:
                    continue
                if (
                    _NUMERIC_TOKEN_RE.match(tok)
                    or _DATE_TOKEN_RE.match(tok)
                    or _PROJECT_ALIAS_RE.match(tok)
                    or _OTHER_ALIAS_RE.match(tok)
                    or _SKILL_ALIAS_RE.match(tok)
                ):
                    continue
                unexpected_tokens.append(tok)
        if unexpected_tokens:
            errors.append(f"{fp.name}: positive verification failed; unexpected tokens: {sorted(set(unexpected_tokens))[:10]}")

        # 3b. Private denylist scan (excluding common-word collisions with template baseline, which positive gate covers)
        scan_surface = "\n".join([*parser.text_chunks, *parser.attr_values, *parser.comments, parser.embedded_json])
        for secret in sorted(private_denylist):
            sec = secret.strip()
            if len(sec) < 3:
                continue
            sec_norm = _norm(sec)
            if sec_norm in baseline_tokens or sec_norm in allowed_vocab:
                collisions.append(sec)
                # Structural assertion: ensure no non-registry project slot equals the colliding word
                for proj in data.get("projects", []):
                    if _norm(str(proj.get("label", ""))) == sec_norm:
                        errors.append(f"{fp.name}: colliding private project leaked in project slot: {sec!r}")
                continue
            if ascii_boundary_contains(scan_surface, sec):
                errors.append(f"{fp.name}: private denylist token leaked: {sec!r}")

    # PNG verification
    png_path = public_dir / "poster.png"
    if png_path.exists():
        png_errs = verify_png_clean(png_path)
        errors.extend(png_errs)
        files_hashed[png_path.name] = hashlib.sha256(png_path.read_bytes()).hexdigest()
    elif require_png:
        errors.append("poster.png missing while --format png was explicitly requested")
    else:
        warnings.append("poster.png not generated (browser unavailable); poster.html ready for capture")

    passed = len(errors) == 0
    return {
        "result": "PASS" if passed else "FAIL",
        "errors": errors,
        "warnings": warnings,
        "common_word_collisions_handled": sorted(set(collisions)),
        "files_sha256": files_hashed,
    }
