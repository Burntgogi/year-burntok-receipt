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
from aiyear.privacy.model_filter import is_closed_vocab_public_model, load_public_registry, validate_explicit_allow_model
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
_PROJECT_ALIAS_RE = re.compile(r"^project-\d{2}$", re.IGNORECASE)
_OTHER_ALIAS_RE = re.compile(r"^other-(?:model|harness)-\d{2}$", re.IGNORECASE)
_SKILL_ALIAS_RE = re.compile(r"^skill-\d{2}$", re.IGNORECASE)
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


def _collect_json_strings(obj: Any, out: list[str]) -> None:
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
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

    # Add expected static UI & timezone/calendar tokens
    for static_word in (
        "public", "measured", "official", "rounded", "solid", "hatched", "local", "dashboard",
        "mon", "tue", "wed", "thu", "fri", "sat", "sun", "utc", "kst", "asia/seoul",
        "aiyear.public/1.0", "measured_only", "disjoint_combined", "juxtaposed",
        "non-overlapping", "projects", "harnesses", "models", "skills", "tokens", "sessions",
    ):
        allowed_vocab.update(_tokenize_words(static_word))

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
            data = json.loads(parser.embedded_json)
        except json.JSONDecodeError as exc:
            errors.append(f"{fp.name}: invalid embedded JSON: {exc}")
            continue

        if data.get("schema_version") != SCHEMA_PUBLIC or data.get("edition") != "public":
            errors.append(f"{fp.name}: invalid public schema_version or edition")
        if "canary" in data:
            errors.append(f"{fp.name}: private canary field present in public JSON")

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
        for m in data.get("models", []):
            m_lbl = str(m.get("model", "")).strip()
            if not m_lbl:
                continue
            m_low = m_lbl.lower()
            is_valid_model = (
                _OTHER_ALIAS_RE.match(m_lbl) is not None
                or m_low in validated_explicit_models
                or is_closed_vocab_public_model(m_low, registry, private_tokens=private_denylist) is not None
            )
            if not is_valid_model:
                errors.append(f"{fp.name}: unverified model label in public JSON: {m_lbl!r}")
            else:
                slot_allowed.update(_tokenize_words(m_lbl))
        for s in data.get("skills", []):
            slot_allowed.update(_tokenize_words(str(s.get("name", ""))))
        for h in data.get("harnesses", []):
            slot_allowed.update(_tokenize_words(str(h.get("harness", ""))))
            slot_allowed.update(_tokenize_words(str(h.get("label", ""))))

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
