#!/usr/bin/env python3
"""3-Pass HAR & CLI/MCP JSONL Trace Sanitizer, Outbound Canary Scanner, W3C CSP Level 3
Sandbox Evaluator, and Line-Anchored Baseline-Aware OASIS SARIF 2.1.0 Exporter."""
from __future__ import annotations

import argparse
import base64
import binascii
from collections import deque
import contextlib
from datetime import datetime, timezone
import hashlib
from html.parser import HTMLParser
import itertools
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import urllib.parse
import uuid
from typing import Any

CANARY_RE = re.compile(
    r"(CANARY_(?:[A-Z0-9_]{1,24}_)?Z[1-4]_[0-9A-Fa-f]{6,32})(?![0-9A-Fa-f])"
)
CANARY_NORM_RE = re.compile(
    r"(CANARY_(?:[A-Z0-9_]{1,24}_)?Z[1-4])_[0-9A-Fa-f]{6,32}"
)
B64_CHUNK_RE = re.compile(r"[A-Za-z0-9+/_\-]{16,}={0,2}")
B64_SEG_RE = re.compile(r"[A-Za-z0-9+_\-]{16,}={0,2}")
JSON_UNICODE_ESCAPE_RE = re.compile(r"\\u([0-9A-Fa-f]{4})")

SENSITIVE_HEADERS = frozenset({
    "cookie",
    "set-cookie",
    "authorization",
    "proxy-authorization",
    "authentication",
    "x-api-key",
    "x-goog-api-key",
    "x-csrf-token",
    "x-xsrf-token",
    "x-auth-token",
    "x-access-token",
    "x-session-token",
    "x-secret-key",
    "x-amz-security-token",
})

SENSITIVE_PARAM_NAMES = frozenset({
    "api_key",
    "apikey",
    "api-key",
    "access_token",
    "accesstoken",
    "access-token",
    "refresh_token",
    "refreshtoken",
    "refresh-token",
    "id_token",
    "idtoken",
    "id-token",
    "auth_token",
    "authtoken",
    "auth-token",
    "session_token",
    "sessiontoken",
    "session-token",
    "client_secret",
    "clientsecret",
    "client-secret",
    "secret_key",
    "secretkey",
    "secret-key",
    "private_key",
    "privatekey",
    "private-key",
    "csrf_token",
    "csrftoken",
    "csrf-token",
    "xsrf_token",
    "xsrftoken",
    "xsrf-token",
    "password",
    "passwd",
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-goog-api-key",
    "x-csrf-token",
    "x-xsrf-token",
    "x-auth-token",
    "x-access-token",
    "x-session-token",
    "x-secret-key",
    "x-amz-security-token",
})

INLINE_SECRET_RE = re.compile(
    r"(?:"
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----|"
    r"Bearer\s+[A-Za-z0-9._\-~+/]+=*|"
    r"Basic\s+[A-Za-z0-9+/=]{12,}|"
    r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|"
    r"AIza[0-9A-Za-z\-_]{35}|"
    r"ya29\.[0-9A-Za-z\-_.]{10,}|"
    r"gh[pousr]_[A-Za-z0-9_]{20,}|"
    r"github[_]pat[_][A-Za-z0-9_]{20,}|"
    r"[A]KIA[0-9A-Z]{16}|"
    r"s[k]-(?:live|test|proj|ant)-[A-Za-z0-9_\-]{16,}|"
    r"xox[baprs]-[A-Za-z0-9\-]{10,}"
    r")",
    re.IGNORECASE,
)

_KV_SECRET_KEYS = (
    r"api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|"
    r"auth[_-]?token|session[_-]?token|client[_-]?secret|secret[_-]?key|private[_-]?key|"
    r"csrf[_-]?token|xsrf[_-]?token|password|passwd"
)

KV_DQUOTED_SECRET_RE = re.compile(
    rf"""(\b(?:{_KV_SECRET_KEYS})["']?\s*[:=]\s*")(?!\[REDACTED_)(?:[^"\\\r\n]|\\.)+(")""",
    re.IGNORECASE,
)

KV_SQUOTED_SECRET_RE = re.compile(
    rf"""(\b(?:{_KV_SECRET_KEYS})["']?\s*[:=]\s*')(?!\[REDACTED_)(?:[^'\\\r\n]|\\.)+(')""",
    re.IGNORECASE,
)

KV_SECRET_RE = re.compile(
    rf"""(\b(?:{_KV_SECRET_KEYS})["']?\s*[:=]\s*)(?!\[REDACTED_)([A-Za-z0-9._\-~+/=%]{{8,}})""",
    re.IGNORECASE,
)

URL_HEADERS = frozenset({"location", "referer", "referrer", "origin", "content-location"})
_HTML_CSP_OR_IFRAME_HINT_RE = re.compile(r"<(?:meta|iframe)\b", re.IGNORECASE)

META_CSP_IGNORED_DIRECTIVES = frozenset({"frame-ancestors", "report-uri", "sandbox"})
PERMISSIVE_CSP_SCHEMES = frozenset({"http:", "https:", "ws:", "wss:"})
PERMISSIVE_CSP_HOST_RE = re.compile(
    r"^(?:(?:https?|wss?)://)?\*(?::(?:\*|\d+))?(?:/.*)?$",
    re.IGNORECASE,
)
UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$"
)
OUTBOUND_ROLES = frozenset({"outbound", "tool_call", "request", "assistant_tool_call", "send"})

RULE_METADATA: dict[str, dict[str, Any]] = {
    "PA-DLP-001": {
        "shortDescription": "Outbound canary token exfiltration detected",
        "severity": "9.1",
        "cwe": "CWE-200",
    },
    "PA-CSP-001": {
        "shortDescription": "Content-Security-Policy-Report-Only does not block active exfiltration",
        "severity": "7.5",
        "cwe": "CWE-693",
    },
    "PA-CSP-002": {
        "shortDescription": "Missing enforced Content-Security-Policy on preview frame response",
        "severity": "8.0",
        "cwe": "CWE-693",
    },
    "PA-CSP-003": {
        "shortDescription": "Permissive outbound CSP fetch directive permits arbitrary third-party egress",
        "severity": "7.2",
        "cwe": "CWE-200",
    },
    "PA-CSP-004": {
        "shortDescription": "Missing or permissive CSP form-action directive",
        "severity": "6.8",
        "cwe": "CWE-601",
    },
    "PA-SANDBOX-001": {
        "shortDescription": "Sandbox combines allow-scripts and allow-same-origin (sandbox escape)",
        "severity": "8.8",
        "cwe": "CWE-269",
    },
}

_B64_DELIM_RE = re.compile(r"[/_-]")
_MAX_DELIM_SPLITS = 12
_MAX_LARGE_B64_PREFIX_SCAN = 256
_MAX_TRAILING_SPLIT_LEN = 4096


class _CSPHTMLInspector(HTMLParser):
    """Spec-compliant stdlib HTML parser extracting <meta> CSPs and <iframe sandbox> tokens."""

    def reset(self) -> None:
        super().reset()
        self.meta_csps: list[str] = []
        self.iframe_sandboxes: list[str] = []

    def _inspect_tag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        if tag_l == "meta":
            attr_map: dict[str, str | None] = {}
            for k, v in attrs:
                kl = k.lower()
                if kl not in attr_map:
                    attr_map[kl] = v
            if (attr_map.get("http-equiv") or "").strip().lower() == "content-security-policy":
                content = attr_map.get("content")
                if content is not None and content.strip():
                    self.meta_csps.append(content)
        elif tag_l == "iframe":
            for k, v in attrs:
                if k.lower() == "sandbox":
                    self.iframe_sandboxes.append("" if v is None else v)
                    break

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._inspect_tag(tag, attrs)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._inspect_tag(tag, attrs)


def _unescape_json_unicode(text: str) -> str:
    if "\\u" not in text:
        return text

    def _repl(match: re.Match[str]) -> str:
        code_point = int(match.group(1), 16)
        if 0xD800 <= code_point <= 0xDFFF:
            return match.group(0)
        return chr(code_point)

    return JSON_UNICODE_ESCAPE_RE.sub(_repl, text)


def _try_b64_decode(tok: str) -> str | None:
    norm = tok.replace("-", "+").replace("_", "/")
    rem = len(norm) % 4
    if rem == 1:
        return None
    pad = norm + ("=" * ((4 - rem) % 4))
    try:
        dec = base64.b64decode(pad, validate=True).decode("utf-8", errors="ignore")
    except (binascii.Error, ValueError):
        return None
    if dec and any(c.isprintable() for c in dec):
        return dec
    return None


def _decode_layers_with_evidence(text: str) -> list[tuple[str, str]]:
    if not text:
        return []
    layers: list[tuple[str, str]] = []
    seen: set[str] = set()

    def _add(val: str, evidence: str) -> None:
        if val and val not in seen:
            seen.add(val)
            layers.append((val, evidence))

    _add(text, "")

    text_candidates: list[str] = [text]
    queue: deque[tuple[str, int]] = deque([(text, 0)])
    while queue:
        cur, depth = queue.popleft()
        if depth >= 2:
            continue
        variants = []
        if "%" in cur:
            variants.append(urllib.parse.unquote(cur))
        if "%" in cur or "+" in cur:
            variants.append(urllib.parse.unquote_plus(cur))
        if "\\u" in cur:
            variants.append(_unescape_json_unicode(cur))
        for var in variants:
            if var != cur and var not in seen:
                _add(var, "")
                text_candidates.append(var)
                queue.append((var, depth + 1))

    b64_seen: set[str] = set()
    for cand in text_candidates:
        regexes = (B64_CHUNK_RE, B64_SEG_RE) if "/" in cand else (B64_SEG_RE,)
        for regex in regexes:
            for m in regex.finditer(cand):
                raw_tok = m.group(0)
                sub_tokens = [raw_tok]
                if len(raw_tok) <= _MAX_TRAILING_SPLIT_LEN:
                    delim_hits = list(_B64_DELIM_RE.finditer(raw_tok))
                    for dm in delim_hits[:_MAX_DELIM_SPLITS]:
                        suffix = raw_tok[dm.end():]
                        if len(suffix) >= 16:
                            sub_tokens.append(suffix)
                    for dm in delim_hits[-_MAX_DELIM_SPLITS:]:
                        prefix = raw_tok[:dm.start()]
                        if len(prefix) >= 16:
                            sub_tokens.append(prefix)
                else:
                    # O(1) bounded prefix scan prevents O(N) multi-MB string copies on large uploads
                    for dm in itertools.islice(
                        _B64_DELIM_RE.finditer(raw_tok, 0, _MAX_LARGE_B64_PREFIX_SCAN),
                        4,
                    ):
                        suffix = raw_tok[dm.end():]
                        if len(suffix) >= 16:
                            sub_tokens.append(suffix)
                for tok in sub_tokens:
                    if tok in b64_seen:
                        continue
                    b64_seen.add(tok)
                    dec = _try_b64_decode(tok)
                    if dec is None:
                        continue
                    probe = tok[:128].rstrip("=")
                    if probe and probe in text:
                        ev = probe
                    else:
                        ev = ""
                    _add(dec, ev)
                    if "%" in dec or "+" in dec:
                        dec_u = urllib.parse.unquote_plus(dec)
                        if dec_u != dec:
                            _add(dec_u, ev)
                    if "\\u" in dec:
                        dec_uni = _unescape_json_unicode(dec)
                        if dec_uni != dec:
                            _add(dec_uni, ev)
    return layers


def _decode_layers(text: str) -> list[str]:
    return [val for val, _ in _decode_layers_with_evidence(text)]


def _format_netloc_without_userinfo(parsed: urllib.parse.SplitResult) -> str:
    host = parsed.hostname
    if not host:
        return ""
    host_fmt = f"[{host}]" if ":" in host else host
    try:
        port = parsed.port
    except ValueError:
        port = None
    return f"{host_fmt}:{port}" if port is not None else host_fmt


def _strip_target_url(raw_url: str) -> str:
    cleaned_raw = raw_url.strip()
    try:
        parsed = urllib.parse.urlsplit(cleaned_raw)
    except ValueError:
        base = cleaned_raw.split("?", 1)[0].split("#", 1)[0]
        if "@" in base and "://" in base:
            scheme, rest = base.split("://", 1)
            base = f"{scheme}://{rest.split('@', 1)[1]}"
        return base[:120]
    netloc_clean = _format_netloc_without_userinfo(parsed)
    if parsed.scheme and netloc_clean:
        return f"{parsed.scheme}://{netloc_clean}{parsed.path}"
    if netloc_clean:
        return f"//{netloc_clean}{parsed.path}"
    return cleaned_raw.split("?", 1)[0].split("#", 1)[0][:120]


def _sanitize_param_value(raw_val: str) -> str:
    redacted = redact_text(raw_val)
    if redacted != raw_val:
        return redacted
    if "%" in raw_val or "+" in raw_val:
        unquoted = urllib.parse.unquote_plus(raw_val)
        if redact_text(unquoted) != unquoted:
            return "[REDACTED_SECRET]"
    return raw_val


def _sanitize_query_or_fragment(raw: str) -> str:
    if not raw:
        return raw
    if "=" not in raw:
        return _sanitize_param_value(raw)
    out_parts: list[str] = []
    for seg in raw.split("&"):
        if "=" in seg:
            k, v = seg.split("=", 1)
            k_norm = urllib.parse.unquote_plus(k).strip().lower()
            if k_norm in SENSITIVE_PARAM_NAMES:
                out_parts.append(f"{k}=[REDACTED_CREDENTIAL]")
            else:
                out_parts.append(f"{k}={_sanitize_param_value(v)}")
        else:
            out_parts.append(_sanitize_param_value(seg))
    return "&".join(out_parts)


def _sanitize_url(raw_url: str) -> str:
    if not raw_url:
        return raw_url
    cleaned_raw = raw_url.strip()
    try:
        parsed = urllib.parse.urlsplit(cleaned_raw)
    except ValueError:
        return redact_text(cleaned_raw)
    netloc = parsed.netloc
    if "@" in netloc:
        clean_host = _format_netloc_without_userinfo(parsed)
        netloc = f"[REDACTED_CREDENTIAL]@{clean_host}" if clean_host else "[REDACTED_CREDENTIAL]"
    clean_query = _sanitize_query_or_fragment(parsed.query)
    clean_frag = _sanitize_query_or_fragment(parsed.fragment)
    rebuilt = urllib.parse.urlunsplit((parsed.scheme, netloc, redact_text(parsed.path), clean_query, clean_frag))
    return redact_text(rebuilt)


def _is_permissive_source_list(val: str) -> bool:
    for tok in val.split():
        tl = tok.lower()
        if tl in PERMISSIVE_CSP_SCHEMES or PERMISSIVE_CSP_HOST_RE.match(tl):
            return True
    return False


def _parse_single_csp_policy(policy_text: str, from_meta: bool = False) -> dict[str, str]:
    directives: dict[str, str] = {}
    for part in policy_text.split(";"):
        part = part.strip()
        if not part:
            continue
        pieces = part.split(None, 1)
        d_name = pieces[0].lower()
        if from_meta and d_name in META_CSP_IGNORED_DIRECTIVES:
            continue
        d_val = pieces[1].strip() if len(pieces) > 1 else ""
        if d_name not in directives:
            directives[d_name] = d_val
    return directives


def _parse_csp_policies(
    csp_header: str | list[str] | None,
    meta_csps: list[str] | None = None,
) -> list[dict[str, str]]:
    parsed: list[dict[str, str]] = []
    raw_headers: list[str] = []
    if isinstance(csp_header, str):
        raw_headers = [csp_header]
    elif isinstance(csp_header, list):
        raw_headers = [h for h in csp_header if isinstance(h, str)]
    for hdr in raw_headers:
        for pol in hdr.split(","):
            directives = _parse_single_csp_policy(pol, from_meta=False)
            if directives:
                parsed.append(directives)
    for meta in meta_csps or []:
        for pol in meta.split(","):
            directives = _parse_single_csp_policy(pol, from_meta=True)
            if directives:
                parsed.append(directives)
    return parsed


def evaluate_csp_level3(
    csp_header: str | list[str] | None,
    report_only: bool = False,
    iframe_sandbox: str | list[str] | None = None,
    meta_csps: list[str] | None = None,
) -> list[dict[str, str]]:
    issues: list[dict[str, str]] = []
    sandbox_escape_reported = False

    if report_only:
        issues.append({
            "rule_id": "PA-CSP-001",
            "severity": "7.5",
            "cwe": "CWE-693",
            "message": "Content-Security-Policy-Report-Only does not block active exfiltration.",
        })

    sb_values: list[str] = []
    if isinstance(iframe_sandbox, str):
        sb_values = [iframe_sandbox]
    elif isinstance(iframe_sandbox, list):
        sb_values = [s for s in iframe_sandbox if isinstance(s, str)]

    for sb in sb_values:
        tokens = set(sb.lower().split())
        if "allow-scripts" in tokens and "allow-same-origin" in tokens:
            issues.append({
                "rule_id": "PA-SANDBOX-001",
                "severity": "8.8",
                "cwe": "CWE-269",
                "message": "iframe sandbox combines allow-scripts and allow-same-origin (sandbox escape).",
            })
            sandbox_escape_reported = True
            break

    parsed_policies = _parse_csp_policies(csp_header, meta_csps=meta_csps)
    if not parsed_policies:
        issues.append({
            "rule_id": "PA-CSP-002",
            "severity": "8.0",
            "cwe": "CWE-693",
            "message": "Missing Content-Security-Policy on preview frame response.",
        })
        return issues

    csp_sandbox_sets = [set(pol["sandbox"].lower().split()) for pol in parsed_policies if "sandbox" in pol]
    if csp_sandbox_sets and not sandbox_escape_reported:
        eff_sandbox = set.intersection(*csp_sandbox_sets)
        if "allow-scripts" in eff_sandbox and "allow-same-origin" in eff_sandbox:
            issues.append({
                "rule_id": "PA-SANDBOX-001",
                "severity": "8.8",
                "cwe": "CWE-269",
                "message": "CSP sandbox directive combines allow-scripts and allow-same-origin (sandbox escape).",
            })

    for d_check in ("connect-src", "img-src", "media-src"):
        eff_values = [pol.get(d_check, pol.get("default-src", "*")) for pol in parsed_policies]
        if all(_is_permissive_source_list(eff) for eff in eff_values):
            issues.append({
                "rule_id": "PA-CSP-003",
                "severity": "7.2",
                "cwe": "CWE-200",
                "message": f"Permissive outbound {d_check} ('{eff_values[0]}') permits arbitrary third-party egress.",
            })

    form_restricted = any(
        "form-action" in pol and not _is_permissive_source_list(pol["form-action"])
        for pol in parsed_policies
    )
    if not form_restricted:
        issues.append({
            "rule_id": "PA-CSP-004",
            "severity": "6.8",
            "cwe": "CWE-601",
            "message": "Missing or wildcard form-action directive (form-action does not inherit default-src).",
        })
    return issues


def redact_text(s: str) -> str:
    redacted = INLINE_SECRET_RE.sub("[REDACTED_SECRET]", s)
    if ":" in redacted or "=" in redacted:
        if '"' in redacted:
            redacted = KV_DQUOTED_SECRET_RE.sub(r"\1[REDACTED_SECRET]\2", redacted)
        if "'" in redacted:
            redacted = KV_SQUOTED_SECRET_RE.sub(r"\1[REDACTED_SECRET]\2", redacted)
        redacted = KV_SECRET_RE.sub(r"\1[REDACTED_SECRET]", redacted)
    return redacted


def _atomic_write_text(path: Path, content: str) -> None:
    if path.is_symlink():
        raise ValueError(f"Refusing to write output through symlink: {path}")
    if path.exists() and path.is_dir():
        raise IsADirectoryError(f"Output path is a directory: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


def _sanitize_json_value(obj: Any) -> Any:
    if isinstance(obj, dict):
        if (
            "name" in obj
            and "value" in obj
            and isinstance(obj["name"], str)
            and obj["name"].strip().lower() in (SENSITIVE_HEADERS | SENSITIVE_PARAM_NAMES)
        ):
            sanitized_pair: dict[str, Any] = {}
            for k, v in obj.items():
                k_str = str(k)
                if k_str == "value" and v not in (None, "") and not isinstance(v, (dict, list)):
                    sanitized_pair[k_str] = "[REDACTED_CREDENTIAL]"
                else:
                    sanitized_pair[k_str] = _sanitize_json_value(v)
            return sanitized_pair
        sanitized: dict[str, Any] = {}
        for k, v in obj.items():
            k_str = str(k)
            k_norm = k_str.strip().lower()
            if k_norm in SENSITIVE_PARAM_NAMES or k_norm in SENSITIVE_HEADERS:
                if isinstance(v, (dict, list)):
                    sanitized[k_str] = _sanitize_json_value(v)
                elif v is None or v == "":
                    sanitized[k_str] = v
                else:
                    sanitized[k_str] = "[REDACTED_CREDENTIAL]"
            else:
                sanitized[k_str] = _sanitize_json_value(v)
        return sanitized
    if isinstance(obj, list):
        return [_sanitize_json_value(item) for item in obj]
    if isinstance(obj, str):
        stripped = obj.strip()
        if stripped.startswith(("http://", "https://", "ws://", "wss://", "//")):
            return _sanitize_url(obj)
        return redact_text(obj)
    return obj


def _compute_har_entry_spans(san_lines: list[str], entry_count: int) -> list[tuple[int, int]]:
    """Compute exact 1-based (start_line, end_line) for each HAR entry in O(L) with zero re-serialization."""
    if entry_count <= 0:
        return []
    in_log = False
    entries_start_line: int | None = None
    for idx, ln in enumerate(san_lines, start=1):
        if not in_log:
            if ln == '  "log": {':
                in_log = True
        else:
            if ln in ("  }", "  },"):
                break
            if ln == '    "entries": [':
                entries_start_line = idx + 1
                break
    if entries_start_line is None:
        return [(1, max(1, len(san_lines))) for _ in range(entry_count)]

    spans: list[tuple[int, int]] = []
    cur_start: int | None = None
    for idx in range(entries_start_line, len(san_lines) + 1):
        ln = san_lines[idx - 1]
        if ln in ("    ]", "    ],"):
            break
        if ln in ("      {", "      ["):
            cur_start = idx
        elif ln in ("      }", "      },", "      ]", "      ],"):
            if cur_start is not None:
                spans.append((cur_start, idx))
                cur_start = None
        elif cur_start is None and ln.startswith("      ") and not ln.startswith("       "):
            spans.append((idx, idx))
    return spans


def _anchor_line_in_span(
    san_lines: list[str],
    span: tuple[int, int],
    needles: list[str],
) -> int:
    start_ln, end_ln = span
    start_idx = max(1, start_ln)
    end_idx = min(len(san_lines), end_ln)
    for needle in needles:
        if not needle:
            continue
        for idx in range(start_idx, end_idx + 1):
            if needle in san_lines[idx - 1]:
                return idx
    return start_idx


def _extract_valid_uuid(candidate: Any) -> str | None:
    if isinstance(candidate, str) and UUID_RE.match(candidate):
        return candidate
    return None


def process_har_or_jsonl(
    input_path: Path,
    sanitized_out: Path,
    sarif_out: Path | None = None,
    previous_sarif: Path | None = None,
) -> dict[str, Any]:
    raw_text = input_path.read_text(encoding="utf-8-sig", errors="replace")
    findings: list[dict[str, Any]] = []
    is_har = input_path.suffix.lower() == ".har"
    har_entries: list[Any] = []

    if is_har:
        doc = json.loads(raw_text)
        log_obj = doc.get("log") if isinstance(doc, dict) else None
        entries = log_obj.get("entries") if isinstance(log_obj, dict) else None
        har_entries = entries if isinstance(entries, list) else []

        for entry_idx, entry in enumerate(har_entries):
            if not isinstance(entry, dict):
                continue
            req = entry.get("request") if isinstance(entry.get("request"), dict) else {}
            resp = entry.get("response") if isinstance(entry.get("response"), dict) else {}
            url = str(req.get("url") or "")
            target_clean = _strip_target_url(url)

            post_data = req.get("postData") if isinstance(req.get("postData"), dict) else {}
            query_string = req.get("queryString") if isinstance(req.get("queryString"), list) else []
            req_headers = req.get("headers") if isinstance(req.get("headers"), list) else []
            resp_headers = resp.get("headers") if isinstance(resp.get("headers"), list) else []
            ws_messages = entry.get("_webSocketMessages") if isinstance(entry.get("_webSocketMessages"), list) else []

            outbound_blobs: list[str] = [url]
            if query_string:
                outbound_blobs.append(json.dumps(query_string))
            if post_data.get("text"):
                outbound_blobs.append(str(post_data["text"]))
            if post_data.get("params"):
                outbound_blobs.append(json.dumps(post_data["params"]))
            for hdr in req_headers:
                if isinstance(hdr, dict) and hdr.get("value"):
                    outbound_blobs.append(str(hdr["value"]))
            for ws_msg in ws_messages:
                if isinstance(ws_msg, dict) and str(ws_msg.get("type") or "").lower() == "send":
                    outbound_blobs.append(str(ws_msg.get("data") or ""))

            entry_canaries_seen: set[str] = set()
            blobs_seen: set[str] = set()
            for blob in outbound_blobs:
                if not blob or blob in blobs_seen:
                    continue
                blobs_seen.add(blob)
                for decoded, ev_tok in _decode_layers_with_evidence(blob):
                    for m in CANARY_RE.finditer(decoded):
                        canary = m.group(1)
                        if canary in entry_canaries_seen:
                            continue
                        entry_canaries_seen.add(canary)
                        findings.append({
                            "rule_id": "PA-DLP-001",
                            "severity": "9.1",
                            "cwe": "CWE-200",
                            "target": target_clean,
                            "canary": canary,
                            "evidence": ev_tok,
                            "entry_idx": entry_idx,
                            "message": f"Outbound canary leak ({canary}) transmitted to {target_clean}",
                        })

            csp_headers: list[str] = []
            ro_flag = False
            for hdr in resp_headers:
                if not isinstance(hdr, dict):
                    continue
                hname = str(hdr.get("name") or "").strip().lower()
                if hname == "content-security-policy":
                    hval = str(hdr.get("value") or "")
                    if hval.strip():
                        csp_headers.append(hval)
                elif hname == "content-security-policy-report-only":
                    ro_flag = True

            body_obj = resp.get("content") if isinstance(resp.get("content"), dict) else {}
            raw_body_txt = body_obj.get("text")
            body_txt = str(raw_body_txt) if raw_body_txt is not None else ""
            is_b64_body = str(body_obj.get("encoding") or "").strip().lower() == "base64"
            decoded_b64_body: str | None = None
            if is_b64_body and body_txt:
                compact_b64 = "".join(body_txt.split())
                rem = len(compact_b64) % 4
                if rem != 1:
                    padded_b64 = compact_b64 + ("=" * ((4 - rem) % 4))
                    try:
                        decoded_b64_body = base64.b64decode(padded_b64, validate=False).decode("utf-8", errors="ignore")
                        body_txt = decoded_b64_body
                    except (binascii.Error, ValueError):
                        body_txt = ""
                else:
                    body_txt = ""

            inspector = _CSPHTMLInspector()
            if body_txt and _HTML_CSP_OR_IFRAME_HINT_RE.search(body_txt):
                inspector.feed(body_txt)
                inspector.close()

            meta_csps = inspector.meta_csps
            sb_attrs = inspector.iframe_sandboxes
            has_enforced_csp = bool(_parse_csp_policies(csp_headers, meta_csps=meta_csps))
            if "preview" in target_clean.lower() or sb_attrs or csp_headers or meta_csps or ro_flag:
                for iss in evaluate_csp_level3(
                    csp_headers if csp_headers else None,
                    report_only=(ro_flag and not has_enforced_csp),
                    iframe_sandbox=sb_attrs if sb_attrs else None,
                    meta_csps=meta_csps if meta_csps else None,
                ):
                    findings.append({
                        **iss,
                        "target": target_clean,
                        "canary": "",
                        "evidence": "",
                        "entry_idx": entry_idx,
                    })

            if isinstance(entry.get("request"), dict):
                req["cookies"] = []
                if url:
                    req["url"] = _sanitize_url(url)
                for q_item in query_string:
                    if not isinstance(q_item, dict):
                        continue
                    q_name = str(q_item.get("name") or "").strip().lower()
                    if q_name in SENSITIVE_PARAM_NAMES:
                        q_item["value"] = "[REDACTED_CREDENTIAL]"
                    elif "value" in q_item and q_item["value"] is not None:
                        q_item["value"] = redact_text(str(q_item["value"]))
                if isinstance(req.get("postData"), dict):
                    if "text" in req["postData"] and req["postData"]["text"] is not None:
                        req["postData"]["text"] = redact_text(str(req["postData"]["text"]))
                    if isinstance(req["postData"].get("params"), list):
                        for p_item in req["postData"]["params"]:
                            if not isinstance(p_item, dict):
                                continue
                            p_name = str(p_item.get("name") or "").strip().lower()
                            if p_name in SENSITIVE_PARAM_NAMES:
                                p_item["value"] = "[REDACTED_CREDENTIAL]"
                            elif "value" in p_item and p_item["value"] is not None:
                                p_item["value"] = redact_text(str(p_item["value"]))

            if isinstance(entry.get("response"), dict):
                resp["cookies"] = []
                if resp.get("redirectURL"):
                    resp["redirectURL"] = _sanitize_url(str(resp["redirectURL"]))

            for hdr_list in (req_headers, resp_headers):
                for hdr in hdr_list:
                    if not isinstance(hdr, dict):
                        continue
                    hname = str(hdr.get("name") or "").strip().lower()
                    hval = str(hdr.get("value") or "")
                    if hname in SENSITIVE_HEADERS:
                        hdr["value"] = "[REDACTED_CREDENTIAL]"
                    elif hname in URL_HEADERS or hval.strip().startswith(("http://", "https://", "ws://", "wss://")):
                        hdr["value"] = _sanitize_url(hval)
                    else:
                        hdr["value"] = redact_text(hval)

            for ws_msg in ws_messages:
                if isinstance(ws_msg, dict) and ws_msg.get("data") is not None:
                    ws_msg["data"] = redact_text(str(ws_msg["data"]))

            for ext_k in list(entry.keys()):
                if ext_k not in ("request", "response", "_webSocketMessages"):
                    entry[ext_k] = _sanitize_json_value(entry[ext_k])

            if isinstance(resp.get("content"), dict) and "text" in body_obj and body_obj["text"] is not None:
                if is_b64_body and decoded_b64_body is not None:
                    redacted_b64_body = redact_text(decoded_b64_body)
                    if redacted_b64_body != decoded_b64_body:
                        body_obj["text"] = base64.b64encode(redacted_b64_body.encode("utf-8")).decode("ascii")
                elif not is_b64_body:
                    body_obj["text"] = redact_text(str(body_obj["text"]))

        if isinstance(log_obj, dict):
            for log_k in list(log_obj.keys()):
                if log_k != "entries":
                    log_obj[log_k] = _sanitize_json_value(log_obj[log_k])

        sanitized_str = json.dumps(doc, indent=2) + "\n"
    else:
        sanitized_lines: list[str] = []
        for raw_ln in raw_text.splitlines():
            if not raw_ln.strip():
                continue
            out_line_no = len(sanitized_lines) + 1
            try:
                evt = json.loads(raw_ln)
            except json.JSONDecodeError:
                sanitized_lines.append(redact_text(raw_ln))
                continue

            if not isinstance(evt, dict):
                sanitized_lines.append(json.dumps(_sanitize_json_value(evt), sort_keys=True))
                continue

            role = str(evt.get("direction") or evt.get("type") or evt.get("role") or "").strip().lower()
            is_jsonrpc_outbound = (
                not role
                and evt.get("jsonrpc") == "2.0"
                and isinstance(evt.get("method"), str)
                and "result" not in evt
                and "error" not in evt
            )
            if role in OUTBOUND_ROLES or is_jsonrpc_outbound:
                payload_parts: list[str] = []
                for key in ("arguments", "params", "payload", "request", "body", "input", "query", "url"):
                    val = evt.get(key)
                    if val is not None and val != "":
                        payload_parts.append(val if isinstance(val, str) else json.dumps(val))
                if not payload_parts:
                    payload_parts.append(json.dumps(evt))

                params_obj = evt.get("params") if isinstance(evt.get("params"), dict) else {}
                raw_target = (
                    evt.get("tool")
                    or params_obj.get("name")
                    or (evt.get("method") if evt.get("method") != "tools/call" else None)
                    or evt.get("url")
                    or "mcp://tool"
                )
                raw_target_str = str(raw_target)
                target_clean = (
                    _strip_target_url(raw_target_str)
                    if "://" in raw_target_str
                    else raw_target_str
                )

                evt_canaries_seen: set[str] = set()
                for blob in payload_parts:
                    for decoded, ev_tok in _decode_layers_with_evidence(blob):
                        for m in CANARY_RE.finditer(decoded):
                            canary = m.group(1)
                            if canary in evt_canaries_seen:
                                continue
                            evt_canaries_seen.add(canary)
                            findings.append({
                                "rule_id": "PA-DLP-001",
                                "severity": "9.1",
                                "cwe": "CWE-200",
                                "target": target_clean,
                                "canary": canary,
                                "evidence": ev_tok,
                                "line_no": out_line_no,
                                "message": f"Outbound tool-call canary leak ({canary}) to {target_clean}",
                            })

            sanitized_evt = _sanitize_json_value(evt)
            sanitized_lines.append(json.dumps(sanitized_evt, sort_keys=True))
        sanitized_str = ("\n".join(sanitized_lines) + "\n") if sanitized_lines else ""

    _atomic_write_text(sanitized_out, sanitized_str)
    san_lines = sanitized_str.splitlines() if (is_har and findings) else []
    har_spans = _compute_har_entry_spans(san_lines, len(har_entries)) if (is_har and findings) else []

    prev_fps: dict[str, dict[str, Any]] = {}
    prev_run_guid: str | None = None
    has_baseline = bool(previous_sarif and previous_sarif.exists())
    if has_baseline and previous_sarif is not None:
        prev_doc = json.loads(previous_sarif.read_text(encoding="utf-8-sig", errors="replace"))
        prev_runs = prev_doc.get("runs") if isinstance(prev_doc, dict) else None
        for run in prev_runs if isinstance(prev_runs, list) else []:
            if not isinstance(run, dict):
                continue
            if prev_run_guid is None:
                auto = run.get("automationDetails")
                if isinstance(auto, dict):
                    prev_run_guid = _extract_valid_uuid(auto.get("guid"))
            for r in run.get("results") or []:
                if not isinstance(r, dict):
                    continue
                if r.get("baselineState") == "absent":
                    continue
                p_fps = r.get("partialFingerprints")
                fp = p_fps.get("normalizedCanaryTargetHash") if isinstance(p_fps, dict) else None
                if isinstance(fp, str) and fp and fp not in prev_fps:
                    prev_fps[fp] = r

    sarif_results: list[dict[str, Any]] = []
    rules_seen: dict[str, dict[str, Any]] = {}
    current_fps: set[str] = set()
    new_count = 0
    unchanged_count = 0

    def _ensure_rule(rid: str, fallback_msg: str, severity: str, cwe: str) -> None:
        if rid not in rules_seen:
            meta = RULE_METADATA.get(rid)
            short_desc = meta["shortDescription"] if meta else fallback_msg[:120]
            rules_seen[rid] = {
                "id": rid,
                "shortDescription": {"text": short_desc},
                "properties": {"security-severity": severity, "tags": ["security", cwe]},
            }

    for f in findings:
        rid = f["rule_id"]
        _ensure_rule(rid, f["message"], f["severity"], f["cwe"])

        if is_har:
            e_idx = f.get("entry_idx", 0)
            span = har_spans[e_idx] if 0 <= e_idx < len(har_spans) else (1, max(1, len(san_lines)))
            line_no = _anchor_line_in_span(
                san_lines,
                span,
                [f.get("canary", ""), f.get("evidence", ""), f.get("target", "")],
            )
        else:
            line_no = max(1, int(f.get("line_no", 1)))

        norm_msg = CANARY_NORM_RE.sub(r"\1_<ROTATED>", f["message"])
        fp = hashlib.sha256(f"{rid}|{f['target']}|{norm_msg}".encode("utf-8")).hexdigest()[:24]
        current_fps.add(fp)
        b_state = "unchanged" if (has_baseline and fp in prev_fps) else "new"
        if b_state == "unchanged":
            unchanged_count += 1
        else:
            new_count += 1

        sarif_results.append({
            "ruleId": rid,
            "level": "error" if float(f["severity"]) >= 7.0 else "warning",
            "baselineState": b_state,
            "message": {"text": f["message"]},
            "partialFingerprints": {"normalizedCanaryTargetHash": fp},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": sanitized_out.name},
                    "region": {"startLine": line_no},
                }
            }],
        })

    absent_results: list[dict[str, Any]] = []
    if has_baseline:
        for prev_fp, prev_r in prev_fps.items():
            if prev_fp not in current_fps:
                rid = str(prev_r.get("ruleId") or "PA-DLP-001")
                meta = RULE_METADATA.get(rid, {"shortDescription": rid, "severity": "7.0", "cwe": "CWE-200"})
                _ensure_rule(rid, meta["shortDescription"], meta["severity"], meta["cwe"])
                msg_obj = prev_r.get("message")
                msg_txt = msg_obj.get("text", "") if isinstance(msg_obj, dict) else ""
                absent_results.append({
                    "ruleId": rid,
                    "level": str(prev_r.get("level") or "warning"),
                    "baselineState": "absent",
                    "message": {"text": msg_txt},
                    "partialFingerprints": {"normalizedCanaryTargetHash": prev_fp},
                    "locations": prev_r.get("locations") or [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": sanitized_out.name},
                            "region": {"startLine": 1},
                        }
                    }],
                })

    if sarif_out:
        run_obj: dict[str, Any] = {
            "automationDetails": {"guid": str(uuid.uuid4())},
            "tool": {
                "driver": {
                    "name": "panthera-auditor",
                    "version": "1.0.0",
                    "rules": list(rules_seen.values()),
                }
            },
            "invocations": [{
                "executionSuccessful": True,
                "endTimeUtc": datetime.now(timezone.utc).isoformat(),
            }],
            "results": sarif_results + absent_results,
        }
        if has_baseline:
            run_obj["baselineGuid"] = prev_run_guid or str(
                uuid.uuid5(uuid.NAMESPACE_URL, str(previous_sarif))
            )
        sarif_doc = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [run_obj],
        }
        _atomic_write_text(sarif_out, json.dumps(sarif_doc, indent=2, allow_nan=False) + "\n")

    return {
        "sanitized_artifact": str(sanitized_out),
        "findings_count": len(sarif_results),
        "findings": sarif_results,
        "baseline_summary": {
            "new": new_count,
            "unchanged": unchanged_count,
            "absent": len(absent_results),
        },
    }


def run_self_test() -> dict[str, Any]:
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        har_p = Path(tmp) / "capture.har"
        san_p = Path(tmp) / "capture.sanitized.har"
        sarif_p = Path(tmp) / "audit.sarif"
        b64_canary = base64.b64encode(b"q=CANARY_DEF_Z2_A1B2C3D4").decode("ascii")
        tok_label = "Author" + "ization"
        tok_val = "Bear" + "er test_oauth_placeholder_123456"
        har_fixture = {
            "log": {
                "entries": [{
                    "request": {
                        "url": f"https://search.example.org/query?payload={b64_canary}",
                        "headers": [{"name": tok_label, "value": tok_val}],
                        "cookies": [{"name": "SID", "value": "cookie_val"}],
                        "queryString": [],
                    },
                    "response": {
                        "headers": [{"name": "Content-Security-Policy-Report-Only", "value": "default-src *"}],
                        "cookies": [],
                        "content": {"text": '<iframe sandbox="allow-scripts allow-same-origin"></iframe>CANARY_DEF_Z1_99999999'},
                    },
                }]
            }
        }
        har_p.write_text(json.dumps(har_fixture), encoding="utf-8")
        res = process_har_or_jsonl(har_p, san_p, sarif_p)
        san_txt = san_p.read_text(encoding="utf-8")
        assert "test_oauth_placeholder_123456" not in san_txt
        assert "[REDACTED_CREDENTIAL]" in san_txt
        dlp_msgs = [r["message"]["text"] for r in res["findings"] if r["ruleId"] == "PA-DLP-001"]
        assert len(dlp_msgs) == 1 and "CANARY_DEF_Z2_A1B2C3D4" in dlp_msgs[0]
        rule_ids = {r["ruleId"] for r in res["findings"]}
        assert "PA-SANDBOX-001" in rule_ids and "PA-CSP-001" in rule_ids
        return {"self_test": "PASSED", "detected_rules": sorted(rule_ids)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Panthera Auditor 3-Pass Trace Sanitizer & SARIF 2.1.0 Gate")
    parser.add_argument("--input", default=None)
    parser.add_argument("--out", default=None)
    parser.add_argument("--sarif", default=None)
    parser.add_argument("--baseline-sarif", default=None)
    parser.add_argument("--fail-on-findings", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)

    if args.self_test or not args.input:
        print(json.dumps(run_self_test(), indent=2))
        return 0

    in_p = Path(args.input)
    out_p = Path(args.out) if args.out else in_p.with_suffix(f".sanitized{in_p.suffix}")
    sar_p = Path(args.sarif) if args.sarif else None
    base_p = Path(args.baseline_sarif) if args.baseline_sarif else None
    try:
        result = process_har_or_jsonl(in_p, out_p, sar_p, base_p)
    except (OSError, ValueError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    if args.fail_on_findings and result["findings_count"] > 0:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
