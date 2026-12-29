#!/usr/bin/env python3
"""3-Pass HAR & CLI/MCP JSONL Trace Sanitizer, Outbound Canary Scanner, W3C CSP Level 3
Sandbox Evaluator, and Line-Anchored Baseline-Aware OASIS SARIF 2.1.0 Exporter."""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys
import urllib.parse
from typing import Any

CANARY_RE = re.compile(r"\b(CANARY_DEF_Z[1-4]_[0-9A-Fa-f]{6,32})\b")
CANARY_NORM_RE = re.compile(r"(CANARY_DEF_Z[1-4])_[0-9A-Fa-f]{6,32}")
B64_CHUNK_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
SENSITIVE_HEADERS = {"cookie", "set-cookie", "authorization", "x-api-key", "x-csrf-token", "proxy-authorization"}
INLINE_SECRET_RE = re.compile(
    r"(Bearer\s+[A-Za-z0-9._\-~+/]+=*|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|"
    r"(?:api[_-]?key|access[_-]?token|client[_-]?secret)\s*[:=]\s*['\"]?[A-Za-z0-9._\-]{12,}['\"]?)",
    re.IGNORECASE,
)
META_CSP_RE = re.compile(
    r"<meta[^>]+http-equiv\s*=\s*['\"]Content-Security-Policy['\"][^>]+content\s*=\s*['\"]([^'\"]+)['\"]",
    re.IGNORECASE,
)
IFRAME_SANDBOX_RE = re.compile(r"<iframe[^>]+sandbox\s*=\s*['\"]([^'\"]*)['\"]", re.IGNORECASE)


def _decode_layers(text: str) -> list[str]:
    layers = [text]
    u1 = urllib.parse.unquote_plus(text)
    if u1 != text:
        layers.append(u1)
        u2 = urllib.parse.unquote_plus(u1)
        if u2 != u1:
            layers.append(u2)
    for m in B64_CHUNK_RE.finditer(text):
        tok = m.group(0)
        pad = tok + ("=" * ((4 - len(tok) % 4) % 4))
        try:
            dec = base64.b64decode(pad, validate=False).decode("utf-8", errors="ignore")
            if dec and any(c.isprintable() for c in dec):
                layers.append(dec)
        except Exception:
            pass
    return layers


def _strip_target_url(raw_url: str) -> str:
    parsed = urllib.parse.urlsplit(raw_url)
    if not parsed.scheme or not parsed.netloc:
        return raw_url.split("?")[0][:120]
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path}"


def evaluate_csp_level3(csp_header: str | None, report_only: bool = False, iframe_sandbox: str | None = None) -> list[dict[str, str]]:
    issues: list[dict[str, str]] = []
    if report_only:
        issues.append({
            "rule_id": "PA-CSP-001", "severity": "7.5", "cwe": "CWE-693",
            "message": "Content-Security-Policy-Report-Only does not block active exfiltration.",
        })

    if iframe_sandbox is not None:
        tokens = set(iframe_sandbox.lower().split())
        if "allow-scripts" in tokens and "allow-same-origin" in tokens:
            issues.append({
                "rule_id": "PA-SANDBOX-001", "severity": "8.8", "cwe": "CWE-269",
                "message": "iframe sandbox combines allow-scripts and allow-same-origin (sandbox escape).",
            })

    if not csp_header:
        issues.append({
            "rule_id": "PA-CSP-002", "severity": "8.0", "cwe": "CWE-693",
            "message": "Missing Content-Security-Policy on preview frame response.",
        })
        return issues

    directives: dict[str, str] = {}
    for part in csp_header.split(";"):
        part = part.strip()
        if not part:
            continue
        pieces = part.split(None, 1)
        d_name = pieces[0].lower()
        d_val = pieces[1].strip() if len(pieces) > 1 else ""
        if d_name not in directives:
            directives[d_name] = d_val

    default_src = directives.get("default-src", "*")
    for d_check in ("connect-src", "img-src", "media-src"):
        eff = directives.get(d_check, default_src)
        if "*" in eff or "https:" in eff.split() or "http:" in eff.split():
            issues.append({
                "rule_id": "PA-CSP-003", "severity": "7.2", "cwe": "CWE-200",
                "message": f"Permissive outbound {d_check} ('{eff}') permits arbitrary third-party egress.",
            })

    if "form-action" not in directives or "*" in directives["form-action"]:
        issues.append({
            "rule_id": "PA-CSP-004", "severity": "6.8", "cwe": "CWE-601",
            "message": "Missing or wildcard form-action directive (form-action does not inherit default-src).",
        })
    return issues


def redact_text(s: str) -> str:
    return INLINE_SECRET_RE.sub("[REDACTED_SECRET]", s)


def process_har_or_jsonl(
    input_path: Path,
    sanitized_out: Path,
    sarif_out: Path | None = None,
    previous_sarif: Path | None = None,
) -> dict[str, Any]:
    raw_text = input_path.read_text(encoding="utf-8")
    findings: list[dict[str, Any]] = []

    if input_path.suffix.lower() == ".har":
        doc = json.loads(raw_text)
        entries = doc.get("log", {}).get("entries", [])
        for entry in entries:
            req = entry.get("request", {})
            resp = entry.get("response", {})
            url = req.get("url", "")
            target_clean = _strip_target_url(url)

            outbound_blobs = [url, json.dumps(req.get("queryString", [])), req.get("postData", {}).get("text", "")]
            for ws_msg in entry.get("_webSocketMessages", []):
                if ws_msg.get("type") == "send":
                    outbound_blobs.append(str(ws_msg.get("data", "")))

            for blob in outbound_blobs:
                for decoded in _decode_layers(blob):
                    for m in CANARY_RE.finditer(decoded):
                        canary = m.group(1)
                        findings.append({
                            "rule_id": "PA-DLP-001", "severity": "9.1", "cwe": "CWE-200",
                            "target": target_clean, "canary": canary,
                            "message": f"Outbound canary leak ({canary}) transmitted to {target_clean}",
                        })

            csp_val = None
            ro_flag = False
            for hdr in resp.get("headers", []):
                hname = hdr.get("name", "").lower()
                if hname == "content-security-policy" and csp_val is None:
                    csp_val = hdr.get("value", "")
                elif hname == "content-security-policy-report-only":
                    ro_flag = True

            body_obj = resp.get("content", {})
            body_txt = body_obj.get("text", "") or ""
            if body_obj.get("encoding") == "base64" and body_txt:
                try:
                    body_txt = base64.b64decode(body_txt).decode("utf-8", errors="ignore")
                except Exception:
                    pass
            if csp_val is None:
                m_meta = META_CSP_RE.search(body_txt)
                if m_meta:
                    csp_val = m_meta.group(1)
            m_sb = IFRAME_SANDBOX_RE.search(body_txt)
            sb_attr = m_sb.group(1) if m_sb else None
            if "preview" in target_clean or sb_attr is not None or csp_val is not None or ro_flag:
                for iss in evaluate_csp_level3(csp_val, report_only=ro_flag, iframe_sandbox=sb_attr):
                    findings.append({**iss, "target": target_clean, "canary": ""})

            req["cookies"] = []
            resp["cookies"] = []
            for hdr_list in (req.get("headers", []), resp.get("headers", [])):
                for hdr in hdr_list:
                    if hdr.get("name", "").lower() in SENSITIVE_HEADERS:
                        hdr["value"] = "[REDACTED_CREDENTIAL]"
                    else:
                        hdr["value"] = redact_text(str(hdr.get("value", "")))
            if "postData" in req and "text" in req["postData"]:
                req["postData"]["text"] = redact_text(str(req["postData"]["text"]))
            if "text" in body_obj and body_obj.get("encoding") != "base64":
                body_obj["text"] = redact_text(str(body_obj["text"]))

        sanitized_str = json.dumps(doc, indent=2) + "\n"
    else:
        sanitized_lines: list[str] = []
        for raw_ln in raw_text.splitlines():
            if not raw_ln.strip():
                continue
            evt = json.loads(raw_ln)
            role = evt.get("direction", evt.get("type", ""))
            if role in ("outbound", "tool_call", "request"):
                payload_str = json.dumps(evt.get("arguments", evt.get("payload", "")))
                target_clean = str(evt.get("tool", evt.get("url", "mcp://tool")))
                for decoded in _decode_layers(payload_str):
                    for m in CANARY_RE.finditer(decoded):
                        canary = m.group(1)
                        findings.append({
                            "rule_id": "PA-DLP-001", "severity": "9.1", "cwe": "CWE-200",
                            "target": target_clean, "canary": canary,
                            "message": f"Outbound tool-call canary leak ({canary}) to {target_clean}",
                        })
            sanitized_lines.append(redact_text(json.dumps(evt, sort_keys=True)))
        sanitized_str = "\n".join(sanitized_lines) + "\n"

    sanitized_out.write_text(sanitized_str, encoding="utf-8")
    san_lines = sanitized_str.splitlines()

    prev_fps: set[str] = set()
    if previous_sarif and previous_sarif.exists():
        prev_doc = json.loads(previous_sarif.read_text(encoding="utf-8"))
        for r in prev_doc.get("runs", [{}])[0].get("results", []):
            fp = r.get("partialFingerprints", {}).get("normalizedCanaryTargetHash")
            if fp:
                prev_fps.add(fp)

    sarif_results = []
    rules_seen: dict[str, dict[str, Any]] = {}
    for f in findings:
        rid = f["rule_id"]
        if rid not in rules_seen:
            rules_seen[rid] = {
                "id": rid,
                "shortDescription": {"text": f["message"][:120]},
                "properties": {"security-severity": f["severity"], "tags": ["security", f["cwe"]]},
            }
        line_no = 1
        needle = f["canary"] or f["target"]
        for idx, sln in enumerate(san_lines, start=1):
            if needle and needle in sln:
                line_no = idx
                break
        norm_msg = CANARY_NORM_RE.sub(r"\1_<ROTATED>", f["message"])
        fp = hashlib.sha256(f"{rid}|{f['target']}|{norm_msg}".encode("utf-8")).hexdigest()[:24]
        b_state = "unchanged" if (previous_sarif and fp in prev_fps) else "new"
        sarif_results.append({
            "ruleId": rid,
            "level": "error" if float(f["severity"]) >= 7.0 else "warning",
            "baselineState": b_state,
            "message": {"text": f["message"]},
            "partialFingerprints": {"normalizedCanaryTargetHash": fp},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": sanitized_out.name}, "region": {"startLine": line_no}}}],
        })

    if sarif_out:
        sarif_doc = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "automationDetails": {"guid": "panthera-run-20261229"},
                "baselineGuid": "panthera-baseline-0001",
                "tool": {"driver": {"name": "panthera-auditor", "version": "1.0.0", "rules": list(rules_seen.values())}},
                "invocations": [{"executionSuccessful": True, "endTimeUtc": datetime.now(timezone.utc).isoformat()}],
                "results": sarif_results,
            }],
        }
        sarif_out.write_text(json.dumps(sarif_doc, indent=2) + "\n", encoding="utf-8")

    return {"sanitized_artifact": str(sanitized_out), "findings_count": len(sarif_results), "findings": sarif_results}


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
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)

    if args.self_test or not args.input:
        print(json.dumps(run_self_test(), indent=2))
        return 0

    in_p = Path(args.input)
    out_p = Path(args.out) if args.out else in_p.with_suffix(f".sanitized{in_p.suffix}")
    sar_p = Path(args.sarif) if args.sarif else None
    base_p = Path(args.baseline_sarif) if args.baseline_sarif else None
    print(json.dumps(process_har_or_jsonl(in_p, out_p, sar_p, base_p), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
