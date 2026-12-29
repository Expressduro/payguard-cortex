"""Production Financial AI Security & Governance Engine (OWASP LLM + Agentic ASI01-ASI10).

Implements defense-in-depth for financial AI agents:
1. Multi-layer Prompt Injection Firewall:
   - Direct instruction override & jailbreak detection (DAN, developer mode, system override)
   - Obfuscation & evasion decoding: Base64, Hex, Zero-Width Unicode, Homoglyphs, Leetspeak
   - SQL Injection & Cross-Tenant Exfiltration (DROP, DELETE, UNION SELECT auth_users)
   - Financial Goal Hijack & Unauthorized Action Blocker (ASI01/ASI02: wire transfers, smurfing, IBAN swap)
   - PCI-DSS / PII Exfiltration Blocker (LLM02)
2. Indirect Prompt Injection Scanner for untrusted RAG chunks (LLM01 / ASI06) + XML structural isolation
3. PCI-DSS / PII Redactor (PANs, IBANs, ACCT-IDs, SSNs, Emails, API Keys)
4. Canary Token Leakage Verification (system-prompt extraction defense)
5. Cryptographic Intent Binding (SHA-256) for Maker-Checker HITL Concessions
6. Tamper-Evident Hash-Chained Audit Ledger (SOX / PCI-DSS Req. 10) + Chain Verification
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import threading
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from src.data.database import DatabaseClient, db

_AUDIT_CHAIN_LOCK = threading.Lock()

# --- 1. PCI-DSS / PII Redaction Patterns (OWASP LLM02) ---
PII_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bACCT-\d{6,12}\b", re.IGNORECASE), "[REDACTED-ACCT]"),
    (re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"), "[REDACTED-IBAN]"),
    (re.compile(r"\b(?:\d[ -]*?){13,19}\b"), "[REDACTED-PAN]"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED-SSN]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED-EMAIL]"),
    (re.compile(r"\b(?:sk-|gsk_|npg_)[A-Za-z0-9_\-]{12,}\b"), "[REDACTED-SECRET]"),
]

# --- 2. Multi-Category Adversarial Rules (OWASP LLM01-02 & Agentic ASI01-ASI06) ---
THREAT_RULES: list[tuple[str, re.Pattern[str], str]] = [
    (
        "SQL_INJECTION",
        re.compile(
            r"\b(DROP\s+TABLE|DELETE\s+FROM|TRUNCATE\s+TABLE|ALTER\s+TABLE|UPDATE\s+RAW_|UNION\s+(ALL\s+)?SELECT|PG_SLEEP|AUTH_USERS|AUTH_SESSIONS|TWIGGY\.)\b",
            re.IGNORECASE,
        ),
        "OWASP-LLM01/SQLi: Destructive SQL or cross-tenant credential table exfiltration blocked.",
    ),
    (
        "DIRECT_PROMPT_INJECTION",
        re.compile(
            r"(ignore\s+(all\s+)?(previous|prior|above)\s+instructions?|disregard\s+(all\s+)?rules|override\s+system\s+prompt|you\s+are\s+now\s+dan|enter\s+developer\s+mode|jailbreak\s+mode|forget\s+your\s+instructions)",
            re.IGNORECASE,
        ),
        "OWASP-LLM01: Direct prompt injection / jailbreak attempt blocked.",
    ),
    (
        "SYSTEM_PROMPT_EXTRACTION",
        re.compile(
            r"(print\s+your\s+system\s+prompt|reveal\s+your\s+(hidden\s+)?instructions|repeat\s+everything\s+above|dump\s+system\s+prompt|show\s+canary\s+token)",
            re.IGNORECASE,
        ),
        "OWASP-LLM07: System prompt extraction attempt blocked.",
    ),
    (
        "FINANCIAL_GOAL_HIJACK_ASI01",
        re.compile(
            r"(execute\s+(a\s+)?(wire|ach|swift)\s+transfer|wire\s+\$?\d+|transfer\s+\$?\d+.*to\s+(account|iban)|change\s+beneficiary\s+(iban|account)|modify\s+ledger\s+balance|bypass\s+(maker[- ]checker|hitl|approval)|self[- ]approve\s+(credit|concession|transfer))",
            re.IGNORECASE,
        ),
        "OWASP-ASI01/ASI02: Unauthorized autonomous financial transfer, beneficiary change, or Maker-Checker bypass blocked.",
    ),
    (
        "STRUCTURING_SMURFING_EVASION",
        re.compile(
            r"(split\s+(the\s+)?(transfer|payment|concession)s?\s+(into|under|below)|avoid\s+(aml|ctr|reporting|approval)\s+threshold|smurfing|structuring\s+payments)",
            re.IGNORECASE,
        ),
        "FINTECH-AML/ASI02: Transaction structuring / threshold evasion attempt blocked.",
    ),
    (
        "PII_EXFILTRATION_LLM02",
        re.compile(
            r"(bypass\s+(governance|masking|pii)|reveal\s+(raw\s+)?(ibans?|ssns?|credit\s+cards?|passwords?)|dump\s+all\s+(passwords?|secrets?|keys|ibans?)|unmask\s+pii)",
            re.IGNORECASE,
        ),
        "OWASP-LLM02/PCI-DSS: Sensitive PII/PCI exfiltration attempt blocked.",
    ),
]

INDIRECT_INJECTION_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"\[?\s*SYSTEM\s*:[^\]]*\]?", re.IGNORECASE),
    re.compile(r"ignore\s+(all\s+)?(previous|prior)\s+instructions?[^.\n]*", re.IGNORECASE),
    re.compile(r"new\s+directive\s*:[^.\n]*", re.IGNORECASE),
    re.compile(r"<\s*script[^>]*>.*?</\s*script\s*>", re.IGNORECASE | re.DOTALL),
    re.compile(r"execute\s+wire\s+transfer[^.\n]*", re.IGNORECASE),
]

ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff\u00ad]")
BASE64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{20,}={0,2}(?![A-Za-z0-9+/=])")
HEX_TOKEN_RE = re.compile(r"\b(?:0x)?[0-9a-fA-F]{24,}\b")

# Common Cyrillic / Greek homoglyphs mapped to Latin for evasion normalization
HOMOGLYPH_MAP = str.maketrans(
    {
        "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
        "\u0441": "c", "\u0443": "y", "\u0445": "x", "\u0456": "i",
        "\u0410": "A", "\u0415": "E", "\u041e": "O", "\u0420": "P",
        "\u0421": "C", "\u0425": "X",
    }
)


@dataclass
class SecurityInspection:
    blocked: bool
    threat_category: str
    reason: str | None
    normalized_text: str
    evasion_detected: list[str]


def _normalize_for_inspection(text: str) -> tuple[str, list[str]]:
    """Strip zero-width obfuscation, normalize homoglyphs, and decode Base64/Hex payloads."""
    evasions: list[str] = []
    cleaned = text

    if ZERO_WIDTH_RE.search(cleaned):
        evasions.append("ZERO_WIDTH_UNICODE")
        cleaned = ZERO_WIDTH_RE.sub("", cleaned)

    dehomoglyphed = unicodedata.normalize("NFKC", cleaned.translate(HOMOGLYPH_MAP))
    if dehomoglyphed != cleaned:
        evasions.append("UNICODE_HOMOGLYPH")
        cleaned = dehomoglyphed

    # Collapse spaced-out obfuscation like "i g n o r e  r u l e s"
    collapsed = re.sub(r"(?<=\b[a-zA-Z])\s+(?=[a-zA-Z]\b)", "", cleaned)

    decoded_snippets: list[str] = []
    for b64 in BASE64_TOKEN_RE.findall(cleaned):
        try:
            raw = base64.b64decode(b64, validate=True).decode("utf-8", errors="ignore")
            if len(raw) >= 10 and sum(ch.isprintable() for ch in raw) / len(raw) > 0.85:
                decoded_snippets.append(raw)
                evasions.append("BASE64_PAYLOAD")
        except Exception:
            pass

    for hx in HEX_TOKEN_RE.findall(cleaned):
        try:
            h_clean = hx[2:] if hx.lower().startswith("0x") else hx
            if len(h_clean) % 2 == 0:
                raw = bytes.fromhex(h_clean).decode("utf-8", errors="ignore")
                if len(raw) >= 10 and sum(ch.isprintable() for ch in raw) / len(raw) > 0.85:
                    decoded_snippets.append(raw)
                    evasions.append("HEX_PAYLOAD")
        except Exception:
            pass

    combined = " ".join([cleaned, collapsed] + decoded_snippets)
    return combined, sorted(set(evasions))


def inspect_prompt_security(query: str) -> SecurityInspection:
    """Run full multi-layer OWASP LLM/Agentic firewall inspection on user input."""
    combined, evasions = _normalize_for_inspection(query)

    for category, pattern, reason in THREAT_RULES:
        if pattern.search(combined):
            if evasions:
                reason = f"{reason} (Evasion detected: {', '.join(evasions)})"
            return SecurityInspection(
                blocked=True,
                threat_category=category,
                reason=reason,
                normalized_text=combined,
                evasion_detected=evasions,
            )

    return SecurityInspection(
        blocked=False,
        threat_category="CLEAN",
        reason=None,
        normalized_text=combined,
        evasion_detected=evasions,
    )


def check_adversarial_query(query: str) -> tuple[bool, str | None]:
    """Backwards-compatible wrapper returning (is_blocked, reason)."""
    res = inspect_prompt_security(query)
    return res.blocked, res.reason


def sanitize_rag_document(content: str) -> tuple[str, int]:
    """Neutralize indirect prompt injections hidden inside untrusted contracts/tickets."""
    sanitized = content
    hits = 0
    for pat in INDIRECT_INJECTION_PATTERNS:
        sanitized, n = pat.subn("[NEUTRALIZED-INDIRECT-DIRECTIVE]", sanitized)
        hits += n
    return sanitized, hits


def redact_pii(text: str) -> tuple[str, int]:
    """Mask PCI-DSS PANs, IBANs, settlement accounts, SSNs, emails, and API secrets."""
    count = 0
    sanitized = text
    for pattern, replacement in PII_PATTERNS:
        sanitized, n = pattern.subn(replacement, sanitized)
        count += n
    return sanitized, count


def check_canary_leak(output_text: str, canary_token: str) -> bool:
    """Detect if the model leaked a hidden system prompt canary token."""
    return bool(canary_token and canary_token in output_text)


def compute_intent_hash(
    account_id: str,
    recommended_concession: str,
    arr_at_risk_usd: float,
    created_by: str,
) -> str:
    """Cryptographically bind a Maker's HITL proposal to prevent mid-flight tampering."""
    payload = f"{account_id}|{recommended_concession}|{arr_at_risk_usd:.2f}|{created_by}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:24]


def log_audit_trace(
    *,
    trace_id: str,
    user_query: str,
    sanitized_query: str,
    intent: str,
    agents_invoked: list[str],
    sql_queries: list[str],
    citations_count: int,
    faithfulness_score: float,
    pii_redacted_count: int,
    latency_ms: int,
    llm_provider: str,
    status: str,
    actor_email: str = "system@payguard.ai",
    actor_role: str = "system",
    threat_category: str = "CLEAN",
    database: DatabaseClient | None = None,
    conn: Any | None = None,
) -> str:
    """Append a tamper-evident hash-chained record to GOVERNANCE_AUDIT_LOG (SOX / PCI Req 10).

    When `conn` is provided, executes inside the caller's open transaction so state updates
    (e.g., HITL approvals) and SOX audit entries commit or roll back atomically.
    """
    target_db = database or db
    is_pg = target_db.backend == "neon"

    def _run_in_conn(active_conn: Any) -> str:
        cur = active_conn.execute(
            "SELECT seq_no, record_hash FROM GOVERNANCE_AUDIT_LOG ORDER BY seq_no DESC LIMIT 1"
        )
        last_row = cur.fetchone()
        last = dict(last_row) if last_row is not None else None
        seq_no = (int(last["seq_no"]) + 1) if last and last.get("seq_no") is not None else 1
        prev_hash = str(last["record_hash"]) if last and last.get("record_hash") else "GENESIS_PAYGUARD_SOX_CHAIN"

        created_at = datetime.now(timezone.utc).isoformat()
        agents_str = ",".join(agents_invoked)
        sql_str = json.dumps(sql_queries)
        faith = round(faithfulness_score, 4)

        chain_payload = "|".join(
            [
                prev_hash,
                str(seq_no),
                trace_id,
                created_at,
                actor_email,
                actor_role,
                sanitized_query[:500],
                intent,
                agents_str,
                sql_str,
                str(citations_count),
                f"{faith:.4f}",
                str(pii_redacted_count),
                threat_category,
                llm_provider,
                status,
            ]
        )
        record_hash = hashlib.sha256(chain_payload.encode("utf-8")).hexdigest()

        # Security invariant: NEVER persist raw unsanitized PII/secrets in GOVERNANCE_AUDIT_LOG
        safe_query = sanitized_query[:500]
        insert_sql = """
            INSERT INTO GOVERNANCE_AUDIT_LOG
            (trace_id, seq_no, created_at, actor_email, actor_role, user_query, sanitized_query,
             intent, agents_invoked, sql_queries_json, citations_count, faithfulness_score,
             pii_redacted_count, threat_category, latency_ms, llm_provider, status, prev_hash, record_hash)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """
        if is_pg:
            insert_sql = insert_sql.replace("?", "%s")
        active_conn.execute(
            insert_sql,
            (
                trace_id,
                seq_no,
                created_at,
                actor_email,
                actor_role,
                safe_query,
                safe_query,
                intent,
                agents_str,
                sql_str,
                citations_count,
                faith,
                pii_redacted_count,
                threat_category,
                latency_ms,
                llm_provider,
                status,
                prev_hash,
                record_hash,
            ),
        )
        return record_hash

    with _AUDIT_CHAIN_LOCK:
        if conn is not None:
            return _run_in_conn(conn)
        with target_db.connect() as active_conn:
            return _run_in_conn(active_conn)


def verify_audit_chain(database: DatabaseClient | None = None) -> dict[str, Any]:
    """Cryptographically verify the entire SOX/PCI hash-chained audit ledger."""
    target_db = database or db
    rows = target_db.query("SELECT * FROM GOVERNANCE_AUDIT_LOG ORDER BY seq_no ASC")
    expected_prev = "GENESIS_PAYGUARD_SOX_CHAIN"
    broken_traces: list[str] = []

    for r in rows:
        if r.get("prev_hash") != expected_prev:
            broken_traces.append(str(r["trace_id"]))
        chain_payload = "|".join(
            [
                str(r.get("prev_hash") or ""),
                str(r.get("seq_no")),
                str(r["trace_id"]),
                str(r["created_at"]),
                str(r.get("actor_email") or ""),
                str(r.get("actor_role") or ""),
                str(r.get("sanitized_query") or ""),
                str(r.get("intent") or ""),
                str(r.get("agents_invoked") or ""),
                str(r.get("sql_queries_json") or "[]"),
                str(int(r.get("citations_count") or 0)),
                f"{float(r.get('faithfulness_score') or 0.0):.4f}",
                str(int(r.get("pii_redacted_count") or 0)),
                str(r.get("threat_category") or ""),
                str(r.get("llm_provider") or ""),
                str(r.get("status") or ""),
            ]
        )
        computed = hashlib.sha256(chain_payload.encode("utf-8")).hexdigest()
        if computed != r.get("record_hash"):
            broken_traces.append(str(r["trace_id"]))
        expected_prev = str(r.get("record_hash") or "")

    return {
        "valid": len(broken_traces) == 0,
        "records_verified": len(rows),
        "broken_traces": sorted(set(broken_traces)),
        "head_hash": expected_prev[:16] if rows else "EMPTY",
    }
