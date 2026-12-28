"""Hybrid Document Intelligence Engine (mirrors Snowflake CORTEX SEARCH SERVICE).

Indexes enterprise MSA contracts, SLA addendums, fee schedules, and support tickets
with TF-IDF cosine similarity + exact metadata filtering (`account_id`, `doc_type`, `source`).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

from src.data.database import DatabaseClient, db


@dataclass
class SearchHit:
    doc_id: str
    source: str  # "CONTRACT" or "SUPPORT_TICKET"
    account_id: str
    account_name: str
    doc_type: str
    clause_type: str
    date: str
    score: float
    content: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "doc_id": self.doc_id,
            "source": self.source,
            "account_id": self.account_id,
            "account_name": self.account_name,
            "doc_type": self.doc_type,
            "clause_type": self.clause_type,
            "date": self.date,
            "score": round(self.score, 4),
            "content": self.content,
        }


class CortexSearchEngine:
    """Local mirror of PAYGUARD_CONTRACT_SEARCH & PAYGUARD_TICKET_SEARCH."""

    def __init__(self, database: DatabaseClient | None = None) -> None:
        self.db = database or db
        self._docs: list[dict[str, Any]] = []
        self._vectorizer: TfidfVectorizer | None = None
        self._matrix: Any = None

    def refresh_index(self) -> int:
        contracts = self.db.query(
            """
            SELECT doc_id, account_id, account_name, doc_type, clause_type, effective_date AS doc_date, content
            FROM RAW_CONTRACT_DOCUMENTS
            """
        )
        tickets = self.db.query(
            """
            SELECT t.ticket_id AS doc_id, t.account_id, a.account_name,
                   t.severity AS doc_type, t.category AS clause_type,
                   t.created_date AS doc_date, t.summary AS content
            FROM RAW_SUPPORT_TICKETS t
            JOIN RAW_ACCOUNTS a ON a.account_id = t.account_id
            """
        )

        self._docs = []
        for c in contracts:
            self._docs.append({**c, "source": "CONTRACT"})
        for t in tickets:
            self._docs.append({**t, "source": "SUPPORT_TICKET"})

        if not self._docs:
            self._vectorizer = None
            self._matrix = None
            return 0

        corpus = [
            f"{d['account_id']} {d['account_name']} {d['doc_type']} {d['clause_type']} {d['content']}"
            for d in self._docs
        ]
        self._vectorizer = TfidfVectorizer(ngram_range=(1, 2), stop_words="english", max_features=8000)
        self._matrix = self._vectorizer.fit_transform(corpus)
        return len(self._docs)

    def search(
        self,
        query: str,
        account_ids: list[str] | None = None,
        source: str | None = None,
        doc_type: str | None = None,
        top_k: int = 6,
    ) -> list[SearchHit]:
        if self._vectorizer is None or not self._docs:
            self.refresh_index()
        if self._vectorizer is None or not self._docs:
            return []

        q_vec = self._vectorizer.transform([query])
        sims = cosine_similarity(q_vec, self._matrix).flatten()

        # Boost exact account ID or company name mentions in query
        q_lower = query.lower()
        account_filter = {a.upper() for a in account_ids} if account_ids else None

        hits: list[SearchHit] = []
        for idx, doc in enumerate(self._docs):
            if account_filter and doc["account_id"].upper() not in account_filter:
                continue
            if source and doc["source"] != source:
                continue
            if doc_type and doc["doc_type"] != doc_type:
                continue

            score = float(sims[idx])
            if doc["account_id"].lower() in q_lower or doc["account_name"].lower() in q_lower:
                score += 0.35
            if any(kw in q_lower for kw in ["notice", "termination", "renewal", "auto-renew"]) and doc["doc_type"] == "MSA":
                score += 0.15
            if any(kw in q_lower for kw in ["sla", "credit", "penalty", "uptime"]) and doc["doc_type"] == "SLA_ADDENDUM":
                score += 0.15
            if any(kw in q_lower for kw in ["fee", "pricing", "tier", "rebate"]) and doc["doc_type"] == "FEE_SCHEDULE":
                score += 0.15
            if any(kw in q_lower for kw in ["ticket", "p1", "escalation", "support"]) and doc["source"] == "SUPPORT_TICKET":
                score += 0.15

            if score > 0.02 or account_filter:
                hits.append(
                    SearchHit(
                        doc_id=doc["doc_id"],
                        source=doc["source"],
                        account_id=doc["account_id"],
                        account_name=doc["account_name"],
                        doc_type=doc["doc_type"],
                        clause_type=doc["clause_type"],
                        date=doc["doc_date"],
                        score=min(1.0, score),
                        content=doc["content"],
                    )
                )

        hits.sort(key=lambda h: h.score, reverse=True)
        return hits[:top_k]

    def extract_account_ids_from_text(self, text: str) -> list[str]:
        """Resolve explicit ACC-XXXX IDs or company names mentioned in a user query."""
        found: list[str] = []
        for m in re.findall(r"\bACC-\d{4}\b", text, re.IGNORECASE):
            code = m.upper()
            if code not in found:
                found.append(code)

        if not self._docs:
            self.refresh_index()
        text_lower = text.lower()
        seen_accounts: dict[str, str] = {}
        for d in self._docs:
            seen_accounts[d["account_id"]] = d["account_name"]
        for acc_id, name in seen_accounts.items():
            # Match full company name or distinctive first word (e.g. "Apex Logistics", "Meridian")
            first_token = name.split()[0].lower()
            if name.lower() in text_lower or (len(first_token) >= 5 and re.search(rf"\b{re.escape(first_token)}\b", text_lower)):
                if acc_id not in found:
                    found.append(acc_id)
        return found
