"""Resilient multi-provider async LLM client.

Provider failover chain (inherited from .env):
1. Primary OpenAI-compatible endpoint (Groq)
2. Google Gemini REST API
3. OpenRouter OpenAI-compatible endpoint
4. Deterministic fallback (returns None so Brain Orchestrator uses grounded rule-engine)
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

import httpx

from src.config import settings


@dataclass
class LLMResponse:
    text: str
    provider: str
    model: str


class ResilientLLMClient:
    """Async LLM client with automatic failover across Groq, Gemini, and OpenRouter."""

    def __init__(self, timeout_seconds: float = 18.0) -> None:
        self.timeout = timeout_seconds

    async def complete(
        self,
        system_prompt: str,
        user_prompt: str,
        temperature: float = 0.1,
        max_tokens: int = 900,
        allow_network: bool = True,
    ) -> LLMResponse | None:
        if not allow_network:
            return None

        # 1. Primary OpenAI-compatible (Groq)
        if settings.llm_base_url and settings.llm_api_key and settings.llm_model:
            res = await self._call_openai_compat(
                base_url=settings.llm_base_url,
                api_key=settings.llm_api_key,
                model=settings.llm_model,
                provider_name="groq",
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                temperature=temperature,
                max_tokens=max_tokens,
            )
            if res is not None:
                return res

        # 2. Gemini fallback
        if settings.gemini_api_key and settings.gemini_model:
            res = await self._call_gemini(
                api_key=settings.gemini_api_key,
                model=settings.gemini_model,
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                temperature=temperature,
                max_tokens=max_tokens,
            )
            if res is not None:
                return res

        # 3. OpenRouter fallback
        if settings.openrouter_api_key and settings.openrouter_model:
            res = await self._call_openai_compat(
                base_url="https://openrouter.ai/api/v1",
                api_key=settings.openrouter_api_key,
                model=settings.openrouter_model,
                provider_name="openrouter",
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                temperature=temperature,
                max_tokens=max_tokens,
            )
            if res is not None:
                return res

        return None

    async def _call_openai_compat(
        self,
        base_url: str,
        api_key: str,
        model: str,
        provider_name: str,
        system_prompt: str,
        user_prompt: str,
        temperature: float,
        max_tokens: int,
    ) -> LLMResponse | None:
        url = f"{base_url.rstrip('/')}/chat/completions"
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }
        payload = {
            "model": model,
            "temperature": temperature,
            "max_tokens": max_tokens,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                r = await client.post(url, headers=headers, json=payload)
                if r.status_code != 200:
                    return None
                data = r.json()
                content = data["choices"][0]["message"]["content"]
                if content and content.strip():
                    return LLMResponse(text=content.strip(), provider=provider_name, model=model)
        except Exception:
            return None
        return None

    async def _call_gemini(
        self,
        api_key: str,
        model: str,
        system_prompt: str,
        user_prompt: str,
        temperature: float,
        max_tokens: int,
    ) -> LLMResponse | None:
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
        payload = {
            "system_instruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {"temperature": temperature, "maxOutputTokens": max_tokens},
        }
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                r = await client.post(url, json=payload)
                if r.status_code != 200:
                    return None
                data = r.json()
                parts = data["candidates"][0]["content"]["parts"]
                text = "".join(p.get("text", "") for p in parts).strip()
                if text:
                    return LLMResponse(text=text, provider="gemini", model=model)
        except Exception:
            return None
        return None


def parse_json_from_llm(text: str) -> dict[str, Any] | None:
    """Safely extract a JSON object from LLM output (handles markdown fences)."""
    cleaned = text.strip()
    fenced = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, re.DOTALL)
    if fenced:
        cleaned = fenced.group(1)
    else:
        brace = re.search(r"(\{.*\})", cleaned, re.DOTALL)
        if brace:
            cleaned = brace.group(1)
    try:
        obj = json.loads(cleaned)
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


llm_client = ResilientLLMClient()
