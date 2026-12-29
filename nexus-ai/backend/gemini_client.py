"""Secure server-side Google Gemini API client for NEXUS AI V3.

Security rules:
  - Reads GEMINI_API_KEY exclusively from environment variables (never hardcoded, never logged,
    never returned to clients, never placed in URL query strings).
  - Prefers Google's official `google-genai` SDK when installed; falls back cleanly to Google's
    official REST endpoint using `x-goog-api-key` header if the SDK package is unavailable.
  - Redacts API keys and token-like secrets from every exception/error message.
"""
from __future__ import annotations

import json
import os
import pathlib
import re
import urllib.error
import urllib.request
from typing import Any, Iterator

try:
    from dotenv import load_dotenv

    # Load untracked local .env files without overriding explicit process environment variables
    _BACKEND_DIR = pathlib.Path(__file__).resolve().parent
    load_dotenv(_BACKEND_DIR / ".env", override=False)
    load_dotenv(_BACKEND_DIR.parent / ".env", override=False)
except ImportError:
    pass

try:
    from google import genai  # type: ignore
    from google.genai import types as genai_types  # type: ignore

    HAS_GENAI_SDK = True
except ImportError:
    genai = None  # type: ignore
    genai_types = None  # type: ignore
    HAS_GENAI_SDK = False

DEFAULT_MODEL = "gemini-3.5-flash-lite"
DEFAULT_TIMEOUT = 30.0
_KEY_PATTERN = re.compile(r"\b(?:AIza[0-9A-Za-z_\-]{16,}|AQ\.[0-9A-Za-z._\-]{16,}|sk-[0-9A-Za-z_\-]{16,}|Bearer\s+[0-9A-Za-z._\-+/=]{12,})")


class GeminiError(Exception):
    """Typed, secret-free error returned to callers."""

    def __init__(self, status: str, safe_message: str):
        super().__init__(safe_message)
        self.status = status
        self.safe_message = safe_message


def api_key() -> str:
    return (os.environ.get("GEMINI_API_KEY") or "").strip()


def is_configured() -> bool:
    key = api_key()
    return bool(key) and key != "your_gemini_api_key_here"


def model_name() -> str:
    raw = (os.environ.get("GEMINI_MODEL") or DEFAULT_MODEL).strip()
    # Restrict to safe model identifier characters (prevents path injection in REST URL)
    return raw if re.fullmatch(r"[A-Za-z0-9._\-]{3,80}", raw) else DEFAULT_MODEL


def timeout_seconds() -> float:
    try:
        val = float(os.environ.get("GEMINI_TIMEOUT_SECONDS", str(DEFAULT_TIMEOUT)))
        return max(5.0, min(val, 120.0))
    except (TypeError, ValueError):
        return DEFAULT_TIMEOUT


def sanitize_error_text(text: str) -> str:
    """Ensure the configured API key and token-like secrets never appear in errors or logs."""
    out = str(text or "")
    key = api_key()
    if key and len(key) >= 6:
        out = out.replace(key, "[REDACTED_KEY]")
    out = _KEY_PATTERN.sub("[REDACTED_KEY]", out)
    return out[:240]


def _classify_exception(exc: Exception) -> GeminiError:
    if isinstance(exc, GeminiError):
        return exc
    if isinstance(exc, urllib.error.HTTPError):
        code = exc.code
        if code in (401, 403):
            return GeminiError("invalid_key", "Gemini API key was rejected. Verify GEMINI_API_KEY on the backend.")
        if code == 429:
            return GeminiError("rate_limited", "Gemini API rate limit reached. Showing a local fallback reply.")
        if code == 400:
            return GeminiError("error", "Gemini API rejected the request format. Showing a local fallback reply.")
        return GeminiError("error", f"Gemini API returned HTTP {code}. Showing a local fallback reply.")

    msg = sanitize_error_text(str(exc)).lower()
    if isinstance(exc, TimeoutError) or "timed out" in msg or "timeout" in msg or "deadline" in msg:
        return GeminiError("timeout", "Gemini API request timed out. Showing a local fallback reply.")
    if "api_key_invalid" in msg or "api key not valid" in msg or "unauthenticated" in msg or "permission_denied" in msg or "401" in msg or "403" in msg:
        return GeminiError("invalid_key", "Gemini API key was rejected. Verify GEMINI_API_KEY on the backend.")
    if "resource_exhausted" in msg or "rate limit" in msg or "quota" in msg or "429" in msg:
        return GeminiError("rate_limited", "Gemini API rate limit reached. Showing a local fallback reply.")
    if "safety" in msg or "blocked" in msg:
        return GeminiError("blocked", "Gemini API declined to generate a response for safety reasons.")
    return GeminiError("error", "Gemini API request failed. Showing a local fallback reply.")


def _history_to_gemini_contents(history: list[dict[str, str]], latest_message: str) -> list[dict[str, Any]]:
    contents: list[dict[str, Any]] = []
    for item in history[-10:]:
        if not isinstance(item, dict):
            continue
        role = item.get("role")
        text = str(item.get("content") or "").strip()
        if not text:
            continue
        g_role = "model" if role == "assistant" else "user"
        contents.append({"role": g_role, "parts": [{"text": text[:2000]}]})
    contents.append({"role": "user", "parts": [{"text": latest_message[:4000]}]})
    return contents


def _generate_via_sdk(system: str, contents: list[dict[str, Any]], max_output_tokens: int) -> str:
    key = api_key()
    http_opts = genai_types.HttpOptions(timeout=int(timeout_seconds() * 1000))
    client = genai.Client(api_key=key, http_options=http_opts)
    sdk_contents = [
        genai_types.Content(
            role=c["role"],
            parts=[genai_types.Part.from_text(text=p["text"]) for p in c["parts"]],
        )
        for c in contents
    ]
    cfg = genai_types.GenerateContentConfig(
        system_instruction=system,
        max_output_tokens=max_output_tokens,
        temperature=0.35,
    )
    response = client.models.generate_content(
        model=model_name(),
        contents=sdk_contents,
        config=cfg,
    )
    text = getattr(response, "text", None) or ""
    return text.strip()


def _generate_via_rest(system: str, contents: list[dict[str, Any]], max_output_tokens: int) -> str:
    """Official Gemini REST API fallback using x-goog-api-key header (never in URL)."""
    key = api_key()
    model = model_name()
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    payload = {
        "system_instruction": {"parts": [{"text": system}]},
        "contents": contents,
        "generationConfig": {
            "maxOutputTokens": max_output_tokens,
            "temperature": 0.35,
        },
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "x-goog-api-key": key,
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout_seconds()) as res:
        data = json.load(res)
    candidates = data.get("candidates") or []
    if not candidates:
        raise GeminiError("blocked", "Gemini API returned no candidate response.")
    parts = ((candidates[0].get("content") or {}).get("parts")) or []
    return "".join(str(p.get("text") or "") for p in parts).strip()


def generate_reply(
    system: str,
    history: list[dict[str, str]],
    message: str,
    max_output_tokens: int = 900,
) -> str:
    """Generate a single response via Gemini SDK (preferred) or official REST header auth."""
    if not is_configured():
        raise GeminiError("missing_key", "GEMINI_API_KEY is not configured on the backend.")
    contents = _history_to_gemini_contents(history, message)
    try:
        if HAS_GENAI_SDK:
            text = _generate_via_sdk(system, contents, max_output_tokens)
        else:
            text = _generate_via_rest(system, contents, max_output_tokens)
    except Exception as exc:
        raise _classify_exception(exc) from None
    if not text:
        raise GeminiError("error", "Gemini API returned an empty response.")
    return sanitize_error_text(text) if api_key() in text else text


def stream_reply(
    system: str,
    history: list[dict[str, str]],
    message: str,
    max_output_tokens: int = 900,
) -> Iterator[str]:
    """Yield text chunks from Gemini SDK streaming when available, else a single full chunk."""
    if not is_configured():
        raise GeminiError("missing_key", "GEMINI_API_KEY is not configured on the backend.")
    if not HAS_GENAI_SDK:
        yield generate_reply(system, history, message, max_output_tokens=max_output_tokens)
        return
    contents = _history_to_gemini_contents(history, message)
    try:
        key = api_key()
        http_opts = genai_types.HttpOptions(timeout=int(timeout_seconds() * 1000))
        client = genai.Client(api_key=key, http_options=http_opts)
        sdk_contents = [
            genai_types.Content(
                role=c["role"],
                parts=[genai_types.Part.from_text(text=p["text"]) for p in c["parts"]],
            )
            for c in contents
        ]
        cfg = genai_types.GenerateContentConfig(
            system_instruction=system,
            max_output_tokens=max_output_tokens,
            temperature=0.35,
        )
        for chunk in client.models.generate_content_stream(
            model=model_name(),
            contents=sdk_contents,
            config=cfg,
        ):
            piece = getattr(chunk, "text", None) or ""
            if piece:
                yield sanitize_error_text(piece) if key in piece else piece
    except Exception as exc:
        raise _classify_exception(exc) from None


def check_connectivity() -> dict[str, Any]:
    """Safe live connectivity check — NEVER returns or logs the API key."""
    if not is_configured():
        return {"configured": False, "ok": False, "status": "missing_key", "sdk": HAS_GENAI_SDK, "model": model_name()}
    try:
        reply = generate_reply(
            "Reply with exactly: OK",
            [],
            "Ping",
            max_output_tokens=16,
        )
        return {
            "configured": True,
            "ok": bool(reply),
            "status": "ok",
            "sdk": HAS_GENAI_SDK,
            "model": model_name(),
        }
    except GeminiError as exc:
        return {
            "configured": True,
            "ok": False,
            "status": exc.status,
            "message": exc.safe_message,
            "sdk": HAS_GENAI_SDK,
            "model": model_name(),
        }
