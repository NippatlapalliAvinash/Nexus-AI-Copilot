"""Automated tests for NEXUS AI V3 Copilot conversational intelligence, intent routing,
context awareness, local fallback behaviour, and external API error handling.

Run:
  python tests/test_copilot_conversation.py
"""
from __future__ import annotations

import io
import json
import os
import pathlib
import sys
import tempfile
import urllib.error
from unittest.mock import MagicMock, patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"
sys.path.insert(0, str(BACKEND))

os.environ["NEXUS_DB"] = tempfile.mktemp(suffix=".db")
os.environ["GEMINI_API_KEY"] = ""  # isolate from local backend/.env
os.environ["ANTHROPIC_API_KEY"] = ""

import copilot_kb  # noqa: E402
import main  # noqa: E402
from pydantic import ValidationError  # noqa: E402

SAMPLE_REPORT = {
    "id": "NEX-TEST42",
    "layerLabel": "DATABASE · checkout-api",
    "title": "Database connection pool exhaustion",
    "confidence": 40,
    "isUncertain": False,
    "alternatives": ["Slow or lock-blocked queries (score 20: 0 independent log(s))"],
    "verification": ["Audit getconn() calls to ensure finally/with release.", "Compare pool wait time vs query duration."],
    "penalties": ["No controlled reproduction test performed."],
    "patch": "Ensure every pool acquisition is released on all paths.",
    "evidence": [
        {"id": "LOG-1", "level": "ERROR", "source": "connection_pool.py:41", "msg": "Connection pool exhausted: active 97/100"},
        {"id": "LOG-2", "level": "ERROR", "source": "routes/orders.py:112", "msg": "HTTP 504 timeout waiting for DB pool"},
    ],
}


def call_api(message: str, report=None, history=None, available=None):
    req = main.AssistantRequest(
        message=message,
        report=report,
        history=history or [],
        available_investigations=available or [],
    )
    fake_http_req = MagicMock()
    fake_http_req.cookies = {}
    return main.assistant(req, fake_http_req, origin="http://127.0.0.1:5502", authorization=None, x_reviewer_token=None)


def test_group_a_basic_conversation():
    """Greetings and casual chat MUST NOT leak investigation summaries or missing-key spam."""
    cases = [
        ("hello", "greeting", "help"),
        ("helo", "greeting", "help"),
        ("hi", "greeting", "help"),
        ("Good morning", "greeting", "good morning"),
        ("How are you?", "general_conversation", "ready to help"),
        ("how r u", "general_conversation", "ready to help"),
        ("thanks", "general_conversation", "welcome"),
        ("thnx", "general_conversation", "welcome"),
        ("What can you do?", "capability", "investigate"),
        ("how does this app work?", "capability", "nexus ai"),
    ]
    for msg, expected_intent, must_contain in cases:
        for active in (None, SAMPLE_REPORT):
            r = call_api(msg, report=active)
            assert r["source"] == "fallback", (msg, r)
            assert r["intent"] == expected_intent, (msg, r["intent"], expected_intent)
            assert r["notice"] is None, f"Unexpected notice spam for '{msg}': {r['notice']}"
            low = r["reply"].lower()
            assert must_contain in low, (msg, r["reply"])
            # Critical: NEVER leak investigation details into a greeting/chat message
            assert "NEX-TEST42" not in r["reply"], f"Leaked session ID on '{msg}': {r['reply']}"
            assert "connection pool exhausted" not in low, f"Leaked report on '{msg}': {r['reply']}"
            assert "anthropic_api_key" not in low, f"Leaked key warning inside reply for '{msg}': {r['reply']}"
    print("[PASS] A. Basic conversation (6 phrases x with/without active investigation)")


def test_group_b_investigation_questions():
    r1 = call_api("Explain this investigation.", report=SAMPLE_REPORT)
    assert "database connection pool exhaustion" in r1["reply"].lower()
    assert "LOG-1" in r1["reply"] and "NEX-TEST42" in r1["reply"]
    assert "hypothesis" in r1["reply"].lower() and "not yet confirmed" in r1["reply"].lower()

    r2 = call_api("What evidence supports this finding?", report=SAMPLE_REPORT)
    assert r2["intent"] == "evidence_explanation"
    assert "LOG-1" in r2["reply"] and "connection_pool.py:41" in r2["reply"]

    r3 = call_api("What else could cause this issue?", report=SAMPLE_REPORT)
    assert "slow or lock-blocked queries" in r3["reply"].lower()

    r4 = call_api("What should I check next?", report=SAMPLE_REPORT)
    assert r4["intent"] == "troubleshooting_guidance"
    assert "getconn" in r4["reply"].lower() or "rollback" in r4["reply"].lower()

    r5 = call_api("How sure are you about this score?", report=SAMPLE_REPORT)
    assert "40%" in r5["reply"] and "not a calibrated probability" in r5["reply"].lower()
    print("[PASS] B. Investigation, evidence, alternatives, next checks & confidence questions")


def test_group_c_context_awareness():
    # Turn 1: Ask about the investigation
    t1 = call_api("Explain this investigation.", report=SAMPLE_REPORT)
    hist = [{"role": "user", "content": "Explain this investigation."}, {"role": "assistant", "content": t1["reply"]}]
    # Turn 2: Follow-up "why?"
    t2 = call_api("why?", report=SAMPLE_REPORT, history=hist)
    assert t2["intent"] == "follow_up"
    assert "NEX-TEST42" in t2["reply"] and "LOG-1" in t2["reply"], t2
    assert t2["reply"] != t1["reply"]
    # Turn 3: Another follow-up "why?" should advance rather than repeat verbatim
    hist.extend([{"role": "user", "content": "why?"}, {"role": "assistant", "content": t2["reply"]}])
    t3 = call_api("why?", report=SAMPLE_REPORT, history=hist)
    assert "NEX-TEST42" in t3["reply"] and t3["reply"] != t2["reply"], t3

    # Ambiguous multiple investigations with no active report
    multi = [
        {"id": "NEX-AAA111", "cause": "Database connection pool exhaustion"},
        {"id": "NEX-BBB222", "cause": "Frontend memory leak"},
    ]
    amb = call_api("Explain this investigation", report=None, available=multi)
    assert "which one" in amb["reply"].lower() and "NEX-AAA111" in amb["reply"] and "NEX-BBB222" in amb["reply"]
    print("[PASS] C. Multi-turn context follow-ups ('why?') & multi-investigation clarification")


def test_group_d_fallback_behaviour():
    # Unrelated message with an active investigation MUST NOT return investigation summary
    unrelated = call_api("What is the weather in Tokyo?", report=SAMPLE_REPORT)
    assert unrelated["intent"] == "unclear"
    assert "NEX-TEST42" not in unrelated["reply"]
    assert "connection pool exhausted" not in unrelated["reply"].lower()
    assert "local mode" in unrelated["reply"].lower()
    assert unrelated["source"] == "fallback" and unrelated["provider_available"] is False
    print("[PASS] D. Fallback behaviour (unrelated message never dumps investigation summary)")


def test_group_e_error_handling():
    # Missing investigation
    miss = call_api("What evidence supports this finding?", report=None)
    assert "no active investigation" in miss["reply"].lower() or "isn't an active investigation" in miss["reply"].lower()

    # Empty / whitespace message
    try:
        call_api("   ", report=SAMPLE_REPORT)
        raise AssertionError("Whitespace message should raise 422")
    except main.HTTPException as exc:
        assert exc.status_code == 422
    try:
        call_api("", report=SAMPLE_REPORT)
        raise AssertionError("Empty message should fail validation")
    except ValidationError:
        pass

    # Mocked invalid API key (HTTP 401)
    with patch.dict(os.environ, {"ANTHROPIC_API_KEY": "sk-invalid-test"}):
        err_401 = urllib.error.HTTPError("https://api.anthropic.com", 401, "Unauthorized", {}, io.BytesIO(b""))
        with patch.object(main, "llm", side_effect=err_401):
            r401 = call_api("Explain this investigation", report=SAMPLE_REPORT)
            assert r401["source"] == "fallback" and r401["provider_status"] == "invalid_key"
            assert "rejected" in (r401["notice"] or "").lower()
            assert "sk-invalid-test" not in json.dumps(r401)

        # Mocked rate limit (HTTP 429)
        err_429 = urllib.error.HTTPError("https://api.anthropic.com", 429, "Too Many Requests", {}, io.BytesIO(b""))
        with patch.object(main, "llm", side_effect=err_429):
            r429 = call_api("Explain this investigation", report=SAMPLE_REPORT)
            assert r429["source"] == "fallback" and r429["provider_status"] == "rate_limited"

        # Mocked timeout
        with patch.object(main, "llm", side_effect=TimeoutError("timed out")):
            rt = call_api("Explain this investigation", report=SAMPLE_REPORT)
            assert rt["source"] == "fallback" and rt["provider_status"] == "timeout"

        # Mocked valid LLM reply (clearly labeled source='llm')
        with patch.object(main, "llm", return_value="Hello! How can I help you investigate today?"):
            rok = call_api("hello", report=SAMPLE_REPORT)
            assert rok["source"] == "llm" and rok["provider_status"] == "llm_ok" and rok["notice"] is None

    print("[PASS] E. Error handling (missing report, empty/whitespace, 401 invalid key, 429 rate limit, timeout, valid LLM)")


def test_group_f_english_only_and_friendly_followups():
    # Hindi & Telugu script messages politely ask to use English
    for sample in ("नमस्ते, आप कैसे हैं?", "నమస్కారం, ఎలా ఉన్నారు?"):
        r = call_api(sample, report=SAMPLE_REPORT)
        assert "english" in r["reply"].lower() and r["provider_status"] == "english_only"
        assert "NEX-TEST42" not in r["reply"]

    # Friendly short follow-ups matching spec examples
    sure = call_api("are you 100% sure?", report=SAMPLE_REPORT)
    assert "not yet" in sure["reply"].lower() and "40%" in sure["reply"]
    simple = call_api("explain that simply", report=None)
    assert "debugging assistant" in simple["reply"].lower()

    # Verify Hindi/Telugu UI controls removed from index.html & voice.js
    html = (ROOT / "index.html").read_text(encoding="utf-8")
    voice = (ROOT / "voice.js").read_text(encoding="utf-8")
    for forbidden in ("voiceLang", "te-IN", "hi-IN", "తెలుగు", "हिन्दी"):
        assert forbidden not in html, f"Found {forbidden} in index.html"
        assert forbidden not in voice, f"Found {forbidden} in voice.js"

    # Verify concise prompt rules present in build_system_prompt
    prompt = copilot_kb.build_system_prompt(SAMPLE_REPORT, [], intent="greeting")
    assert "2-5 sentences" in prompt and "ALWAYS respond in clear, natural English" in prompt
    print("[PASS] F. English-only policy, UI cleanup, informal spelling & concise friendly follow-ups")


if __name__ == "__main__":
    test_group_a_basic_conversation()
    test_group_b_investigation_questions()
    test_group_c_context_awareness()
    test_group_d_fallback_behaviour()
    test_group_e_error_handling()
    test_group_f_english_only_and_friendly_followups()
    print("\nALL COPILOT CONVERSATIONAL TESTS PASSED.")
