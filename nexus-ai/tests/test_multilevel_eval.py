"""Automated tests for NEXUS AI Multi-Level Diagnostic Dataset Engine, 5-Agent Pipeline & 100-Point Evaluator.

Run:
  python tests/test_multilevel_eval.py
"""
from __future__ import annotations

import json
import os
import pathlib
import sys
import tempfile
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"
sys.path.insert(0, str(BACKEND))

os.environ["NEXUS_DB"] = tempfile.mktemp(suffix=".db")
os.environ["GEMINI_API_KEY"] = ""  # isolate from local backend/.env during unit tests

import database  # noqa: E402
import dataset_engine  # noqa: E402
import gemini_client  # noqa: E402

database.reset_init_cache()


def test_bundled_dataset_ingestion_and_isolation():
    info = dataset_engine.load_bundled_dataset(owner="qa")
    assert info["level_count"] == 5, info
    assert info["case_count"] == 15, info
    assert [l["case_count"] for l in info["level_summary"]] == [3, 3, 3, 3, 3]

    detail = dataset_engine.get_dataset_detail(info["dataset_id"])
    assert len(detail["cases"]) == 15
    # Verify NO hidden answer keys leak in dataset detail
    detail_str = json.dumps(detail)
    assert "expected_diagnosis" not in detail_str and "evaluator_checks" not in detail_str
    # Verify numeric telemetry extracted on every case
    for c in detail["cases"]:
        assert c["numeric_series_count"] >= 1, f"{c['case_id']} missing numeric telemetry"
        assert c["total_numeric_points"] >= 5, f"{c['case_id']} too few numeric points"
    print("[PASS] 1. Bundled 5-level / 15-case ingestion, telemetry extraction & blind isolation")


def test_pearson_never_fakes_zero():
    r_ok, msg_ok = dataset_engine.compute_pearson([1, 2, 3, 4, 5], [2, 4, 6, 8, 10])
    assert r_ok == 1.0 and msg_ok == "ok"
    r_neg, _ = dataset_engine.compute_pearson([96, 95, 94, 22, 8, 7], [800, 820, 810, 2400, 3100, 3200])
    assert r_neg is not None and r_neg < -0.95
    r_const, msg_const = dataset_engine.compute_pearson([5, 5, 5, 5], [1, 2, 3, 4])
    assert r_const is None and "constant" in msg_const.lower()
    r_short, msg_short = dataset_engine.compute_pearson([1, 2], [2, 4])
    assert r_short is None and "insufficient" in msg_short.lower()
    print("[PASS] 2. Pearson correlation exact & returns None+reason (never fake r=0)")


def test_edge_cases_and_null_handling():
    for bad in ({}, {"levels": []}, {"levels": [{"level": 1, "test_cases": []}]}):
        try:
            dataset_engine.ingest_dataset(bad)
            raise AssertionError(f"Expected ValueError for {bad}")
        except ValueError:
            pass

    quirky = {
        "dataset_name": "Edge Case Suite",
        "levels": [
            {
                "level": 1,
                "name": "Edge",
                "test_cases": [
                    {
                        "id": "E-1",
                        "title": "Null and invalid points",
                        "system": "edge-svc",
                        "telemetry": {"cpu_percent": [10, None, "bad", 20, 95, 98], "constant_metric": [5, 5, 5, 5]},
                        "logs": ["10:00:01 cpu spike"],
                        "expected_diagnosis": {"root_cause": "CPU spike"},
                        "evaluator_checks": ["Detect CPU anomaly"],
                    },
                    {"id": "E-1", "title": "Duplicate", "system": "dup", "telemetry": {}, "logs": []},
                ],
            }
        ],
    }
    res = dataset_engine.ingest_dataset(quirky)
    assert res["case_count"] == 1
    assert any("duplicate" in w.lower() for w in res["parse_warnings"])
    assert any("invalid/null" in w.lower() for w in res["parse_warnings"])
    print("[PASS] 3. Edge cases (empty, invalid, nulls, bad values, duplicate IDs)")


def test_verification_agent_strips_hallucinations_and_blocks_key_leak():
    ds_id = "DS-MULTILEVEL-DEMO"
    captured_prompt = []

    def fake_gemini(system, history, message, max_output_tokens=1100):
        captured_prompt.append(system + "\n" + message)
        return json.dumps({
            "incident_title": "CPU saturation on shop-api",
            "primary_root_cause": "CPU saturation on the application server driving latency and 5xx errors.",
            "contributing_factors": ["Request queue backlog"],
            "supporting_evidence": ["MET-01", "LOG-01", "LOG-99"],  # LOG-99 is hallucinated!
            "causal_sequence": ["10:04:12 CPU >95%", "10:05:02 queue backlog rising"],
            "alternative_hypotheses": ["Check hot request handler before scaling"],
            "confidence_level": "high",
            "confidence_score": 88,
            "confidence_reason": "CPU hits 96-99% while memory and RPS remain flat.",
            "missing_information": ["CPU profile flamegraph"],
            "recommended_investigation": ["Inspect hot processes and profile CPU."],
            "recommended_remediation": ["Optimize hot handler before horizontal scaling."],
            "verification_steps": ["Confirm CPU drops below 60% in staging."],
            "is_uncertain": False,
        })

    with patch.dict(os.environ, {"GEMINI_API_KEY": "fake-unit-key-123456"}), patch.object(gemini_client, "generate_reply", side_effect=fake_gemini):
        run = dataset_engine.run_case(ds_id, "L1-01", owner="qa")

    # Verify hidden answer key NEVER appeared in Gemini's prompt!
    assert "expected_diagnosis" not in captured_prompt[0]
    assert "evaluator_checks" not in captured_prompt[0]
    assert "Avoid claiming memory exhaustion" not in captured_prompt[0]

    ver = run["agents"]["validator"]
    assert "LOG-99" in ver["hallucinated_ids"]
    assert "LOG-99" not in run["diagnosis"]["supporting_evidence"]
    assert "MET-01" in run["diagnosis"]["supporting_evidence"]
    assert run["diagnosis"]["confidence_score"] < 88  # penalized for hallucination
    assert run["evaluation"]["total_score"] >= 80
    print(f"[PASS] 4. Blind prompt isolation + Verification Agent hallucination guard (L1-01 score={run['evaluation']['total_score']}/100)")


def test_all_15_cases_fallback_and_report():
    ds_id = "DS-MULTILEVEL-DEMO"
    os.environ["GEMINI_API_KEY"] = ""
    detail = dataset_engine.get_dataset_detail(ds_id)
    for c in detail["cases"]:
        run = dataset_engine.run_case(ds_id, c["case_id"], owner="qa")
        assert run["sha256"] and len(run["sha256"]) == 64
        assert run["evaluation"]["total_score"] >= 0
        assert len(run["anomalies"]) >= 1, f"Expected real anomaly detection on {c['case_id']}"

    agg = dataset_engine.get_dataset_results(ds_id)
    assert agg["evaluated_cases"] == 15 and agg["overall_avg_score"] is not None
    md = dataset_engine.build_markdown_eval_report(agg)
    assert "L1-01" in md and "L5-03" in md
    print(f"[PASS] 5. All 15 cases executed independently (fallback avg={agg['overall_avg_score']}/100, anomalies detected on 15/15)")


if __name__ == "__main__":
    test_bundled_dataset_ingestion_and_isolation()
    test_pearson_never_fakes_zero()
    test_edge_cases_and_null_handling()
    test_verification_agent_strips_hallucinations_and_blocks_key_leak()
    test_all_15_cases_fallback_and_report()
    print("\nALL MULTI-LEVEL EVALUATION ENGINE TESTS PASSED.")
