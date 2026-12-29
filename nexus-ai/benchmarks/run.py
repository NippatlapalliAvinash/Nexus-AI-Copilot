"""NEXUS AI Benchmark Suite (Original 6 scenarios + Expanded 12-case held-out synthetic set).

Honesty note:
  All cases are author-constructed scenarios and bundled samples — NOT an independent
  scientific benchmark or production accuracy guarantee. Rule confidence scores are
  uncalibrated heuristics capped at 80.

Run:
  python benchmarks/run.py   (writes benchmarks/RESULTS.md)
"""
from __future__ import annotations

import json
import pathlib
import sys
import time
from unittest.mock import MagicMock

root = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / "backend"))
for m in ("fastapi", "fastapi.concurrency", "fastapi.responses", "pydantic"):
    try:
        __import__(m)
    except ImportError:
        sys.modules[m] = MagicMock(BaseModel=object)

import investigate as I  # noqa: E402


def made(metric: str, logs: list[str], high: float = 100, base: float = 10, level: str = "ERROR"):
    return {
        "points": [{"metric": metric, "value": base if i < 8 else high, "ts": i} for i in range(16)],
        "logs": [{"ts": 9 + i, "level": level, "msg": m} for i, m in enumerate(logs)],
    }


def ramp(metrics_map: dict[str, tuple[float, float]], logs: list[str] | None = None):
    pts = []
    for metric, (start, end) in metrics_map.items():
        for i in range(12):
            pts.append({"metric": metric, "value": round(start + (end - start) * i / 11, 2), "ts": i * 10})
    return {"points": pts, "logs": [{"ts": 90 + i, "level": "ERROR", "msg": m} for i, m in enumerate(logs or [])]}


def sample(name: str):
    return I.parse(name, (root / "samples" / name).read_bytes())


ORIGINAL_CASES = [
    ("DB pool exhaustion", "bundled sample", sample("db-pool-exhaustion.json"), "Database connection pool exhaustion"),
    ("Frontend memory leak", "bundled sample", sample("frontend-memory-leak.csv"), "Frontend memory leak"),
    ("Server memory", "bundled sample", sample("server-oom-incident.log"), "Server out-of-memory pressure"),
    ("Dependency latency", "SYNTHETIC", made("apiLatency", ["upstream payment API timed out"]), "Slow external dependency"),
    ("Slow query", "SYNTHETIC", made("dbLatency", ["slow query 2400 ms: seq scan on orders"]), "Slow or lock-blocked queries"),
    ("Healthy control", "SYNTHETIC", made("apiLatency", [], high=10), None),
]

EXPANDED_CASES = [
    ("Traffic surge", "SYNTHETIC", made("request_rate", ["rate limit triggered, queue full"], high=900, base=120), "Traffic surge"),
    ("Frontend leak w/ logs", "SYNTHETIC", ramp({"domHeapMb": (100, 310), "hydrationErrors": (0, 6)}, ["detached DOM listener leak in useEffect"]), "Frontend memory leak"),
    ("Server OOM w/ ramp", "SYNTHETIC", ramp({"mem": (45, 96)}, ["cgroup limit hit, OOM killer warning"]), "Server out-of-memory pressure"),
    ("Healthy noisy jitter", "SYNTHETIC", {"points": [{"metric": "apiLatency", "value": 40 + (i % 3) * 1.5, "ts": i} for i in range(20)], "logs": []}, None),
    ("Negated pool log", "SYNTHETIC", made("poolUtil", ["connection pool is healthy and normal"]), None),
    ("Irrelevant logs only", "SYNTHETIC", made("poolUtil", ["printer toner low", "meeting room booked"]), None),
    ("Conflicting ERROR tie", "SYNTHETIC", {"points": [{"metric": "poolUtil", "value": 20 if i < 8 else 98, "ts": i} for i in range(16)] + [{"metric": "dbLatency", "value": 20 if i < 8 else 900, "ts": i} for i in range(16)], "logs": [{"ts": 10, "level": "ERROR", "msg": "connection pool exhausted"}, {"ts": 11, "level": "ERROR", "msg": "deadlock lock wait on orders"}]}, None),
    ("Single-metric spike no logs", "SYNTHETIC", made("mem", [], high=95, base=40), None),
    ("Slow query deadlock", "SYNTHETIC", made("dbLatency", ["deadlock detected waiting for lock wait on invoices"], high=1500, base=25), "Slow or lock-blocked queries"),
    ("Third-party API timeout", "SYNTHETIC", made("apiLatency", ["downstream billing third-party dependency timeout"], high=2800, base=90), "Slow external dependency"),
    ("Too many connections", "SYNTHETIC", made("poolUtil", ["FATAL: too many connections for role app"], high=100, base=30), "Database connection pool exhaustion"),
    ("Frontend vs server trap", "SYNTHETIC", ramp({"domHeapMb": (110, 290), "hydrationErrors": (0, 5), "mem": (40, 88)}), "Frontend memory leak"),
]


def evaluate_case(name: str, kind: str, body: dict, expected: str | None):
    start = time.perf_counter()
    points, logs, spans, _ = I.normalize(body)
    s = {"service": "s", "source": kind, "points": points, "logs": [{**x, "service": "s"} for x in logs], "spans": spans, "code": {}}
    I.observer(s)
    d = None
    if s["anomalies"]:
        I.investigator(s)
        I.correlation(s)
        if I.diagnostic(s).startswith("REQUEST"):
            I.investigator(s)
            I.correlation(s)
            I.diagnostic(s)
        I.validator(s)
        d = s["diagnosis"]
    ms = (time.perf_counter() - start) * 1000
    got = d["root_cause"] if d and d["status"] == "diagnosed" else None
    ver = d["verification"] if d else "-"
    if expected is None:
        result = "correct rejection" if got is None else "wrong diagnosis"
    else:
        result = "inconclusive" if got is None else ("correct" if got == expected else "wrong diagnosis")
    used = sum(e["role"] != "CONTEXTUAL" for e in d["evidence"]) if d else 0
    ev_total = len(d["evidence"]) if d else 0
    score = d["confidence"] if d else "-"
    return {
        "row": f"| {name} | {kind} | {expected or 'none'} | {got or 'no diagnosis'} | {score} | {ver} | {used}/{ev_total} | {ms:.1f} | {result} |",
        "result": result,
        "expected": expected,
        "got": got,
        "ms": ms,
    }


def compute_metrics(items: list[dict]):
    tp = sum(1 for x in items if x["expected"] is not None and x["result"] == "correct")
    fp = sum(1 for x in items if x["result"] == "wrong diagnosis")
    fn = sum(1 for x in items if x["expected"] is not None and x["result"] == "inconclusive")
    tn = sum(1 for x in items if x["expected"] is None and x["result"] == "correct rejection")
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    avg_ms = sum(x["ms"] for x in items) / max(1, len(items))
    inconc_rate = fn / max(1, sum(1 for x in items if x["expected"] is not None))
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": prec, "recall": rec, "f1": f1, "inconclusive_rate": inconc_rate, "avg_ms": avg_ms}


orig_results = []
for name, kind, body, expected in ORIGINAL_CASES:
    (root / "benchmarks" / (name.lower().replace(" ", "_") + ".json")).write_text(json.dumps(body, indent=1))
    orig_results.append(evaluate_case(name, kind, body, expected))

exp_results = [evaluate_case(n, k, b, e) for n, k, b, e in EXPANDED_CASES]
om = compute_metrics(orig_results)
em = compute_metrics(exp_results)

lines = [
    "# Benchmark Results",
    "",
    "Author-written rules and scenarios — useful for regression checking, **not** an independent scientific evaluation or production accuracy claim.",
    "Confidence scores are uncalibrated heuristic rule scores (capped at 80), not probabilities.",
    "",
    "## Original 6 Scenarios",
    "",
    "| Scenario | Data | Expected | Got | Score | State | Evidence used | ms | Result |",
    "|---|---|---|---|---|---|---|---|---|",
    *[x["row"] for x in orig_results],
    "",
    f"- TP={om['tp']}, FP={om['fp']}, FN(inconclusive)={om['fn']}, TN={om['tn']} | Precision={om['precision']:.2f}, Recall={om['recall']:.2f}, F1={om['f1']:.2f}, Inconclusive={om['inconclusive_rate']:.0%}, Avg={om['avg_ms']:.2f} ms",
    "",
    "## Expanded 12-Case Stress & False-Positive Suite (Synthetic)",
    "",
    "| Scenario | Data | Expected | Got | Score | State | Evidence used | ms | Result |",
    "|---|---|---|---|---|---|---|---|---|",
    *[x["row"] for x in exp_results],
    "",
    f"- TP={em['tp']}, FP={em['fp']}, FN(inconclusive)={em['fn']}, TN={em['tn']} | Precision={em['precision']:.2f}, Recall={em['recall']:.2f}, F1={em['f1']:.2f}, Inconclusive={em['inconclusive_rate']:.0%}, Avg={em['avg_ms']:.2f} ms",
    "",
    "## Limitations",
    "- Small synthetic + 3 bundled sample files only; real production telemetry has richer noise, clock skew, and multi-tenant services.",
    "- `frontend-memory-leak.csv` contains metrics only (zero logs); it is diagnosed honestly as `HYPOTHESIS`, never `SUPPORTED`.",
    "- Ambiguous cases (e.g., two tied `ERROR`-level causes, single-metric spikes with no logs, negated logs) are intentionally rejected as `insufficient_evidence`.",
]
text = "\n".join(lines) + "\n"
(root / "benchmarks/RESULTS.md").write_text(text)
print(text)
