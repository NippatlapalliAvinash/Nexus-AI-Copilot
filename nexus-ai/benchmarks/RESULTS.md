# Benchmark Results

Author-written rules and scenarios — useful for regression checking, **not** an independent scientific evaluation or production accuracy claim.
Confidence scores are uncalibrated heuristic rule scores (capped at 80), not probabilities.

## Original 6 Scenarios

| Scenario | Data | Expected | Got | Score | State | Evidence used | ms | Result |
|---|---|---|---|---|---|---|---|---|
| DB pool exhaustion | bundled sample | Database connection pool exhaustion | Database connection pool exhaustion | 40 | SUPPORTED | 2/4 | 5.2 | correct |
| Frontend memory leak | bundled sample | Frontend memory leak | Frontend memory leak | 40 | HYPOTHESIS | 0/0 | 0.6 | correct |
| Server memory | bundled sample | Server out-of-memory pressure | Server out-of-memory pressure | 40 | HYPOTHESIS | 3/5 | 1.5 | correct |
| Dependency latency | SYNTHETIC | Slow external dependency | Slow external dependency | 40 | SUPPORTED | 1/1 | 0.6 | correct |
| Slow query | SYNTHETIC | Slow or lock-blocked queries | Slow or lock-blocked queries | 40 | SUPPORTED | 1/1 | 0.6 | correct |
| Healthy control | SYNTHETIC | none | no diagnosis | - | - | 0/0 | 0.1 | correct rejection |

- TP=5, FP=0, FN(inconclusive)=0, TN=1 | Precision=1.00, Recall=1.00, F1=1.00, Inconclusive=0%, Avg=1.42 ms

## Expanded 12-Case Stress & False-Positive Suite (Synthetic)

| Scenario | Data | Expected | Got | Score | State | Evidence used | ms | Result |
|---|---|---|---|---|---|---|---|---|
| Traffic surge | SYNTHETIC | Traffic surge | Traffic surge | 40 | SUPPORTED | 1/1 | 0.7 | correct |
| Frontend leak w/ logs | SYNTHETIC | Frontend memory leak | Frontend memory leak | 40 | SUPPORTED | 1/1 | 0.7 | correct |
| Server OOM w/ ramp | SYNTHETIC | Server out-of-memory pressure | Server out-of-memory pressure | 40 | SUPPORTED | 1/1 | 0.3 | correct |
| Healthy noisy jitter | SYNTHETIC | none | no diagnosis | - | - | 0/0 | 0.1 | correct rejection |
| Negated pool log | SYNTHETIC | none | no diagnosis | 0 | HYPOTHESIS | 1/1 | 0.4 | correct rejection |
| Irrelevant logs only | SYNTHETIC | none | no diagnosis | 20 | HYPOTHESIS | 0/2 | 0.5 | correct rejection |
| Conflicting ERROR tie | SYNTHETIC | none | no diagnosis | 40 | HYPOTHESIS | 1/2 | 0.8 | correct rejection |
| Single-metric spike no logs | SYNTHETIC | none | no diagnosis | 20 | HYPOTHESIS | 0/0 | 0.2 | correct rejection |
| Slow query deadlock | SYNTHETIC | Slow or lock-blocked queries | Slow or lock-blocked queries | 40 | SUPPORTED | 1/1 | 0.3 | correct |
| Third-party API timeout | SYNTHETIC | Slow external dependency | Slow external dependency | 40 | SUPPORTED | 1/1 | 0.6 | correct |
| Too many connections | SYNTHETIC | Database connection pool exhaustion | Database connection pool exhaustion | 40 | SUPPORTED | 1/1 | 0.6 | correct |
| Frontend vs server trap | SYNTHETIC | Frontend memory leak | Frontend memory leak | 40 | HYPOTHESIS | 0/0 | 0.3 | correct |

- TP=7, FP=0, FN(inconclusive)=0, TN=5 | Precision=1.00, Recall=1.00, F1=1.00, Inconclusive=0%, Avg=0.46 ms

## Limitations
- Small synthetic + 3 bundled sample files only; real production telemetry has richer noise, clock skew, and multi-tenant services.
- `frontend-memory-leak.csv` contains metrics only (zero logs); it is diagnosed honestly as `HYPOTHESIS`, never `SUPPORTED`.
- Ambiguous cases (e.g., two tied `ERROR`-level causes, single-metric spikes with no logs, negated logs) are intentionally rejected as `insufficient_evidence`.
