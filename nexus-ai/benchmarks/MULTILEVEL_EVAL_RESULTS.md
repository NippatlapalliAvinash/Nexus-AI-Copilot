# NEXUS AI Evaluation Report — Nexus AI - Multi-Level Diagnostic Evaluation Demo

- **Dataset ID:** `DS-MULTILEVEL-DEMO` (v1.0)
- **Levels detected:** 5 | **Cases evaluated:** 15 / 15
- **Overall Average Score:** 93.4 / 100
- **Outcomes:** {'correct': 15, 'uncertain': 0, 'incorrect': 0}
- **Diagnostic Sources:** Gemini=15, Local fallback=0
- **Average Execution Time:** 7718.0 ms

## Level-Wise Scores

| Level | Name | Evaluated | Avg Score |
|---|---|---|---|
| L1 | Basic - Single-signal anomaly | 3/3 | 98.3 |
| L2 | Intermediate - Multi-signal correlation | 3/3 | 94.3 |
| L3 | Advanced - Timeline and dependency analysis | 3/3 | 95.7 |
| L4 | Expert - Ambiguous and misleading evidence | 3/3 | 89.3 |
| L5 | Master - Multi-incident reasoning and uncertainty | 3/3 | 89.3 |

## Individual Test Case Results

| Case | System | Score | Rating | Outcome | Source | Conf. | Anom. | Corr. | Primary Diagnosis |
|---|---|---|---|---|---|---|---|---|---|
| L1-01 | shop-api | 95/100 | Excellent | correct | gemini | 90% | 2 | 3 | Severe CPU saturation on worker-3 of the shop-api service leading to request queue backlogs and elevated HTTP  |
| L1-02 | media-worker | 100/100 | Excellent | correct | gemini | 95% | 2 | 3 | Disk exhaustion (reaching 99% usage) leading to ENOSPC write errors and failed upload jobs. |
| L1-03 | orders-api | 100/100 | Excellent | correct | gemini | 95% | 3 | 3 | Database connection pool capacity maxed out at 20 connections, leading to connection acquisition timeouts and  |
| L2-01 | catalog-service | 100/100 | Excellent | correct | gemini | 95% | 4 | 3 | Cache cluster connection failure initiating a cache hit ratio collapse and forcing direct database queries. |
| L2-02 | notification-pipeline | 88/100 | Good | correct | gemini | 95% | 3 | 4 | Consumer processing degradation leading to decreased consumer throughput while producer ingestion rate remaine |
| L2-03 | payment-gateway | 95/100 | Excellent | correct | gemini | 90% | 4 | 4 | Transient network packet loss and elevated network round-trip time (RTT) affecting the payment-gateway service |
| L3-01 | profile-service | 97/100 | Excellent | correct | gemini | 95% | 2 | 2 | The deployment of profile-service version 2.8.4 introduced a memory leak causing continuous heap allocation gr |
| L3-02 | customer-portal | 97/100 | Excellent | correct | gemini | 95% | 3 | 3 | An auth-service database query timeout caused authentication latency and a spike in 5xx errors, which cascaded |
| L3-03 | billing-platform | 93/100 | Excellent | correct | gemini | 90% | 4 | 3 | The nightly scheduled batch job (nightly_invoice_rebuild) initiated at 01:05 UTC, causing heavy database load, |
| L4-01 | search-api | 86/100 | Good | correct | gemini | 90% | 2 | 5 | Database query performance degradation (db_query_p95_ms spiking to 450 ms) driving up backend P95 latency whil |
| L4-02 | checkout-global | 83/100 | Good | correct | gemini | 75% | 2 | 6 | Transient regional performance degradation and error spike isolated to the EU checkout backend service |
| L4-03 | inventory-api | 99/100 | Excellent | correct | gemini | 95% | 4 | 4 | Aggressive client or upstream retry mechanisms multiplying backend request attempts following an initial spike |
| L5-01 | checkout-platform | 89/100 | Good | correct | gemini | 90% | 5 | 4 | Cache hit ratio degradation initiating an influx of read queries onto the primary database, leading to databas |
| L5-02 | analytics-ingestion | 94/100 | Excellent | correct | gemini | 90% | 3 | 5 | Transient object storage latency spike (object_storage_put_p95_ms reaching 900ms) initiating downstream consum |
| L5-03 | admin-control-plane | 85/100 | Good | correct | gemini | 75% | 1 | 0 | Execution of service identity svc-auto-maint-07 performing unexpected configuration and privileged changes und |

*Note: Expected diagnoses and evaluator checks were strictly isolated from all five agents and Gemini during blind execution.*
