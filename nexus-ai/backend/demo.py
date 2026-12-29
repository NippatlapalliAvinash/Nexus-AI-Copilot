"""Sends SYNTHETIC database-latency telemetry to the running backend."""
import json, random, time, urllib.request
now, m = time.time(), []
for i in range(30):
    bad = i >= 22
    for name, base, high in (("db_latency_ms", 40, 900), ("db_pool_util", 45, 99), ("request_rate", 200, 200)):
        m.append({"service": "orders-api", "metric": name, "ts": now - 30 + i, "value": (high if bad else base) + random.random() * 4})
body = {"source": "synthetic-demo", "metrics": m,
        "logs": [{"service": "orders-api", "level": "ERROR", "ts": now - 6 + i, "msg": "Timeout acquiring connection from pool"} for i in range(3)],
        "traces": [{"service": "orders-api", "name": "db.pool.acquire", "duration_ms": 1800, "ts": now - 4}]}
req = urllib.request.Request("http://127.0.0.1:8000/api/v1/ingest", json.dumps(body).encode(), {"Content-Type": "application/json"})
print(urllib.request.urlopen(req).read().decode())
