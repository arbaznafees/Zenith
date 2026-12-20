# Metrics (`/metrics`)

The Zenith gateway exposes Prometheus text exposition metrics at `GET /metrics`.

## Exposed Counters

- `zenith_decisions_total{decision,mode}`: Policy engine decisions (`ALLOW`, `BLOCK`, `REQUIRE_APPROVAL`) by mode (`enforce`, `monitor`).
- `zenith_rule_hits_total{rule_id}`: Hits by bounded rule ID (built-in shields and policy-registered rule IDs; unknown values map to `other`).
- `zenith_privacy_entities_total{entity_type,action}`: Privacy detections by entity type and action.
- `zenith_gateway_requests_total{status}`: Gateway HTTP responses by status code.

All labels are bounded and escaped per the Prometheus text format. Tool names, arguments, raw PII, and token values are never included in `/metrics`.

## Authentication

When `GatewayConfig.api_keys` is configured, `GET /metrics` requires the same `Authorization: Bearer <key>` header as `/v1/chat/completions` and returns `401` otherwise. When `api_keys` is empty, `zenith gateway` binds to `127.0.0.1` by default and logs a warning at startup.

## Sample Prometheus Scrape Config (untested against live Prometheus)

```yaml
scrape_configs:
  - job_name: "zenith-gateway"
    scrape_interval: 15s
    metrics_path: "/metrics"
    authorization:
      type: Bearer
      credentials: "REPLACE_WITH_GATEWAY_API_KEY"
    static_configs:
      - targets: ["127.0.0.1:8787"]
```
