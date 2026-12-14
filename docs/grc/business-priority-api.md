# Experimental business priority API (policy 0.1.0)

Separate, authenticated, read-only endpoints:

- `POST /api/v1/risks/prioritize`: same request as `/api/v1/risks/evaluate`.
- `POST /api/v1/grc/incidents/prioritize`: same request as `/api/v1/grc/incidents/evaluate`; requires stored qualified alert.

The server reuses the existing evaluation and sends its context, assessment and OPA decision to `/v1/data/resilix/priority/decision`. The response adds `business_priority` without changing the legacy evaluation, US-09 message, or dispatch workflow. Invalid or inconsistent priority results yield HTTP 502; unreachable OPA yields HTTP 503. Legacy endpoints remain usable if the priority policy is absent. No incident creation, dispatch, or real action occurs in these endpoints.

Start OPA with explicit files (requires the business priority experiment patch):

```powershell
opa run --server --addr 127.0.0.1:8181 grc/policies/classification.rego grc/policies/escalation.rego grc/policies/business_priority.rego
```

Run `python -m pytest tests/test_business_priority_api.py -v`; set `RESILIX_LIVE_OPA=true` and `OPA_URL=http://127.0.0.1:8181` for the live integration test. The policy thresholds are hypothetical and require team review. Priority does not change the existing escalation or approval requirements. n8n can consume the separate route after team agreement; existing workflows do not automatically use the priority. The versioned US-09 schema is unchanged.
