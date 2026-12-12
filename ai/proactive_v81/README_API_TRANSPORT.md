# RESILIXAI-142 / 147 — V8.1 replay transport

Additive client only. Requires RESILIXAI-145 (commit 79c1345), existing RF startup artifact, `httpx`, `python-dotenv`, and API_TOKEN. No model retraining, HEC publishing, changes to backend source, or automatic qualification. Use an isolated local backend on port 8010 (Splunk uses 8000), with a separate SQLite path and existing trusted RF artifact. Keep simulation enabled. Do not expose HTTP bearer tokens outside loopback; no proxies or redirects. Do not print tokens.

The historical HEC publisher sets test_only=true. Regenerate the adapter output with `--test-only` and the same run ID (new filename, no overwrite). The original output without that flag is not appropriate for this replay. The API client validates all records before transport and rejects a different run, duplicate input IDs or non-test data.

From repository root:

```
python -m pytest tests/test_publish_api_v81.py tests/test_surveillance_v81.py -q
python -m ai.proactive_v81.publish_api_v81 publish --input PATH/surveillance_test_only.jsonl --run-id ORIGINAL_RUN --out NEW_EVIDENCE_DIR --base-url http://127.0.0.1:8010
```

One POST per window. 201 created, 200 identical duplicate, 409 conflicting payload. After sending all rows, resend every priority and the first/last window once (deduplicated selection). Verify unchanged ingestion timestamps and exact payloads via paginated GET, priority filter, and unchanged qualified alerts. Run against a dedicated DB with no concurrent writers. No automatic retries: inspect receipt and report before explicitly re-running with same input, run and DB, but new evidence directory. A pending or unconfirmed receipt does not establish failure to persist. Re-running identical data is idempotent on this backend. Never resend changed payloads under same IDs.

Export all rows (without deduplication or truncation) of splunk/searches/16_v81_api_ids.spl after substituting the run ID as CSV. Compare with `python -m ai.proactive_v81.publish_api_v81 compare --api-csv NEW_EVIDENCE_DIR/api_score_ids.csv --splunk-csv PATH/export.csv`. This checks exact IDs and multiplicity, not just counts. No HEC calls from the client. Unit/integration tests patch the HEC functions and assert zero calls with SPLUNK_ENABLED=true. For actual Splunk verify unchanged counts after API transmission. No claim of general exactly-once HEC delivery, live collection, or human review. The qualification bridge to GRC/SOAR is not implemented here and needs collective agreement.
