# Backend FastAPI — RESILIXAI-69

Simulation only. Reuses the locally trusted `models/random_forest.joblib` from Sprint 1; no retraining, no real response actions. Requires the existing service catalog `grc/services.csv` (column `service_id`). The server fails startup if the model, catalog or token is missing. SQLite defaults to `data/resilix.sqlite3` (override `API_DB_PATH`); only the backend writes it. The shared service token is not a human identity or role system. Bind to localhost; do not expose externally without TLS and appropriate authorization.

## Start (PowerShell, from repository root)

```powershell
python -m pip install -r requirements.txt
$env:API_TOKEN = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
$env:SIMULATION_MODE = 'true'
python -m uvicorn api.main:app --host 127.0.0.1 --port 8000
```

`http://127.0.0.1:8000/docs` shows Swagger. Use Authorize with the token from the same shell (do not commit or share it). `/health` is public. Other implemented endpoints require `Authorization: Bearer <token>`. OPA and incident workflows remain outside this story.

| Method / route | Behaviour |
|---|---|
| GET /health | 200 `{"status":"ok"}` if initialized and SQLite reachable |
| POST /api/v1/detections | 201 new detection; 200 identical replay |
| GET /api/v1/alerts | 200 array of qualified alerts |
| GET /api/v1/alerts/{alert_id} | 200 stored alert; 404 absent |
| POST /api/v1/alerts | 201 new independently qualified SOC alert; 200 identical replay |

## Request and response

Detection request: `schema_version="1.0"`, `event_id`, `service_id`, `severity`, `attack_type`, `attack_type_source`, UTC `timestamp` ending in Z, `simulation=true`, `features` containing exactly the 78 numeric finite named features listed in `api/features.json`. No Label column. Ordering of JSON keys is irrelevant: the service reorders columns to `feature_names_in_` and checks the fitted model on startup. Preserve both `Fwd Header Length` and `Fwd Header Length.1`. Use preprocessed values as in E0; no raw packet parsing here.

Output follows `detection.schema.json`: class `BENIGN` or `ATTACK`, score from `predict_proba` class 1, detection ID, model version and context. Only ATTACK generates an alert using severity and type explicitly supplied by SOC/simulation context, not inferred from the model score. Use `UNKNOWN` / `unknown` when no type is known. BENIGN persists with `alert=null`. The alert exactly follows the unchanged `alert.schema.json`. Scores are not calibrated probabilities, and E0 has not demonstrated generalization. No automatic escalation or SHAP reference is invented.

Duplicate `event_id` with the same validated detection returns original result; changed request gives 409. One consolidated alert per event, unique alert IDs; exact replay returns 200, changed alert gives 409. A separate SOC alert may qualify a previous benign result; a pre-existing external alert prevents creating a new RF detection under the same event_id. Detection and associated alert are committed in one SQLite transaction. Request features are retained locally for replay comparison. Do not use production data. No automatic deletion/retention policy is implemented.

Errors follow `error.schema.json`: 400 malformed JSON, 401 invalid/missing token, 404 service/reference not found, 409 conflicts, 422 invalid fields, 500 internal failure, 503 storage unavailable. No raw inputs or tracebacks in client error messages.

## Verification

```powershell
python -m pytest tests/test_backend.py -v
python -m pytest -q
```

Automated tests use a temporary SQLite DB and small fitted test model; the optional local E0 test uses actual Sprint 1 model and test.csv when present, verifies both classes and compares score to direct inference. A synthetic test is not proof of E0 performance. The runtime `/openapi.json` documents implemented routes; `docs/contracts/openapi.json` additionally retains design-only routes. The new detection request/result contracts complement US-09 and are subject to team review.
