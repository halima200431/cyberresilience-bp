# RESILIX_AI — Proactive V8 candidate

This is an experimental, offline, two-branch benchmark, not a production SOC or a forecast. V7 is unchanged. The audit found no direct equivalence for any of its 12 base features; this package deliberately does not pool different sensors, impute absent sensors with zero, or fuse unvalidated scores.

## Run on Windows

Place the ZIP in `D:\RESILIX_AI\` and run:

```powershell
$ErrorActionPreference='Stop'; Expand-Archive -LiteralPath 'D:\RESILIX_AI\RESILIX_AI_Proactive_V8.zip' -DestinationPath 'D:\RESILIX_AI\proactive_ait_v8' -Force; powershell.exe -NoProfile -ExecutionPolicy Bypass -File 'D:\RESILIX_AI\proactive_ait_v8\run_v8.ps1'
```

Default inputs (already downloaded in prior stages):
- `D:\RESILIX_AI\datasets\PROACTIVE` (eight Netflow ZIPs, AIT-Alerts/ait_ads.zip, labels.csv)
- `D:\RESILIX_AI\artifacts\proactive\20261211-220603-1b0274e9\results` (original V3 windows, quality, report, manifest; the V7 loader validates source hashes)
- `D:\RESILIX_AI\datasets\AIT_LDS_V1_1\AIT-LDS-v1_1.zip` (verified MD5 and SHA256 from the deep audit)

Override with `-DatasetRoot`, `-BaselineV3`, `-LDS`, `-OutputRoot` when necessary. `-Branch network` or `-Branch web` runs one branch alone for troubleshooting. No new dataset download or extraction is required. Reuses the V7 CPU Python environment if available; otherwise installs the pinned dependencies in `.venv-v8`. Python 3.11–3.13 64-bit recommended; several GB free RAM and disk are advised. The script is read-only for the source data. If a preprocessing gate fails it stops and packages the diagnostic report. If metrics fail it completes with `TARGETS_NOT_ALL_MET`; the results are evidence, not an error to suppress.

## Scientific protocol

**Network**: same 30-second active windows, same phase labels, same six development folds, train/calibration and historical Wheeler/Wilson test as V7. Source checks inherited from V7. Additional ratios, changes from past observations, active fractions, 30/60/300-second trailing summaries. Scenario/class weights; RF and boosting perform training-only in-sample hard-negative reweighting (top 2% of each training scenario's negative scores, ties included, weight doubled). LSTM uses a masked 300-second sequence, training-only scaling, scenario/class weighted BCE. All have fixed model settings, and eight candidate negative-tail thresholds selected only on development folds. This is threshold tuning, not a comprehensive hyperparameter search. No promise that metrics improve.

**WEB**: Cup, Spiral, Insect development folds; final training Cup and Spiral, calibration Insect, reserved test Onion. Uses only native Suricata HTTP event count, client/path cardinalities, request methods, destination/port cardinalities, response status counts and missing-status count; no raw URL, IP, signature or attack label as model input. HTTP URL coverage and IDS signature coverage must each reach 95%, source fields are checked. Alert-only observed windows are also included, with zero observed HTTP requests; an absent sensor is not a zero. No claim of continuous sensor uptime. Native IDS signature/category regex is a fixed rule baseline, not a real Splunk search. Delayed flow records are excluded from the fast model. Apache access logs are read solely for retrospective labels/phase chronology (request timestamps are not emission times). Both annotation columns are scanned separately. Target is a 10-second active window containing a `nikto` annotation in EVE non-flow or Apache access events and whose decision precedes the first observed `upload` timestamp (from HTTP or Apache); other windows are outside target, not verified benign. Boundary windows after upload are excluded. These are annotation proxies, not exact verified attack start/end; earlier unrelated phases are not interpreted as absent. First label column is primary, second is sensitivity evaluation. No threshold tuning on Onion. The audit already examined its aggregate labels, and its attack template is shared with the other environments: reserved environment, not an unseen attack family. This target differs from the broader V7 reconnaissance target and its window length, so cross-branch metric rankings are invalid.

**Timing**: only current and previous closed observation slots are used. Windows use retrospective event timestamps, not measured ingestion latency. The V7 Tstat and Wazuh time proxies are inherited; no claim of true causal availability at a real SOC. Timing comparison uses matched detected scenarios and reports all misses; the gate requires all pairs, not just easy matched events. The margin for the network is before the subsequent annotated webshell, and the WEB margin is before first observed upload. These are intervention opportunities, not evidence of attack prevention. RTO and response times need a new lab experiment.

**Selection**: coverage first, then all objectives, workload, number of gates met, F1, recall, lower workload. Model and alpha frozen before scoring reserved test. Development CV is used for model selection and hence optimistic, not independent. Thresholds use the strict `score > cut` rule, no rounding tricks. Scores are not calibrated probabilities. All final methods are reported for comparison; do not reselect using test metrics. The 60% precision, 90% recall, 72% F1, <=0.5 outside-target priorities per active negative hour, 100% coverage, >=30% paired MTTD reduction are proposed project targets, not standards. The review gate does not claim clinical or real-world security safety. WATCH uses a more permissive negative-tail threshold (alpha=.02) only where lower than REVIEW; both levels can coincide. WATCH+REVIEW test metrics are reported separately. NO_PRIORITY does not mean a verified benign event. No automatic blocking or PCA activation.

## Results

`D:\RESILIX_AI\artifacts\proactive_v8\<run>\V8_Results.zip`:
- `report.json`: overall experimental decision, versions, limitations and checks.
- `network/` and `web/`: selection, all CV candidates/folds, selected CV metrics, final test metrics/alternative labels, paired times, score rows, model files, reload verification, Splunk HEC-style JSONL for review/watch.
- `network/V7_V8_comparison.csv`: V7 Windows reference from user-supplied V7_Results.zip; test keys, end timestamps, target and attack flags verified exactly before comparing; development reference from archived V7 CV. The old reference is not a fresh independent test. `network/V7_reference_recomputed.json` contains the recomputed historical baseline.
- `web_quality.json` / `network_quality.json`: quality and traceability.

## Batch inference

`score_v8.py --models <branch/models> --method boosting --input <windows.csv> --out <new.jsonl>` (choose the frozen winner for that branch). Exact CSV columns: `scenario,start,end` + `proactive.FEATURES` for network or `v8_data.WEB_BASE` for WEB. Start/end are aligned integer Unix seconds; rows strictly ascending in each scenario, same sensor scope; no labels or extra columns accepted. A missing row is a missing observed time slot, not zero-filled sensor data. Provide prior five minutes of windows to reconstruct history. This is a batch interface for preaggregated windows, not an online raw-log collector. Only load trusted models from this package's own output; joblib is not safe for untrusted files. HEC JSONL can be replayed into a dedicated test index; no automatic transmission is implemented.

## Verification in the delivered archive

70 automated unit tests (including inherited V7 tests) and two complete synthetic smoke runs with RF, LSTM, boosting, threshold selection, reloading, output CSV/JSONL and unlabeled batch scoring. Synthetic success does not demonstrate the real metrics. `smoke.py` reruns the synthetic pipeline. The 3.4 GB LDS archive is not available in the packaging environment; the full WEB run must be performed on the user's machine. No model weights from synthetic fixtures are included. Any real network evidence supplied separately is explicitly identified. Live Splunk integration, joint sensor validation and independent attack experiments remain future work.
