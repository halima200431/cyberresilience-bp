# RESILIX AI · Sunset Studio

Depuis PowerShell, exécuter chaque commande séparément selon le besoin.

```powershell
Set-Location D:\RESILIX_AI\cyberresilience-integration128
pwsh -NoProfile -File scripts/recette.ps1 -Action Demarrer
pwsh -NoProfile -File scripts/recette.ps1 -Action Verifier
```

[Studio local](http://127.0.0.1:5173) · [Guide, captures et limites](INTEGRATION_REPORT.md) · [Performances](PERFORMANCE_REPORT.md)

Les consoles de collecte demandent les accès Splunk locaux. Le Studio utilise les comptes de revue configurés. Le lanceur conserve Streamlit sur 8518. Après modification du frontend, compiler avec `npm.cmd --prefix frontend run build`. Pour arrêter les processus gérés puis les conteneurs RESILIX sans supprimer les volumes, utiliser la commande suivante.

```powershell
pwsh -NoProfile -File scripts/recette.ps1 -Action Arreter
```


## MLflow - Experiment Tracking

MLflow 3.18.0 is used to track machine learning experiments locally.

### Installation

    python -m pip install -r requirements.txt

### Start the MLflow server

    mlflow server --backend-store-uri sqlite:///mlflow.db --host 127.0.0.1 --port 5000

### Access the interface

Open http://127.0.0.1:5000 in a web browser.

Local MLflow databases and artifacts are excluded from Git.
The tracking server is restricted to localhost.


### Track existing E0 experiments

Keep the MLflow server running and open a second terminal.

    python ml/mlflow_tracking.py

Experiment: CyberResilience-BP-E0

Runs:
- Baseline_Rules_E0
- Random_Forest_E0

The script reuses existing predictions and the trained
Random Forest model without retraining.

It verifies prediction consistency and logs evaluation
metrics, model parameters, confusion matrices, model
artifacts and SHA-256 fingerprints of the datasets.

E0 uses the existing stratified random split.
Its results do not establish real-world generalization.

Each execution creates two new runs.

## SHAP - Random Forest Explainability

### Installation

    python -m pip install -r requirements.txt

### Run the explainability module

    python ml/explain.py

Prerequisites:
- models/random_forest.joblib
- data/processed/test.csv

The existing Random Forest model is reused without retraining.

### Methodology

- SHAP TreeExplainer with tree_path_dependent perturbation.
- Binary attack classification: class 1.
- Stratified sample of 100 test flows.
- Random state: 42.
- Additivity verification against predict_proba.
- Model and dataset fingerprints using SHA-256.

### Generated evidence

Available in docs/evidence/shap/:

- 01_shap_global_importance.png
- 02_shap_beeswarm.png
- 03_shap_true_positive.png
- 04_shap_false_negative.png
- 05_shap_true_negative.png
- shap_summary.json

### Results

The most influential individual feature is Fwd Packet Length Max,
followed by Destination Port and Total Length of Fwd Packets.

Three local cases are explained:
- True positive: attack score 1.000000.
- False negative: attack score 0.369044.
- True negative: attack score 0.000000.

### Limitations

SHAP explains model predictions, not causal relationships.
Correlated features may influence feature attribution.
Global results are limited to the selected sample.
Model probabilities are not necessarily calibrated.
E0 results do not establish real-world generalization.

### Tests

    python -m pytest tests/test_explain.py -v

## RESILIX AI - Integration Contracts

The shared integration contracts are available in docs/contracts/.

### Contract files

- alert.schema.json: SOC alert contract.
- incident.schema.json: existing SOAR incident contract.
- opa-input.schema.json: OPA input contract.
- opa-decision.schema.json: OPA decision contract.
- error.schema.json: standardized error responses.
- openapi.json: proposed backend HTTP interfaces.
- integration-contract.md: integration documentation.
- examples/golden-path.json: shared simulated test scenario.

### Configuration

Use .env.example as a configuration template.
Real credentials must remain outside Git.

### Contract validation

    python -m pytest tests/test_integration_contracts.py -v

### OPA policy validation

Tested with OPA 1.23.0 and Rego v1.

    opa check --strict grc/policies/classification.rego grc/policies/escalation.rego

    opa test grc/policies/classification.rego grc/policies/escalation.rego grc/policies/incident_test.rego -v

OPA must be available in PATH.

Load the Rego files explicitly to avoid merging
independent JSON input examples as shared OPA data.

### Full regression tests

    python -m pytest -q

Validation results:
- 56 integration contract tests passed.
- 128 Python tests passed.
- 27 subtests passed.
- 13 Rego policy tests passed.
- No skipped or failed tests.

### Shared scenario

The simulated DDoS scenario uses:
- Event: EVT-001.
- Alert: ALT-001.
- Incident: INC-001.
- Risk: RISK-001.
- Service: SVC-PORTAL-DEMO.

Risk and service identifiers were checked against
the existing GRC risk register and service catalog.

### Safety and limitations

All scenarios are simulated.
No real banking infrastructure action is permitted.
Human approval is mandatory for crisis recommendations.

The API and webhook contracts define target interfaces.
Complete runtime implementation is outside this story.

Collective contract approval is required before final acceptance.

## Dataset CICIDS2017

Les datasets communs du projet sont disponibles ici :

[Telecharger les datasets CICIDS2017](https://github.com/halima200431/cyberresilience-bp/releases/tag/cicids2017-data-v1)

Fichiers disponibles :
- Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv (sans timestamps).
- Monday-WorkingHours.pcap_ISCX.csv (avec timestamps).

Extraire les fichiers dans data/raw/.

Source officielle :
https://www.unb.ca/cic/datasets/ids-2017.html



## Backend FastAPI — Random Forest E0

See [backend setup and endpoints](docs/backend-api.md). The local model and SQLite database remain excluded from Git.
