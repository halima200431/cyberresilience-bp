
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
