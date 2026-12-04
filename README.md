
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
