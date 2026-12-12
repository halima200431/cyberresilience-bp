# RESILIXAI-141 — publication diagnostique V8.1

Le transport HTTPS est adapté du connecteur Sprint 2 `api/services/splunk_service.py`, sans modifier ce dernier. Le format score utilise `source=resilix:proactive_v81`, `sourcetype=resilix:v81:score`, `time=window_end` (Unix UTC), l'index configuré et les mêmes paramètres TLS/token. Ce n'est pas une alerte métier. `test_only=true`, `simulation=true`, `action_mode=human_review`. Les recherches et workflows opérationnels doivent exclure ces scores. Le CLI n'autorise que le mode test. Aucun entraînement, aucun appel FastAPI/n8n.

Prérequis : ticket 144 installé, environnement V8.1 gelé, environnement principal avec python-dotenv, Splunk Docker et HEC actifs. Exécuter depuis la racine du dépôt.

```powershell
$py = 'D:\RESILIX_AI\proactive_ait_v7\.venv-v7\Scripts\python.exe'
$run = 'hec141-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [guid]::NewGuid().ToString('N').Substring(0,8)
$out = Join-Path $PWD "docs\evidence\sprint3\$run"
python -m unittest discover -s tests -p test_publish_v81.py -v
if ($LASTEXITCODE -ne 0) { throw 'Publisher tests failed' }
& $py .\ai\proactive_v81\make_hec_smoke_v81.py --out $out
if ($LASTEXITCODE -ne 0) { throw 'Inference failed' }
python .\splunk\publish_v81.py --input "$out\scores.jsonl" --receipt "$out\hec_receipt.jsonl" --run-id $run --test-only
if ($LASTEXITCODE -ne 0) { throw 'HEC delivery incomplete; inspect receipt and Splunk before any retry' }
```

Dans Splunk, utiliser `searches/13_v81_score_validation.spl` (Tout le temps), remplacer REPLACE_WITH_RUN_ID par le run ID. Attendu : 20 événements, 20 identifiants uniques, 20 horodatages concordants, 0 doublon. Les scores sont calculés par le vrai modèle sur des fenêtres synthétiques, pas une évaluation de performance. Les 11 tests de transport utilisent un HEC simulé. La réponse HTTP 200/code 0 seule ne prouve pas l'indexation. Pas de retry automatique après un échec; reçu local pending/unconfirmed à rapprocher des événements Splunk. Pas de garantie exactly-once; pas de validation backend ni collecte live. Ne jamais committer .env ou des tokens. Le reçu ne contient pas de secrets.
