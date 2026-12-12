# RESILIXAI-146 — Rejeu AIT historique

Réutilise les archives AIT-Netflow V2 et AIT-Alerts de Wheeler et Wilson, déjà utilisées dans les expériences. Vérifie les empreintes des quatre fichiers contre le manifeste V8.1. Reconstruit les fenêtres de 30 s (temps des observations, pas des arrivées réelles), puis calcule les scores sur tout l'historique avec le modèle gelé vérifié par InferenceV81. Le code batch v81.matrix / v81.decisions est causal, sans entraînement. Les annotations servent uniquement à l'évaluation. Règle de comparaison hors ligne : scan_alerts > 0 OU web_alerts > 0. Les décisions et les clés sont comparées à evidence/test_scored.csv; les écarts de scores sont rapportés séparément. Une divergence des décisions bloque la publication. Les fichiers sources ne sont pas copiés dans Git.

## Windows (depuis la racine du repository)

```powershell
$py = 'D:\RESILIX_AI\proactive_ait_v7\.venv-v7\Scripts\python.exe'
$root = 'D:\RESILIX_AI\datasets\PROACTIVE'
$run = 'replay146-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [guid]::NewGuid().ToString('N').Substring(0,8)
$out = Join-Path $PWD "docs\evidence\sprint3\$run"
python -m unittest discover -s tests -p 'test_publish*.py' -v
if ($LASTEXITCODE -ne 0) { throw 'Publisher tests failed' }
& $py .\ai\proactive_v81\replay_146.py --root $root --out $out
if ($LASTEXITCODE -ne 0) { throw 'Replay failed' }
python .\splunk\publish_replay_146.py --directory $out --run-id $run
if ($LASTEXITCODE -ne 0) { throw 'Delivery unconfirmed. Inspect receipts before retrying.' }
```

Le transport HEC existant a été factorisé pour accepter des lots de 200 objets JSON concaténés. Le chemin unitaire du ticket 141 conserve son interface; les tests de régression sont inclus dans le dépôt précédent. Le token et la vérification TLS restent inchangés. La publication est exclusivement simulation/test_only, pas d'appel FastAPI ni d'incident. Le reçu est exclusif, aucune relance automatique. Après un envoi partiel, vérifier les événements et utiliser un nouveau run isolé si nécessaire; ne pas relancer aveuglément le même run. Les réponses HEC ne prouvent pas l'indexation. Les timestamps originaux datent de 2022; si absents, contrôler la politique de rétention et les bornes temporelles de l'index local sans modifier les données ni la configuration partagée sans accord.

Réimporter le XML du dashboard existant (UTF-8 explicite). Choisir Tout le temps, le run replay146, tous les scénarios. Exécuter 15_v81_replay_validation.spl en remplaçant REPLACE_RUN_ID. Vérifier les comptes, les IDs, les temps et les 2 événements de métriques. Les mesures temporelles utilisent le run complet (filtre scénario pris en compte), même si la période du dashboard est réduite. Le run synthétique ne produit pas de métriques de délais.

## Limites
TTD = fin de la première fenêtre cible prioritaire - début annoté de la reconnaissance. MTTD apparié sur les scénarios détectés par les deux méthodes. Gain = TTD référence - TTD IA. Lead Time = début annoté du webshell ultérieur - première décision IA ; ce n'est pas le délai avant une interruption bancaire observée. Pas de mesure d'ingestion, de prévention, de RTO ni de validation indépendante. Le rapport conserve les exclusions et les faux positifs au sens de la cible temporelle, qui ne sont pas tous du trafic bénin. Ne pas présenter les résultats de Wheeler/Wilson comme test inédit.
