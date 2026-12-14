# Audit des observations natives RESILIX BANK

Ce complément indépendant réutilise `flow_schema`, `flow_event`, `alert_event` et `Bucket` du modèle V8.1 présent dans main. Il ne modifie pas le modèle, les capteurs, leurs configurations ou les services existants. Il lit les fichiers locaux Tstat et un export Wazuh/AMiner. Il ne publie aucune alerte, n'atteste aucune couverture et ne produit aucun score.

Depuis la racine du dépôt dans PowerShell (après extraction du ZIP) :

```powershell
$py = 'D:\RESILIX_AI\cyberresilience-bp\.venv\Scripts\python.exe'
& $py .\demo_lab\sensors\setup.py export
$runtime = "$PWD\demo_lab\sensors\runtime"
$export = Get-ChildItem "$runtime\exports" -Directory | Sort-Object Name -Descending | Select-Object -First 1
$out = "$runtime\audit-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
& $py .\ai\proactive_v81\audit_native_bank.py --runtime $runtime --export $export.FullName --out $out
Get-Content "$out\report.json"
```

L'audit dénombre les lignes valides et les problèmes de qualité. Les doublons exacts de même source sont signalés et exclus. Les alertes Wazuh sans horodatage original sont signalées et exclues. Les événements AMiner dont `TrainingMode` n'est pas explicitement false sont exclus. Les alertes techniques de troncature Suricata sont signalées mais conservées pour respecter la définition originale des caractéristiques. Les fichiers Tstat vides sont signalés, pas interprétés comme des mesures fiables de zéro trafic. Les sorties sont des observations partielles sur plusieurs exécutions possibles, pas un test indépendant. Un export peut être incomplet ; ne pas présenter `partial_windows.csv` comme des fenêtres certifiées. Aucun score ni déclenchement SOAR.

Avant de sceller des fenêtres, vérifier les pertes et troncatures, les horodatages, les délais de clôture des flux et la disponibilité continue des sources. AMiner doit être en mode détection avec une référence légitime documentée. Ne pas utiliser les événements historiques d'apprentissage comme anomalies. Ne pas publier les fichiers runtime ou les exports bruts sur GitHub.

Tests locaux (fixtures, pas Docker) :

```powershell
Push-Location .\ai\proactive_v81
try { & $py -m unittest discover -s tests -p test_audit_native_bank.py -v } finally { Pop-Location }
```
