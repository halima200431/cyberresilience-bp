# V8.1 — aperçu expérimental RESILIX BANK

Ce paquet ajoute uniquement un script, une page Streamlit multipage et des tests. Il requiert les ZIP Docker Sensors et Native Bank Audit déjà extraits. Il réutilise le modèle gelé et `InferenceV81` avec contrôle SHA256. Aucun réentraînement. Ne pas utiliser les scores pour qualifier une attaque ou déclencher SOAR.

## Windows PowerShell depuis la racine du worktree

```powershell
$pyV81 = "D:\RESILIX_AI\proactive_ait_v7\.venv-v7\Scripts\python.exe"
Push-Location .\ai\proactive_v81
try { & $pyV81 -m unittest discover -s tests -p test_preview_native_bank.py -v } finally { Pop-Location }
& $pyV81 .\ai\proactive_v81\preview_native_bank.py --allow-partial-preview --iterations 1
```

Le script exporte les journaux via `setup.py export`, les audite et écrit atomiquement `demo_lab/sensors/runtime/preview/latest.json`. L'option explicite autorise uniquement un aperçu conditionnel. Il sélectionne 15 minutes d'observations, ignore les 60 dernières secondes, conserve 300 s d'historique observé et ne crée pas de fenêtres absentes. Les zéros produits par l'audit ne prouvent pas l'absence d'événements. Les alertes techniques sont conservées pour respecter la définition originale. Les compteurs de qualité sont cumulatifs. Les erreurs bloquent l'aperçu et remplacent l'instantané par un statut BLOCKED. L'absence de fenêtre récente ne produit aucun score. Ne jamais lancer plusieurs collecteurs expérimentaux en parallèle.

Pour rafraîchir dix fois à une minute d'intervalle (export et inférence ajoutent leur durée à l'intervalle), dans le terminal du modèle :

```powershell
& $pyV81 .\ai\proactive_v81\preview_native_bank.py --allow-partial-preview --iterations 10 --interval 60
```

Arrêt Ctrl+C. Chaque cycle conserve un export et un audit dans runtime : surveiller l'espace disque, ne pas ajouter ces fichiers à Git. Ne pas supprimer les preuves existantes. Un audit antérieur peut être utilisé avec `--audit $out`, mais seules les observations récentes seront affichées.

Dans la plateforme Streamlit existante (app/main.py), rafraîchir le navigateur et sélectionner la page **V81 Banque** dans le menu multipage. Si la page n'apparaît pas, redémarrer uniquement Streamlit avec le même terminal et la même commande qu'avant. Cliquer sur Actualiser les observations pour relire l'instantané. Le flux historique FastAPI/HEC et le SOAR restent inchangés. Aucun envoi réseau de score expérimental.

## Limites

Tests du modèle et de la lecture/écriture sur données de test synthétiques effectués localement. Docker Windows et rendu Streamlit non exécutés ici. L'audit existant ne certifie pas la couverture temporelle, et la qualité AMiner/checksums reste non validée. La latence réelle et les performances de détection bancaire ne sont pas mesurées. Ce paquet n'est pas un pipeline live opérationnel : aperçu périodique sur exports partiels uniquement.
