# RESILIXAI-144 — Inférence V8.1

Service Python local à état en mémoire et CLI de rejeu. Il réutilise le modèle AI V8.1 gelé et `v81.matrix` / `v81.decisions`, sans modification des fichiers d'entraînement ou des contrats FastAPI. Vérification SHA-256 avant désérialisation et contrôle des métadonnées gelées. Utiliser uniquement l'artefact de confiance du projet.

Entrée: CSV non étiqueté, colonnes exactes `scenario,start,end,flows,incomplete_tcp,udp,max_client_targets,max_client_ports,alerts,suricata,aminer,high_alerts,scan_alerts,auth_failures,web_alerts`. Fenêtres de 30 s alignées, timestamps entiers en secondes, ordre strictement croissant par scénario. Valeurs numériques finies non négatives. Une fenêtre doit représenter des observations disponibles au moment de sa clôture; une source manquante ne doit pas être assimilée à zéro.

L'historique de 300 s est maintenu par scénario (11 observations au maximum, fenêtre courante comprise). Les créneaux absents ne sont pas imputés. La persistance de 120 s expire et se réinitialise sur un trou, conformément à V8.1; les observations antérieures disponibles restent utilisables pour les variables temporelles. Une session doit recevoir l'historique chronologique depuis le début du rejeu; ne pas recréer le service à chaque fenêtre. Un redémarrage nécessite de rejouer l'historique. L'état est en mémoire, sans stockage durable.

Sortie JSONL compatible avec le format expérimental `resilix:v81:score` de `score_v81.py`: score non calibré, seuil, priorité brute, priorité temporelle, règle conventionnelle distincte, mode human_review, timestamp de fin de fenêtre et replay=true. Ce format interne n'est pas le contrat FastAPI final (ticket 145). Aucune action de mitigation automatique.

## Exécution Windows

Depuis `ai/proactive_v81`, utiliser l'interpréteur V7/V8 aux versions requises, sans modifier le venv backend:

```powershell
& $py -m unittest discover -s tests -v
& $py .\inference_v81.py --input <windows.csv> --out <new_scores.jsonl>
& $py .\verify_inference_v81.py --out <new_evidence_directory>
```

La vérification exécute les tests (certains anciens tests entraînent de petits modèles synthétiques temporaires, jamais le modèle final), puis produit une démonstration synthétique, un journal et un rapport JSON. La parité fenêtre par fenêtre avec le scorer batch est testée sur 78 fenêtres synthétiques, avec deux scénarios et des trous. La rétention et les trous sont aussi vérifiés avec des scores simulés déterministes. Cela ne mesure ni les performances sur un trafic indépendant, ni les latences réelles. Le collecteur réseau, l'adaptateur JSON FastAPI et le transport HEC restent dans les tickets suivants. Aucun nouveau dataset requis pour cette vérification.
