# RESILIX_AI Proactive V8.1 — optimisation finale du rappel réseau

Extension autonome de la V8 corrigée. Aucune modification des dossiers V7/V8 ni des datasets. La branche WEB V8 n'est pas réentraînée ni fusionnée, car ses capteurs diffèrent et son test réservé Onion a échoué en précision. La V8 conserve la comparaison RF/LSTM/Boosting ; V8.1 optimise uniquement Gradient Boosting réseau.

## Exécution Windows

Extraire le ZIP dans `D:\RESILIX_AI\proactive_ait_v81` puis lancer `run_v81.ps1`. Le script réutilise Python V8/V7 (versions vérifiées) et les fichiers V3 de référence. Il n'installe rien. Les chemins peuvent être adaptés avec `-DatasetRoot`, `-BaselineV3`, `-OutputRoot`. Résultats : `D:\RESILIX_AI\artifacts\proactive_v81\<run>\V81_Results.zip`. Les échecs de tests bloquent l'entraînement. Les objectifs non atteints n'empêchent pas l'export de résultats expérimentaux.

## Protocole

* Contrôle exact des SHA256 des sources et de windows_scored.csv V3 ; mêmes fenêtres, labels, scénarios et règles que V8 réseau.
* Trois variantes : contrôle V8 (pondération par scénario/classe et hard negatives), hard positives (poids positif 2 et poids supplémentaire 3 sur la moitié des positifs les moins bien scorés dans l'entraînement), temporal positives (mêmes poids + statistiques causales à 5 et 15 minutes). Hard mining in-sample : heuristique, pas une mesure de généralisation.
* 9 seuils de quantiles négatifs et 5 durées de persistance (0/60/120/300/600 s), 135 configurations par politique. Le score doit dépasser strictement le seuil. La persistance commence uniquement sur un vrai franchissement, expire en temps réel, ne s'auto-renouvelle pas et est réinitialisée au moindre créneau manquant. Aucun label n'entre dans l'inférence. La rétention d'une alerte est une politique de surveillance, pas une amélioration automatique du rappel du classifieur.
* Trois sorties : classifieur brut (hold=0), IA avec politique temporelle, hybride (IA avec politique temporelle OU règle scan/web classique). Les scores bruts associés à chaque politique sont également évalués. Les règles ne déclenchent aucune mitigation.
* 6 plis de développement par scénario (4 entraînement / 1 calibration / 1 validation). Les 135 configurations fixes par mode sont comparées sur les prédictions hors entraînement agrégées ; la sélection agrégée est optimiste et explicitement étiquetée. Un second résultat `calibration_only_cv.json` choisit la politique sur le seul scénario de calibration de chaque pli et mesure le scénario de validation jamais vu par cette sélection ; ce protocole est distinct de la sélection finale agrégée.
* Classement défini avant le test : couverture, tous les seuils, respect conjoint précision/charge, réduction temporelle et appariement, rappel, F1, précision, faible charge. Les seuils métier restent 60 % précision, 90 % rappel, 72 % F1, 0,5 fausse priorisation/heure active hors cible, 100 % couverture, 30 % de réduction MTTD apparié. Une détection non appariée ne compte pas comme preuve de gain temporel.
* Sélection gelée avant l'évaluation historique de Wheeler et Wilson (déjà utilisés V6-V8). Entraînement final sur cinq scénarios, calibration Wardbeck. Comparaison V8 sur mêmes clés, labels et matrice de confusion ; référence CV issue du résultat Windows fourni. Les variations entre plateformes restent possibles.

## Fichiers

`report.json`, `cv_candidates.csv/json`, `cv_selected.json`, `folds.json`, `calibration_only_cv.json`, `selection_frozen.json`, `test_report.json`, `test_scored.csv`, `V8_V81_comparison.csv`, `reload_verification.json`, `splunk_events.jsonl`, `models/{raw_classifier,ai,hybrid}.joblib`.

## Inférence sans labels

Utiliser uniquement des modèles joblib de confiance. `python score_v81.py --model <models/ai.joblib> --input <windows.csv> --out <score.jsonl>`. Le CSV doit contenir exactement scenario,start,end et les 12 variables réseau de V8 (voir proactive.FEATURES). Fenêtres 30 s chronologiques par scénario, historique complet disponible jusqu'à la décision ; pas de remise à zéro artificielle entre lots. Scoring batch de rejeu, pas un collecteur Splunk live.

## Limites / décision

Pas de nouveau dataset. Les 8 scénarios sont déjà connus, donc aucune validation indépendante réelle. Les annotations sont des proxys temporels, pas la vérité terrain de chaque événement. La charge est mesurée en fenêtres hors cible par heure active, non en tickets SOC réels. Les temps sont des timestamps de rejeu, non des latences d'ingestion ou d'intervention. Les résultats ne garantissent pas la prévention, ni la préservation du RTO. Ne pas choisir une politique sur les résultats Wheeler/Wilson. Réserver une nouvelle expérience de laboratoire avec le même contrat capteur, vérité terrain indépendante et modèle gelé ; comparer les règles réelles et mesurer le temps jusqu'à l'intervention. Les objectifs expérimentaux sont évalués sans les modifier après observation.

### Protocole de laboratoire à réaliser après gel

1. Avant de rejouer un nouveau scénario autorisé, consigner la version du modèle, le SHA256 du fichier joblib choisi et le seuil gelé. Ne pas retoucher ces paramètres sur les traces de validation.
2. Collecter les mêmes sources Tstat/Wazuh/Suricata/AMiner, synchroniser les horloges, enregistrer les heures effectives d'arrivée et de décision. Capturer des périodes légitimes représentatives et des scénarios distincts du développement.
3. Un observateur indépendant annote le début de reconnaissance, la phase critique et les fenêtres cibles (sans utiliser les prédictions), puis vérifie les capteurs et périodes manquantes.
4. Évaluer en parallèle IA brute, politique IA, hybride et règles classiques Splunk, sur la même chronologie ; conserver les détections manquées, le temps de qualification et d'intervention, la marge minimale avant la phase critique et la disponibilité du service. Ne pas compter une simple alerte comme attaque empêchée. Démontrer le respect du RTO séparément par une simulation de continuité.
