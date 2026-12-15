# Finalisation des démonstrations WEB V8.1 et DDoS RF E0

Correctif `RESILIX_Finalisation_Demos_WEB_DDoS` du 15 décembre 2026. [Guide de démonstration](GUIDE_DEMONSTRATION.md) · [Protocole de validation indépendante](PROTOCOLE_VALIDATION.md)

## 1. Ce qui a été vérifié avant toute modification

* Le ZIP de la branche main (651 fichiers) correspond octet par octet, pour les 10 fichiers modifiés par ce correctif, aux fichiers du dépôt de travail `D:\RESILIX_AI\cyberresilience-integration128`. L'installateur refuse de s'appliquer si l'un d'eux a changé depuis.
* Empreintes SHA-256 des sources externes, toutes conformes à `reseau.json` et `ddos.json` : `windows_scored.csv` (0105afe5…), `test_scored.csv` V8 (2f43ece4…) et V8.1 (e1d949cb…), `test_report.json` (0b986f20…), `train.csv` (3a48927c…), `test.csv` (6f7d3c06…), `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` temporel (1f779b4f…).
* Modèles gelés : V8.1 `ai.joblib` 71d0cf08…, comparateurs V8 (RF, LSTM), RF E0 000a90ee…. Aucun réentraînement, aucun seuil modifié.
* Aucun fichier manquant pour les deux démonstrations. Tous les chemins attendus par `simulation/models.py` existent sous `D:\RESILIX_AI`.

## 2. Diagnostic : blocages réels identifiés

| Blocage | Cause | Correction |
|---|---|---|
| Aucune préalerte WEB possible avant la détection classique | `simulation/review.py::candidates` exigeait V8.1 **et** un comparateur **et** la règle SIEM. La qualification n'était donc ouverte qu'après la règle : l'anticipation était structurellement impossible. | Nouveau module `simulation/prealert.py`. Préalerte = décision gelée V8.1 seule (franchissement strict, maintien 120 s renouvelé uniquement par un nouveau franchissement et réinitialisé au premier trou), soumise à des contrôles d'admissibilité. Les comparateurs et le SIEM sont consignés comme corroboration, sans être requis. |
| Préalertes et alertes absentes de Splunk | Seules les observations (`resilix:exercise:observation`) étaient publiées. La revue isolait l'API de Splunk sans publier la décision SOC. | Sourcetypes `resilix:exercise:prealert`, `resilix:exercise:alert`, `resilix:exercise:qualification`, même index `resilix_alerts`, même périmètre HEC local, déduplication par `event_id`. `VerifierSimulation` contrôle séparément observations et signaux. |
| Pas de phase « retour à la normale » DDoS | L'extrait se limitait à −120 s / +180 s autour du début de l'attaque. | Protocole `ddos-phases-v2` fixé avant calcul : A (BENIGN avant attaque), B (début DDoS, 3 min), D (+60 à +180 s après la dernière minute DDoS annotée, 04:16). |
| Démonstrations invisibles dans IA & SOC → Surveillance bancaire | Elles n'existaient que dans la page « Simulations de sécurité ». | `app/exercise_surveillance.py`, ajouté sous les résultats bancaires de la même page, avec des libellés distincts et des compteurs séparés. La page historique reste disponible. |
| RF Capture STALE | `rf_network_features` n'est plus lancé par `soc_manager` (classé « legacy ») : `rf_bank_live_experiment` embarque sa propre capture `rf_bank_capture_v2`. | Statut `SUPERSEDED` (« Remplacé par RF bancaire ») uniquement quand le rapport RF bancaire est récent. Aucune seconde capture concurrente lancée. |
| Chemins des preuves non portables | Clés stockées avec des `\` Windows. | `simulation.models.local()` normalise les séparateurs, sans effet sous Windows. |
| Deux tests OPA ignorés | Dépendaient d'exercices terminés locaux et d'un serveur OPA. | Exécutés et réussis contre OPA 1.23.2 chargé avec `classification.rego` et `escalation.rego` du dépôt (comme le conteneur). |

### Couverture `UNVERIFIED_PARTIAL`

Non modifiée volontairement. La valeur est fixée par `api/live_soc.py` car la complétude de production des capteurs n'est pas démontrable : Wazuh peut ne produire aucune alerte sur un horizon (fraction 0/0 indéfinie), une indexation Suricata a dépassé 200 s, et la réconciliation des journaux ne prouve ni l'exhaustivité ni l'équivalence avec l'entraînement AIT. Les zéros ne sont jamais imputés. Passer la couverture à « vérifiée » exigerait un témoin indépendant de production (compteur natif par capteur comparé à l'indexé sur une durée fixée) : voir le protocole, section P3.

### Latence V8.1 fenêtre → score (90 à 110 s)

Décomposition déjà mesurée dans [REPRISE.md](REPRISE.md), médianes non additives : clôture → rapport amont 82,2 s (dont la réserve de stabilisation de 60 s), rapport → rapprochement 8,9 s, audit → calcul 0,85 s, transformation + inférence 31,5 ms. Dans le rejeu isolé, transformation + inférence V8.1 mesurées ici : médiane 2,6 ms (inférence seule), 9,3 ms au total avec les comparateurs. **La latence est dominée par l'attente des événements tardifs, pas par le modèle.** Réduire la réserve de 60 s n'est pas justifié tant que la distribution des retards d'indexation n'est pas mesurée (Suricata > 200 s observé) : on augmenterait les fenêtres incomplètes sans gain démontré. Aucune modification de ce paramètre dans ce correctif.

## 3. Résultats réellement obtenus

Banc conteneur (Linux, Python 3.12, scikit-learn 1.8.0 pour V8.1, 1.9.1 pour E0, XGBoost 3.0.5, OPA 1.23.2). Les sources sont celles de ton poste, copiées en lecture seule et vérifiées par SHA-256. Splunk, n8n et la banque n'étaient pas joignables depuis ce banc : **aucune indexation Splunk n'a été vérifiée ici**, la livraison HEC est restée bloquée par le contrôle de périmètre (`delivery.json` : `blocked: ValueError`), comme attendu.

### 3.1 Démonstration fonctionnelle WEB (run df66b24e, 113 fenêtres, Wheeler et Wilson)

Catégorie : **démonstration fonctionnelle sur jeu de test historique déjà exploité**, pas une validation indépendante. L'audit `simulation.audit` retrouve 339/339 scores et décisions identiques aux archives V8 et V8.1.

| Trace | Score déclencheur | Préalerte − T0 | Avant règle SIEM | Avant phase critique T3 | Corroboration au même instant |
|---|---:|---:|---:|---:|---|
| Wheeler | 0,998941 | +17 s (fenêtre chevauchant T0) | 240 s | 1 276 s | RF V8 oui, LSTM non, SIEM non |
| Wilson | 0,980101 | +73 s | 60 s | 1 317 s | RF V8 oui, LSTM non, SIEM non |

Seuil gelé 0,8223336775570512, maintien 120 s. Les deux préalertes sont des franchissements naturels du seuil, calculés pendant l'exécution. La fenêtre Wheeler commence 13 s avant T0 : elle reste exclue du MTTD, qui retient la première fenêtre entièrement postérieure. MTTD apparié sur ces deux épisodes : IA 60 s, règle 195 s, réduction 69,23 % (identique à `test_report.json`).

Ces écarts proviennent des horodatages AIT. Les délais mesurés pendant l'exécution sont distincts : 9,3 ms médian par fenêtre (max 30,6 ms) pour la transformation, l'inférence V8.1 et les deux comparateurs.

Matrices sur l'extrait (113 fenêtres actives, 87 positives selon la colonne `target` jointe après coup) :

| Méthode | VP | FP | FN | VN | Précision | Rappel | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| V8.1 (avec maintien) | 86 | 5 | 1 | 21 | 94,51 % | 98,85 % | 96,63 % |
| Règle SIEM | 77 | 2 | 10 | 24 | 97,47 % | 88,51 % | 92,77 % |
| RF V8 | 86 | 4 | 1 | 22 | 95,56 % | 98,85 % | 97,18 % |
| LSTM V8 | 84 | 2 | 3 | 24 | 97,67 % | 96,55 % | 97,11 % |

L'extrait est centré sur les attaques : ses taux de faux positifs ne sont pas représentatifs. Les valeurs de référence sur les 31 110 fenêtres du test historique complet restent celles de [README.md](README.md) : V8.1 précision 75,44 %, rappel 98,85 %, F1 85,57 %, FPR 0,090 %, 0,108 FP/h. Robustesse en validation croisée : F1 64,03 % (sélection agrégée) et 41,57 % (sélection par calibration seule, 0,808 FP/h). **Ces chiffres limitent la portée de toute conclusion.**

### 3.2 Démonstration fonctionnelle DDoS (run c0164f0c, 72 flux, protocole ddos-phases-v2)

Catégorie : **démonstration fonctionnelle**. Le Friday temporel est la capture d'où provient l'entraînement E0 (180 558 lignes sur 225 745 identiques à l'entraînement). Les lignes identiques à `train.csv` sont exclues, il reste 7 264 flux éligibles, échantillonnés à 8 par minute sans regarder la classe ni le score.

| Phase | Flux | RF E0 BENIGN | RF E0 DDoS | Erreurs RF E0 | Faux positifs P99 |
|---|---:|---:|---:|---:|---:|
| A, BENIGN avant attaque | 16 | 16 | 0 | 0 | 1 |
| B, début du DDoS annoté | 32 | 14 | 18 | 0 | 2 |
| D, retour à la normale | 24 | 24 | 0 | 0 | 0 |

RF E0 : 18 VP, 0 FP, 0 FN, 54 VN. La règle P99 (débit au-delà du 99e centile BENIGN d'entraînement) détecte 0 des 18 flux DDoS et produit 3 faux positifs. Une seule alerte DDoS expérimentale admissible a été émise, sur le premier flux DDoS (03:56, score 1,0), corroborée par HistGradientBoosting et XGBoost. Aucune nouvelle alerte pendant le retour à la normale. Inférence RF médiane 4,2 ms par flux. Horodatage à la minute, fuseau inconnu : aucun MTTD en secondes n'est calculé.

Seul élément indépendant disponible côté RF : le contrôle négatif Monday ([monday.json](monday.json)), 527 188 flux BENIGN d'un autre jour, 329 faux positifs, FPR 0,0624 %. Il n'évalue pas le rappel.

### 3.3 Chaîne de cyberrésilience exécutée sur le banc

| Étape | WEB (préalerte Wheeler, gravité high) | DDoS (alerte Friday, gravité critical) |
|---|---|---|
| Inférence et signal | Préalerte `PRE-wheeler-01` | Alerte `ALT-Friday-01` |
| Qualification SOC (T4) | 14:33:11,753 UTC | 14:33:11,976 UTC |
| GRC + BIA | RISK-011, score 12, RTO 240 min, RPO 60 min | RISK-001, score 16, critique, RTO 240 min, RPO 60 min |
| OPA (T5) | `request_analyst_review`, execution_allowed=false | `request_crisis_review`, execution_allowed=false |
| SOAR (T6) | Non demandé (WEB plafonné à high) | `accepted` par un **bouchon local** respectant le contrat WebhookAck, pas n8n |
| Approbation humaine (T7) | Sans objet | `approved` par un compte de revue local, mot de passe PBKDF2, aucune exécution |
| PCA/PRA | Recommandations préparées (contacts, secours, âge de sauvegarde vs RPO) | Idem, approbation simulée |

Les durées T4 → T7 de ce banc (moins d'une seconde) sont celles d'un script automatisé : **elles ne mesurent pas un délai humain**. Lors de la soutenance, la qualification et l'approbation se font à la main dans l'interface.

### 3.4 Observations bancaires réelles

Inchangées par ce correctif et jamais mélangées aux exercices : 81 scores V8.1 historisés, aucun franchissement du seuil (`BELOW_THRESHOLD`), classifications RF bancaires BENIGN. Ces mesures constituent un contrôle négatif prospectif partiel (couverture non certifiée) : 0 faux positif V8.1 sur 81 fenêtres actives, sans démontrer de capacité de détection sur la banque.

## 4. Critères de recette

| Critère | Résultat sur le banc | À confirmer sur ton poste |
|---|---|---|
| WEB : observations traitées chronologiquement, scores calculés par le vrai modèle | Oui, 113 fenêtres, 339 correspondances | — |
| WEB : franchissement admissible, préalerte produite | Oui, 2 préalertes | — |
| WEB : affichage dans IA & SOC → Surveillance bancaire | Oui (capture d'écran fournie) | Oui |
| WEB : indexation Splunk | **Non vérifiable ici** | `VerifierSimulation` doit afficher `signals_verified: True` |
| WEB : qualification, anticipation mesurée, continuité | Oui (T4, T5, marge 1 276 et 1 317 s) | — |
| DDoS : classifications BENIGN et DDoS, compteurs, alerte | Oui, 54 BENIGN, 18 DDoS, 1 alerte | — |
| DDoS : indexation Splunk | **Non vérifiable ici** | idem |
| DDoS : qualification, GRC, BIA, OPA, SOAR, approbation | Oui, SOAR par bouchon | n8n réel avec `EXERCISE_N8N_*` |
| Validation indépendante | **Non satisfaite** : aucun jeu indépendant compatible disponible | Voir le protocole |

## 5. Tests

* 136/136 tests V8.1 (`ai/proactive_v81/tests`).
* Backend : 929 réussis, 1 échec. L'échec est `test_business_priority_api.py::test_live_priority` (HTTP 502), déjà documenté : `business_priority.rego` n'est pas chargé dans le serveur OPA HTTP.
* Les 2 tests OPA des exercices, auparavant ignorés, réussissent avec `RESILIX_TEST_EXERCISES=1` et OPA actif.
* Nouveaux tests : `tests/test_exercise_prealert.py` (12 tests : seuil strict, maintien, épisodes, traçabilité du score, contrat modèle, provenance, non-lecture des annotations, fuite de label, périmètre et déduplication Splunk, cohérence d'un run terminé, chaîne complète jusqu'à l'approbation) et `tests/test_surveillance_exercises.py` (affichage et séparation des compteurs).
* `tests/test_science.py::test_idle_panel_keeps_archives_separate` échouait déjà dans le ZIP (clé `score` absente de la fixture). L'affichage tolère désormais un score absent, sans valeur substituée.

## 6. Fichiers

Modifiés : `api/live_soc.py`, `app/exercises.py`, `app/soc_live.py`, `simulation/audit.py`, `simulation/exercise.py`, `simulation/models.py`, `simulation/review.py`, `simulation/transport.py`, `scripts/recette.ps1`, `tests/test_live_soc.py`.
Ajoutés : `simulation/prealert.py`, `app/exercise_surveillance.py`, `scripts/evaluation_exercices.py`, `tests/test_exercise_prealert.py`, `tests/test_surveillance_exercises.py`, ce document, le guide, le protocole, les preuves du banc `banc-exercice-web.json`, `banc-exercice-ddos.json`, `banc-chaine-complete.json` et les captures `docs/evidence/finalisation`.
Fichiers du dernier correctif de préalerte bancaire (non modifiés ici) : `api/v81_review_signal.py`, `tests/test_v81_review_signal.py`, projection `v81_review` dans `api/live_soc.py`, section « Préalerte V8.1 » de `app/soc_live.py`.
