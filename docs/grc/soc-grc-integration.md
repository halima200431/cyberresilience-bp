# RESILIXAI-126 — Connecteur SOC–GRC (Sprint 3)

## Périmètre

Base de travail : main `edeb143` (PR #10). Réutilisation de `evaluate_registered_risk`, `grc/risk_engine.py`, `api/opa_client.py`, BIA et des politiques Rego v1. Aucun réentraînement, changement de seuil V8.1, modification du workflow n8n ou déclenchement réel. Le label proposé `WEB Reconnaissance` et l'extension de l'alerte doivent être approuvés par le SOC/backend/SOAR et l'orientation V8.1 par l'encadrante.

## Mapping des risques

| Scénario | Risque | Service | Actif | P | I | Score |
|---|---|---|---|---:|---:|---:|
| DDoS | RISK-001 | SVC-PORTAL-DEMO | AST-001 | 4 | 4 | 16 |
| WEB Reconnaissance | RISK-011 | SVC-PORTAL-DEMO | AST-001 | 4 | 3 | 12 |

Les notes sont des hypothèses de risque inhérent; elles ne résultent pas du score ML. Le niveau GRC de RISK-011 est high; son incident peut recevoir n'importe laquelle des quatre sévérités SOC. Le registre compte 11 risques (3 critical, 5 high, 3 moderate, 0 low). Le catalogue BIA est inchangé: portail 4/5, RTO 240 min, RPO 60 min.

## Interface

`POST /api/v1/grc/incidents/evaluate` (Bearer) : `{"alert_id":"ALT-...","incident_id":"INC-..."}`. L'alerte doit déjà exister dans le backend. L'identifiant d'incident est fourni par le backend; la route est en lecture seule et ne garantit pas à elle seule la persistance d'un incident. Les champs GRC et OPA sont produits par le moteur existant. Le résultat inclut `source_alert` et `soar_payload` (null si aucune revue de crise). L'OPA doit être disponible et sa décision doit être conforme et corrélée; sinon aucune proposition de transmission.

Pour V8.1: 1) stocker le score conforme via `/api/v1/surveillance`; 2) effectuer une qualification SOC explicite; 3) enregistrer l'alerte qualifiée via `/api/v1/alerts`; 4) évaluer son identifiant avec le connecteur. Le score original doit être prioritaire et la corrélation, le service, le score et l'horodatage doivent correspondre. La qualification n'est jamais déduite du score. `predicted_label=ATTACK` est le format historique de l'alerte qualifiée, non la preuve d'une attaque DDoS ni d'une prédiction binaire V8.1. Le score repris dans `attack_score` reste un score de surveillance. La gravité provient du SOC. Une alerte RF déjà qualifiée suit le chemin historique.

La décision OPA peut recommander la surveillance, la revue analyste ou la revue de crise. Seulement dans le dernier cas, `soar_payload` projette exactement les douze champs de `incident.schema.json`. L'objet `context` (BIA) reste disponible au backend/Ikram; ne pas ajouter de champs au webhook strict US-09. La publication n8n, la déduplication persistante par event_id, la gestion de l'état incident et l'identité du décideur restent du ressort des tickets backend et SOAR. L'authentification par jeton de service ne vérifie pas l'identité individuelle de l'analyste. `execution_allowed=false` et `human_approval_required=true` sont conservés.

## Validation

Depuis la racine:

```powershell
python -m grc.assess_risks --check
python grc/validate_risks.py
python -m pytest tests/test_soc_grc_integration.py -q
```

Dans un terminal dédié, lancer OPA en local:

```powershell
opa run --server --addr 127.0.0.1:8181 grc/policies/classification.rego grc/policies/escalation.rego
```

Dans le terminal de tests:

```powershell
$env:RESILIX_LIVE_OPA = "true"
$env:OPA_URL = "http://127.0.0.1:8181"
python -m pytest tests/test_soc_grc_integration.py tests/test_risk_evaluation.py -v
python -m pytest tests/ -q
opa test grc/policies/classification.rego grc/policies/escalation.rego grc/policies/incident_test.rego -v
```

Le dossier `tests/` couvre le backend; les suites expérimentales IA sous `ai/` sont à exécuter dans leurs environnements dédiés. Ne pas interpréter un test ignoré comme un test réussi. Les résultats de `docs/evidence/grc/RESILIXAI-126-local-tests.txt` sont ceux de la copie de développement avec transport HTTP OPA simulé pour les tests non-live, sans serveur OPA réel ni n8n.

Les fichiers `docs/contracts/examples/qualified-web-v81.json` et `qualified-web-v81-high.json` sont des fixtures synthétiques avec décisions **attendues**, pas des mesures expérimentales ni des exécutions live. Le golden-path DDoS préexistant reste inchangé.

## Matrice de conformité (RESILIXAI-164)

`grc/compliance_matrix.csv` contient une sélection de dix contrôles du prototype. `tested_historical` = preuve préexistante; `tested_local` = preuve des tests ciblés sur cette copie; `partial` = couverture partielle ou contrôle proposé. Chaque ligne précise les fichiers, preuves, responsable et écart. Les identifiants GRC-Cxx sont internes. Les correspondances NIST CSF 2.0 sont au niveau des catégories; les correspondances ISO sont thématiques et non des attestations d'exigences complètes. Le prototype n'est ni certifié, ni audité sur une banque réelle. Les références des fichiers de preuves sont contrôlées automatiquement.

Sources publiques de référence : NIST CSF 2.0 (https://doi.org/10.6028/NIST.CSWP.29), ISO/IEC 27001:2022 (https://www.iso.org/standard/27001), ISO 22301:2019 (https://www.iso.org/standard/22301). ISO/IEC 27005 : méthodologie du Sprint 1.

## Correspondance Jira

- 148 : `api/soc_grc.py`, liaison au backend et réutilisation du scoring existant.
- 149 : politiques inchangées; tests des sévérités et refus OPA incohérents.
- 150 : registre et script d'évaluation étendus à RISK-011.
- 151 : contrat US-09 inchangé; extension additive de l'alerte et route documentée.
- 152 : préparation du message SOAR strict et du contexte BIA; transport collectif à vérifier.
- 153 : tests SOC–GRC, régression, test OPA réel à activer localement.
- 164 : matrice, références de preuves, statut et écarts.
