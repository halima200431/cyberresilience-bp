# RESILIXAI-102 — Scoring GRC et OPA (Sprint 2)

Le moteur lit le registre existant et réutilise `grc/assess_risks.py`,
`grc/bia_risk_link.py`, `api/opa_client.py` et les règles Rego du Sprint 1.
Il ne réécrit ni les CSV, ni les règles. Le contrat d'API ajouté est proposé
à la revue de l'équipe.

## Interface

`POST /api/v1/risks/evaluate`, authentification Bearer existante.

```json
{
  "incident_id": "INC-102-DEMO",
  "service_id": "SVC-PORTAL-DEMO",
  "attack_type": "DDoS",
  "severity": "critical",
  "simulation": true
}
```

`risk_id` est facultatif (ou null). Sans identifiant, le couple exact
`service_id` + `attack_type` doit correspondre à un risque unique.
S'il est fourni, l'identifiant doit correspondre aux deux champs.
Un score ou une probabilité fourni par le client n'est pas accepté.
Les notes viennent du registre et sont recalculées à chaque requête.

## Réponse

- `schema_version`: `1.0`.
- `context`: contexte GRC/BIA existant, avec criticité métier et RTO/RPO en minutes.
- `assessment`: probabilité, impact, score, niveau, justification des notes,
  contrôles proposés, propriétaire simulé, stratégie et statut.
- `opa_decision`: décision validée selon le contrat OPA existant.

Score = probabilité × impact, notes ordinales de 1 à 5. Seuils de l'API :
1–5 `low`, 6–10 `medium`, 11–15 `high`, 16–25 `critical`.
Le champ historique `context.risk_level` conserve `moderate` pour la
compatibilité; le champ `assessment.risk_level` est la référence Sprint 2.
Les scores sont inhérents et hypothétiques, non issus de la confiance ML.
La sévérité SOC est indépendante. Le moteur ne traite pas une prédiction
LSTM non qualifiée comme un incident confirmé.

| Severity SOC | Classification OPA | Action recommandée |
|---|---|---|
| low | normal | continue_monitoring |
| medium / high | high | request_analyst_review |
| critical | critical | request_crisis_review |

Un risque GRC critique peut être associé à un incident de sévérité low.
Les actions restent des recommandations; aucune transmission à n8n,
écriture d'incident ou exécution réelle n'est effectuée par cette route.

## Erreurs

401 authentification; 404 risque/couple inconnu; 422 données invalides ou
incohérentes; 502 décision OPA invalide; 503 registre/BIA invalide ou OPA
indisponible. Aucune décision de secours n'autorise l'escalade.

## Vérification

Depuis la racine, avec les dépendances du projet installées :

```powershell
python -m pytest tests/test_risk_evaluation.py tests/test_grc_api.py tests/test_opa_api.py tests/test_opa_client.py -q
```

Les tests HTTP simulés passent par le véritable client OPA avec MockTransport.
Ils ne prouvent pas une connexion à un serveur OPA. Pour le test local réel,
lancer OPA dans un autre terminal :

```powershell
opa run --server --addr 127.0.0.1:8181 grc/policies/classification.rego grc/policies/escalation.rego
```

Puis dans le terminal Python :

```powershell
$env:RESILIX_LIVE_OPA = 'true'
python -m pytest tests/test_risk_evaluation.py -k live_opa -v
Remove-Item Env:RESILIX_LIVE_OPA
```

Le test utilise un modèle RF synthétique et une base SQLite temporaire;
il ne mesure pas les performances ML. Il teste quatre sévérités auprès
d'OPA réel, sans n8n, Splunk ou infrastructure bancaire.

Limites : fichiers CSV supposés stables pendant la lecture; pas de scoring
résiduel, pas de modification du registre, pas de décision humaine persistée.
Le format d'API doit être approuvé par les autres responsables de modules.
