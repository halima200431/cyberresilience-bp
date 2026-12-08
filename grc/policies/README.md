# RESILIX AI — Policy as Code avec OPA/Rego

**Responsable :** Asma Bensassi Nour

**User Story :** RESILIXAI-40

**Sous-tâches :** RESILIXAI-41 à RESILIXAI-46

## 1. Objectif

Mettre en place un moteur automatisé de classification et de recommandation d'escalade des incidents cyber dans un environnement bancaire simulé.

## 2. Technologies

- Open Policy Agent.
- Rego v1.
- JSON.
- PowerShell.
- Git et GitHub.

## 3. Architecture

Le moteur OPA reçoit un incident sous forme JSON, vérifie les informations obligatoires, détermine la classification de l'incident et produit une décision structurée.

La classification repose sur la sévérité SOC. La criticité du risque GRC reste une information distincte.

## 4. Politiques implémentées

### Politique de classification

Le fichier classification.rego vérifie les données d'entrée et attribue une classification normal, high, critical ou invalid.

Les incidents medium et moderate sont classés high par choix méthodologique initial.

### Politique d'escalade

Le fichier escalation.rego détermine la recommandation associée à chaque classification.

Un incident critique entraîne une recommandation de revue de crise.

## 5. Résultats attendus

| Classification | Action recommandée |
|---|---|
| normal | continue_monitoring |
| high | request_analyst_review |
| critical | request_crisis_review |
| invalid | request_manual_review |

Aucune action réelle n'est autorisée.

## 6. Traçabilité

Chaque décision contient les identifiants de l'incident, du risque et du service, la version de la politique et la justification de la recommandation.

## 7. Tests

Le fichier incident_test.rego contient treize tests automatisés couvrant la classification, l'escalade, les entrées invalides, la traçabilité et l'interdiction d'exécuter des actions réelles.

## 8. Commandes

Vérification de l'installation : opa version.

Validation syntaxique : opa check --strict classification.rego escalation.rego.

Tests : opa test classification.rego escalation.rego incident_test.rego -v.

Ces commandes de validation et de test sont exécutables depuis le dossier grc/policies.

## 9. Intégration

Les identifiants risk_id et service_id permettent de conserver la correspondance avec le registre GRC et la BIA.

Le moteur prépare la future intégration avec les modules SOC, IA et n8n/PCA-PRA.

## 10. Sécurité et limites

Toutes les données sont simulées.

Les décisions sont uniquement des recommandations soumises à une validation humaine.

Aucune commande réseau, modification système ou action réelle sur une infrastructure bancaire n'est déclenchée.

Cette version valide la structure minimale des entrées, mais ne vérifie pas encore automatiquement l'existence de chaque identifiant dans le registre GRC.

L'intégration réelle des différents modules et l'harmonisation définitive des niveaux de sévérité restent à valider.