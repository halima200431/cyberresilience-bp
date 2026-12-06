# RESILIX AI — Module GRC

**Responsable :** Asma Bensassi Nour  
**Sprint :** Sprint 1  
**Ticket Jira :** RESILIXAI-34

## 1. Objectif

Le module GRC a pour objectif d'identifier, d'évaluer et de structurer les risques cyber associés aux services bancaires simulés du projet RESILIX AI.

## 2. Périmètre

Le périmètre initial comprend trois services bancaires et neuf actifs informatiques.

| Service | Identifiant | Criticité métier |
|---|---|---:|
| Portail bancaire | SVC-PORTAL-DEMO | 4/5 |
| API de virements | SVC-TRANSFER-DEMO | 5/5 |
| Reporting interne | SVC-REPORTING-DEMO | 2/5 |

Les identifiants et les criticités métier ont été coordonnés avec la responsable du module BIA/PCA-PRA.

## 3. Classification des actifs

Les actifs sont évalués selon trois critères :

- Confidentialité : protection contre la divulgation non autorisée.
- Intégrité : protection contre les modifications non autorisées.
- Disponibilité : maintien de l'accessibilité des ressources.

Chaque critère est évalué sur une échelle de 1 à 5.

## 4. Fichiers implémentés

| Fichier | Fonction |
|---|---|
| services.csv | Référentiel des services bancaires |
| assets.csv | Inventaire des actifs informatiques |
| validate_assets.py | Validation automatisée de l'inventaire |
| ../tests/unit/test_grc_inventory.py | Tests automatisés de validation |

## 5. Validation technique

Le validateur contrôle les en-têtes CSV, les champs obligatoires, l'unicité des identifiants, les relations entre actifs et services, les notes CIA, les criticités métier et le caractère simulé des enregistrements.

Les dix tests automatisés ont été exécutés avec succès le 6 décembre 2026.

Résultats :

- Tests exécutés : 10
- Tests réussis : 10
- Tests échoués : 0
- Temps d'exécution : 0,308 seconde
- Code de retour : 0

## 6. Interopérabilité

Le champ service_id constitue la clé de liaison entre le module GRC et le module BIA/PCA-PRA.

Le futur registre des risques utilisera également le champ risk_id pour faciliter la corrélation avec les incidents SOC et les workflows n8n.

Les paramètres RTO et RPO restent sous la responsabilité du module BIA afin d'éviter la duplication des données.

## 7. Limites et hypothèses

Toutes les données sont fictives et destinées à une simulation académique.

Le référentiel ne représente pas l'infrastructure réelle de Banque Populaire.

Les criticités métier sont vérifiées à partir des valeurs communiquées par la responsable BIA. La validation directe entre les deux fichiers reste à réaliser lors de l'intégration.

Le périmètre initial est fixé à trois services et neuf actifs.

## 8. Perspectives

- Identification des scénarios de risques cyber.
- Définition des échelles de probabilité et d'impact.
- Calcul automatique de la criticité des risques.
- Définition des mesures de traitement.
- Intégration SOC/GRC/BIA.
- Mise en place des politiques OPA/Rego.