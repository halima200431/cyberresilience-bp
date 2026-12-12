# RESILIX AI — Comparaison scientifique des détecteurs de reconnaissance WEB

Date : 12 décembre 2026. Synthèse des résultats existants, sans réentraînement.

## Périmètre et protocole
Fenêtres actives de 30 secondes, données AIT-Netflow V2 et AIT-Alerts. La cible est la reconnaissance WEB annotée, non la prédiction d’une attaque future. Les variables combinent flux réseau et alertes de sécurité. Les fenêtres hors cible ne sont pas nécessairement bénignes. Les résultats V7 comparent RF, LSTM et boosting ; V8.1 est un autre pipeline avec une politique de persistance de 120 secondes, et non une comparaison contrôlée du seul algorithme. Le RF réactif CICIDS2017 n’est pas le RF V7.

## Résultats
| Protocole | Méthode | Précision | Rappel | F1 | Priorités hors cible/h | Couverture | MTTD (s) |
|---|---|---:|---:|---:|---:|---:|---:|
| Historique Wheeler/Wilson | V7 random_forest | 71.67% | 98.85% | 83.09% | 0.1315 | 100% | 60 |
| Historique Wheeler/Wilson | V7 lstm | 47.51% | 98.85% | 64.18% | 0.3675 | 100% | 60 |
| Historique Wheeler/Wilson | V7 boosting | 92.47% | 98.85% | 95.56% | 0.0271 | 100% | 60 |
| Historique Wheeler/Wilson | V7 rules_scan_web | 79.38% | 88.51% | 83.70% | 0.0774 | 100% | 195 |
| Développement CV (sélection) | V7 random_forest | 6.98% | 56.65% | 12.43% | 3.6093 | 100% | 110 |
| Développement CV (sélection) | V7 lstm | 18.94% | 57.91% | 28.55% | 1.1844 | 100% | 475 |
| Développement CV (sélection) | V7 boosting | 26.96% | 50.00% | 35.03% | 0.6474 | 100% | 125 |
| Développement CV (sélection) | V7 rules_scan_web | 55.21% | 33.54% | 41.73% | 0.1301 | 100% | 965 |
| Historique Wheeler/Wilson | V8.1 IA + persistance | 75.44% | 98.85% | 85.57% | 0.1083 | 100% | 60 |
| Développement CV (sélection) | V8.1 IA + persistance | 70.19% | 58.86% | 64.03% | 0.1195 | 100% | 125 |
| Développement CV (calibration seule) | V8.1 IA + persistance | 29.46% | 70.57% | 41.57% | 0.8078 | 100% | 125 |

## Choix de V8.1
- Sur les six scénarios de développement, le F1 V8.1 sélectionné (64,03 %) est supérieur au boosting V7 (35,03 %), avec moins de priorités hors cible par heure (0,1195 contre 0,6474). La sélection sur CV agrégée est optimiste.
- Sur Wheeler/Wilson, le boosting V7 obtient un F1 supérieur (95,56 % contre 85,57 %). V8.1 n’est donc pas uniformément supérieur.
- La CV de calibration seule V8.1 (F1 41,57 %, 0,8078 priorités/h) limite la confiance dans sa généralisation. Le rapport V8.1 indique TARGETS_NOT_ALL_MET, independent_test=false et operational_approval=false.
- Le choix V8.1 est un choix de démonstrateur gelé, avec compromis développement/charge SOC et intégration déjà testée, non une approbation pour production.

## Mesures temporelles appariées
| Ensemble | MTTD IA | MTTD règles | Gain | Réduction | Couverture appariée |
|---|---:|---:|---:|---:|---:|
| Développement (CV sélection) | 125 s | 965 s | 840 s | 87,05 % | 6/6 |
| Historique Wheeler/Wilson | 60 s | 195 s | 135 s | 69,23 % | 2/2 |

Sur Wheeler et Wilson, les marges avant le webshell annoté sont 1246 s et 1317 s. Ce n’est pas une preuve de prévention, de délai opérationnel complet ou de respect du RTO. Les règles de référence sont hors ligne, non un benchmark d’un SIEM en production.

## Sensibilité complémentaire (Wheeler/Wilson réutilisés)
| Expérience | F1 | Rappel |
|---|---:|---:|
| reference | 85.57% | 98.85% |
| without_suricata | 85.15% | 98.85% |
| without_aminer | 83.90% | 98.85% |
| without_wazuh | 68.02% | 77.01% |
| without_scan_web_signals | 86.87% | 98.85% |
| network_only | 36.97% | 44.83% |
| missing_every_10th | 96.89% | 98.73% |
| network_counts_plus20 | 68.53% | 98.85% |
| network_counts_minus20 | 95.03% | 98.85% |

La suppression des signaux scan/web conserve les performances sur ces scénarios, mais des variables corrélées subsistent. Le réseau seul est insuffisant. La perte d’une fenêtre sur dix retire huit fenêtres cibles de l’évaluation, ce qui rend le F1 apparent non directement comparable. Les perturbations ne constituent pas un test indépendant.

## Conclusion et limites
Les objectifs chiffrés sont atteints sur les deux scénarios historiques, mais pas tous en développement ; aucun jeu inédit compatible n’a encore été évalué. Le Blind Test est reporté à la phase d’intégration globale. Aucun nouvel entraînement, aucun changement de seuil et aucune prétention de généralisation. Le scénario WEB reste soumis à validation de l’encadrante.

## Sources et traçabilité
- `V7_Results.zip` : `comparison.csv`, `cv_comparison.csv` ; SHA-256 archive `24627183f0041131a75e3a6257f02f7c05edad18a35ded695cfaeba3096ef819`.
- `V81_Results.zip` : `report.json`, `test_report.json`, `calibration_only_cv.json` ; SHA-256 archive `057d6097e1b11b09fa4cdaa76ed4a0b4fc83e8c232929462b0ab1e50c093d7fe`.
- `validation_v81_20261212_185355.zip` : `comparison.csv`, `report.json` ; SHA-256 archive `0ae88d81884b911ff80983329e9a1e06efdf34787a205ee966e37f73a9921001`.
