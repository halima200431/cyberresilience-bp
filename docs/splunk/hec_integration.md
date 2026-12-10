## Résultats finaux de validation

La validation de l'US-11 réalisée le 10 décembre 2026 a produit les résultats suivants :

- 215 tests automatisés réussis.
- Aucun échec de test.
- Deux tests ignorés et deux avertissements de dépréciation.
- 24 tests unitaires du connecteur Splunk HEC.
- 9 tests automatisés d'intégration FastAPI vers Splunk.
- 5 tests négatifs réussis.
- 6 nouvelles recherches SPL opérationnelles.
- 2 alertes reçues lors du test de bout en bout.
- Une seule occurrence par identifiant pour les alertes du test intégré.
- Conservation des 10 000 événements réseau du Sprint 1.
- 4 alertes de simulation indexées au total lors de la validation.

La communication HTTPS entre FastAPI et Splunk HEC a été effectivement réalisée. Un modèle Random Forest synthétique temporaire a été utilisé exclusivement pour les tests techniques d'intégration.

La base de données existante et les contrats JSON communs ont été réutilisés sans modification de leur structure.

Le suivi persistant des transmissions, les mécanismes de retransmission et la communication Splunk vers FastAPI sont reportés au Sprint 3.