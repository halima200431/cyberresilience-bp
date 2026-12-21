# Guide utilisateur · RESILIX AI SOC

Ouvrir [Studio](http://127.0.0.1:5173) avec un compte individuel. Le tableau de bord rassemble les états des services, la collecte et les fenêtres de scores. Une donnée indisponible, une fenêtre absente ou un lot sans flux exploitable doivent être interprétés comme tels.

| Besoin | Dans Studio |
| --- | --- |
| Examiner un signal V8.1 | **IA & SOC → Investigation V8.1**. Choisir la préalerte par identifiant, vérifier fenêtre UTC, seuil, score, preuves, provenance et état du dossier. Un dossier archivé garde son historique. |
| Rapprocher les observations | Dans **Investigation**, ouvrir les preuves et le contexte multimoteur. Consulter les observations Splunk et capteurs et les lots RF recoupant la fenêtre. Vérifier les heures et limites de l'extrait. |
| Lire RF | **IA & SOC → Prédictions RF**. Distinguer le lot courant, les inférences expérimentales archivées et les prédictions persistées. Une classe RF expérimentale reste non qualifiée. |
| Qualifier et évaluer | Prendre en charge le dossier et citer les preuves examinées. Consulter le score de risque GRC, la criticité et les objectifs BIA, puis la décision OPA et sa justification. Un rapprochement temporel ne démontre pas une causalité. |
| Suivre un incident simulé | Depuis le dossier, ouvrir **Suivre dans SOAR**. Quand les remises et le dossier sont autorisés, transmettre la simulation approuvée. Suivre les états persistés et leurs horodatages. |
| Approuver ou refuser | Attendre la revue confirmée, utiliser le compte individuel et justifier la décision avant expiration. Le dossier conserve l'identité, l'heure et la justification. Le compte rendu apparaît après synchronisation du moteur. |

Dans **SOAR & OPA → Administration SOAR**, le compte autorisé peut tester la connexion et gérer la suspension des nouvelles remises. La clé de lecture n8n reste côté serveur. Son absence laisse le voyant de disponibilité du workflow non vérifié. Les décisions individuelles et les comptes rendus se consultent dans Studio. L'approbation autorise uniquement la suite simulée.

L'actualisation de Studio recharge les données ciblées. Vérifier l'heure des données et le statut de lecture avant toute décision. Une remise incertaine doit être rapprochée avec son identifiant d'incident et d'événement avant toute autre action.

Voir [recette finale](RECETTE_FINALE.md) pour les contrôles et l'état actuel.
