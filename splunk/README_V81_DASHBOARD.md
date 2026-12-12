# Dashboard SOC — V8.1 (Sprint 3)

## Installation
1. Extraire l’archive à la racine du dépôt. Aucun fichier existant n’est remplacé par conception.
2. Dans Splunk Web (Search & Reporting > Tableaux de bord), créer un **nouveau** tableau de bord classique (Classic Dashboard / Simple XML), ID `soc_proactive_v81`, privé au départ.
3. Modifier > Source. Remplacer le contenu entier par `splunk/dashboards/soc_proactive_v81.xml`. Enregistrer. Ne pas choisir Dashboard Studio (format JSON différent).
4. Choisir Tout le temps, sélectionner le run HEC déjà indexé (liste dynamique, le plus récemment indexé en premier) et Tous les scénarios. Si nécessaire, choisir explicitement le run de validation 141.
5. Comparer au contrôle qualité et à la recherche `splunk/searches/14_v81_dashboard_validation.spl` (remplacer REMPlACER_RUN_ID par le run réel, période Tout le temps).

## Recette
- Run de validation 141 : 20 événements, 20 identifiants, 9 fenêtres prioritaires, 20 temps conformes, 0 doublon (capture utilisateur). Le sample local du paquet 141 contient aussi 0 fenêtre signalée par les règles ; vérifier cette valeur dans Splunk avant de la considérer comme mesurée sur le PC.
- Le score et le seuil doivent s’afficher dans le graphique, ainsi que les lignes IA/règles. Le seuil est 0,8223336775570512. Les graphiques utilisent l’heure des fenêtres, pas l’heure d’indexation.
- Vérifier les filtres run/scénario et la chronologie. Capturer le haut et le bas du dashboard (sans secrets).
- Le panneau qualité ne déduplique pas ; les panneaux métier dédupliquent par score_id. Le graphique score prend le maximum par tranche en présence de plusieurs scénarios ; sélectionner un scénario pour sa chronologie individuelle. Ne pas mélanger les runs.
- Les priorités ne sont pas des attaques confirmées. Règle est le signal conventionnel du pipeline, pas la vérité terrain. test_only/simulation identifient le caractère simulé. Pas de déclenchement SOAR.
- Ticket 146 : MTTD, Lead Time et gain temporel restent explicitement indisponibles jusqu’au rejeu annoté. Aucun chiffre de performance n’est inventé.

## Validation effectuée
XML parsé, structure (4 KPI, 3 graphiques, 2 tables), tokens et champs vérifiés contre le vrai publisher du ticket 141. Vérification Python sur ses 20 scores de test locaux. Pas de moteur Splunk accessible dans cet environnement : import et exécution des SPL à confirmer sur l’instance Docker de l’équipe. Le dashboard CICIDS2017 existant reste inchangé.
