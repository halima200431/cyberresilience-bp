# RESILIX AI — Studio V6 intégré (candidat frontend)

Base de travail : archive `RESILIX_FRONTEND_ACTUEL.zip` fournie par Halima, contenant la refonte Codex du frontend collectif. Direction visuelle : prototype Studio V6 validé, centré et à deux thèmes. Ce document ne clôture pas la recette réelle.

## Démarrage

Depuis le worktree `cyberresilience-bp-hidaya-test`, branche `feature/resilix-ui-ux-redesign`, conserver le venv et le `.env` privés. Aucun nouveau paquet nécessaire par rapport au frontend Codex (Streamlit, Plotly, pandas, python-dotenv).

```powershell
python -m streamlit run app/main.py --server.address 127.0.0.1 --server.port 8518
```

Le port 8518 est choisi pour comparer à l'ancien dashboard sur 8517. Backend local configuré par `RESILIX_API_URL` et `API_TOKEN` (ne jamais afficher le token). Le service doit déjà fonctionner pour les vues connectées. Ne pas lancer plusieurs services avec des configurations contradictoires. La préparation des services reste documentée dans `docs/integration/RESILIXAI-128.md`.

## Navigation et fonctionnalités préservées

| Entrée V6 | Contenu réel |
|---|---|
| Accueil | Hero, schéma V6 centré, KPI historiques lus depuis le rapport versionné, état de lecture API, parcours conceptuel cliquable |
| Overview | Détections RF, fenêtres/priorités V8.1, alertes, incidents (pages chargées), distributions et chronologie, snapshot GRC/BIA/OPA, statut SOAR, objectifs BIA, hypothèses RTO partagées, santé et provenance |
| IA & SOC | Surveillance et qualification SOC ; sous-vue Simulation RF / V8.1 reprenant les imports et envois explicites existants |
| Incidents | Dossiers et corrélation ; sous-vue SOAR & revue humaine conservant les contrôles d'ACK et d'identité individuels |
| GRC & OPA | Évaluation GRC/BIA et consultation des décisions OPA persistées ; grille 1–5 illustrative avec position réelle observée |
| Continuité | Rapport historique ; calcul RTO utilisant exactement la fonction `app.integration.continuity` et le contexte BIA existant |

Bank Lab et Recette ne sont plus des entrées principales. Les fonctions bancaires de consultation sont accessibles dans le contexte du laboratoire de l'Overview ; les parcours de démonstration restent sous IA & SOC. Aucun changement du serveur bancaire. L'export des reçus de session est préservé (barre latérale et bas de page lorsque des reçus existent).

## Thèmes et limites de présentation

Le sélecteur Light / Dark agit sur les tokens V6, le SVG, les composants HTML, les KPI, les contrôles CSS et les graphiques Plotly. La sélection est conservée pendant la session Streamlit et ne déclenche aucune écriture API. Le thème de base natif est clair ; certains widgets internes/canvas (notamment le tableau interactif natif et les alertes) peuvent conserver un style natif clair en mode Dark. Ce n'est pas une application HTML autonome ni une reproduction au pixel près : les formulaires et les interactions métier restent natifs Streamlit. Le schéma orbital V6 est une illustration ; les maillons natifs sous le schéma permettent une navigation interactive. Le rendu réel et l'adaptation aux différentes tailles d'écran doivent être inspectés sur le poste d'intégration.

## Préservation métier

Les fichiers `app/integration.py`, `app/views/soc.py`, `app/views/soar.py`, `app/views/simulation.py`, `app/views/context.py`, `app/views/workspaces.py`, les préparateurs de données et les contrats/API ne sont pas modifiés. Les nouvelles lectures de l'Overview réutilisent les routes déjà présentes. Les fonctions d'évaluation et de revue humaine restent explicites ; pas d'écriture lors de la navigation ou du changement de thème. Pas d'envoi automatique de HEC, pas de nouvelle génération de trafic, aucun modèle, workflow, politique, score ou seuil modifié. Aucun secret dans le pack ; le fichier `.env` reste local. Les graphiques n'inventent pas de données et les compteurs paginés sont étiquetés. Les résultats historiques et le calcul hypothétique ne prouvent pas une disponibilité bancaire réelle.

## Validation à lancer dans le dépôt complet

```powershell
python -m compileall -q app
python -m pytest tests/test_studio_presentation.py tests/test_ui_redesign.py -q --maxfail=3 --tb=short
```

Puis, avant livraison, une seule régression collective incluant les tests UI finaux :

```powershell
python -m pytest tests/test_dashboard_integration_128.py tests/test_backend.py tests/test_soc_grc_integration.py tests/test_soar_backend.py tests/test_soar_reviewer_status.py tests/test_surveillance_v81.py tests/test_risk_evaluation.py tests/test_opa_api.py tests/test_integration_contracts.py tests/test_ui_redesign.py tests/test_studio_presentation.py -q --maxfail=5 --tb=short
```

Dans le navigateur : vérifier les sept pages en Light et Dark, schéma centré, états vides et erreurs, sous-vues, filtres, données réelles lorsque les services locaux sont disponibles. Contrôler qu'un changement de thème ne soumet aucune opération ; vérifier que les hypothèses de continuité restent synchronisées. Les tests AppTest sont adaptés à la navigation V6 et gardent les contrôles de lecture seule et d'absence de formulaire sans ACK accepté. La campagne collective précédente est historique et ne constitue pas une validation de ce nouveau code.

Extension : voir `docs/ui-reports.md` pour le centre de rapports et son export PDF.
