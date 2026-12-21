# Recette finale · RESILIX AI SOC V3.7

## Démarrage et contrôle

```powershell
Set-Location D:\RESILIX_AI\cyberresilience-integration128
.\scripts\recette.ps1 -Action Demarrer
.\scripts\recette.ps1 -Action Etat
(Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8010/health).StatusCode
(Invoke-WebRequest -UseBasicParsing http://127.0.0.1:5678/healthz).StatusCode
(Invoke-RestMethod http://127.0.0.1:8181/v1/policies).result.id
```

Studio est disponible sur [127.0.0.1:5173](http://127.0.0.1:5173). L'arrêt global planifié utilise `scripts/recette.ps1 -Action Arreter` après vérification de l'absence de remises et d'exécutions en cours. Cette commande arrête aussi les collecteurs et les conteneurs. L'actualisation ciblée et le retour arrière sont décrits dans [DEPLOIEMENT_V36.md](DEPLOIEMENT_V36.md).

## Résultats du laboratoire · 19 décembre 2026

| Contrôle | Observation |
|---|---|
| Collecte et inférences | API authentifiée 200. Pipeline, features, audit, V8.1 et RF frais. NGINX, application, Suricata et Tstat visibles dans l'extrait contrôlé. Wazuh et AMiner sans dernier événement dans cet extrait. V8.1 présente 100 scores historiques et RF 20 lots archivés dans les projections bornées. |
| Investigation | Le dossier expose la preuve V8.1, le rapprochement temporel RF et Splunk et les évaluations GRC/BIA/OPA. Le contexte réel RISK-001 répond avec un score de 16, une criticité de 4, un RTO de 240 min et un RPO de 60 min. OPA expose classification, escalade et priorité. Une nouvelle décision OPA liée à un dossier éligible reste à vérifier. |
| SOAR | Connexion n8n `REACHABLE`, simulation seule, exécution interdite, revue de cinq minutes. Workflow V3.6 publié lors du déploiement. Son voyant Studio reste non vérifié sans la clé de lecture n8n. Les routes Studio refusent l'accès anonyme. Le compte `reviewer-demo` est déclaré administrateur. Une session authentifiée est nécessaire pour constater son affichage et tester la synchronisation sur un dossier ouvert. |
| Éligibilité | Aucun incident isolé ni compte rendu. Aucune évaluation V8.1 liée à une qualification dans le journal consulté. Aucune alerte RF DDoS qualifiée SOC dans la réponse API contrôlée. Remises maintenues suspendues. |

## Rotation Suricata

Le dépassement du plafond d'audit de 128 Mio a été corrigé par rotation du journal dans le laboratoire. L'archive `eve.json.20261219T194844994691Z` contient 138 557 039 octets et reste dans le répertoire des journaux. SHA-256 `1919b6464fa70c7a8c8282c6332e29f12b23d12796fc47d8f468979a0cd6097c`.

Le gestionnaire SOC lance un processus de rotation dédié avec `scripts/recette.ps1 -Action Demarrer`. Il contrôle la taille toutes les 60 s et déclenche une rotation à partir de 96 Mio. Il vérifie le montage local, le point de reprise Splunk et l'absence de reçu HEC en attente. Il renomme le fichier, commande sa réouverture à Suricata via le socket local, vérifie les deux identités de fichier et conserve l'archive non compressée. Le collecteur reprend la fin de l'archive s'il lui reste des octets à lire, puis avance sur le nouveau journal. Le capteur ne redémarre pas.

La garde d'audit de 128 Mio reste en place. Le marqueur bloque les fenêtres qui chevauchent la rotation. La reprise normale attend une fenêtre d'audit complète de 900 s après la borne, ainsi que la stabilisation et le recouvrement vérifié par l'audit. Si le marqueur reste `ROTATING`, conserver les deux fichiers et vérifier la réouverture et la reprise HEC avant toute nouvelle tentative. Les archives ne sont pas supprimées automatiquement.

Le 19 décembre à 20:04:52 UTC, l'audit a confirmé `OBSERVED_OVERLAP_STABLE` pour Suricata, sans erreur de lecture. Le point de reprise HEC suivait la nouvelle génération, sans reçu en attente. La revue V8.1 a retrouvé l'état `BELOW_THRESHOLD` sans blocage. `live_scoring_ready` est resté à `false`. La reprise technique ne fournit pas de dossier qualifié pour la recette SOAR.

## Recette intégrée restante

1. Obtenir trois dossiers distincts issus de preuves réelles, qualifiés et réévalués par GRC/BIA/OPA. Pour une remise, exiger l'approbation Studio persistée et `request_crisis_review`.
2. Après ces contrôles, se connecter avec le compte habilité dans **SOAR & OPA**, vérifier la connexion et lever la suspension. Transmettre les dossiers depuis Studio.
3. Dès `awaiting_approval`, approuver A et refuser B avec justification. Laisser C atteindre l'échéance sans décision. Vérifier les états `approved_simulation`, `rejected_by_human` et `expired`, ainsi que le refus d'une décision tardive.
4. Après rafraîchissement dans Studio, vérifier pour chaque dossier l'unicité de la remise, l'identité et la justification lorsqu'une décision existe, le couple `incident_id`/`event_id`, l'identifiant moteur et le compte rendu persisté. Vérifier `simulation=true` et `execution_allowed=false`. Une décision persistée dont le compte rendu manque constitue une recette incomplète.

Les résultats d'approbation, de refus et d'expiration proviennent jusqu'ici du banc automatisé. Aucun dossier n'a été créé artificiellement ni transmis pendant la clôture. La [procédure de déploiement](DEPLOIEMENT_V36.md) contient le contrôle SQLite de persistance des trois résultats.

## Studio — intervention du 19 décembre 2026, contrôle à 22 h 31 UTC

| Contrôle | Verdict | Preuve |
|---|---|---|
| Cause du 502 GRC | VALIDÉ | Lecture du dossier 1a4f9d021b… : la qualification `Web reconnaissance` provoquait un 404 du moteur à correspondance exacte. Trois autres dossiers ont produit une réponse conforme au schéma. Essais en lecture sans enregistrer d’évaluation. |
| Qualification et alerte | VALIDÉ en intégration isolée | Le registre alimente la recherche dans Studio. Le gateway refuse un libellé inconnu. Pour le portail et WEB Reconnaissance, la création exige qualification humaine, références, aperçu de la révision actuelle, gravité, confirmation et justification. Le bridge existant persiste qualification et alerte. Le journal Studio conserve l’identifiant retourné. Une répétition sur révision périmée est refusée. |
| Interface | VALIDÉ à 1440 × 960 | Compilation TypeScript/Vite, 13 vues en clair et sombre avec compte temporaire. Aucun débordement horizontal sur ces vues. Captures sous captures-studio-final. En-tête Investigation, identifiant copiable, cartes de décision, timeline et formulaire réorganisés. Mobile et saisie analyste réelle NON TESTÉS. |
| Déploiement | VALIDÉ | Bundle index-BKNQ4Z01.js servi sur 5173. Le remplacement initial du gateway a entraîné l’arrêt de ses services frères par le superviseur. Relance du groupe SOC par son worker, puis Etat et Verifier réussis. Neuf conteneurs actifs. OPA et pipeline répondent. bank_http_observed et live_scoring_ready restent faux au contrôle final. |
| SOAR technique | VALIDÉ | Moteur configuré, activé, paused=false observé, simulation=true, execution_allowed=false, délai 300 s. Connectivité REACHABLE. Lecture indépendante de la base n8n : version active ae47368f-503d-46f1-bd35-df9a203baa19 avec nœud de persistance du rapport. La sonde API retourne workflow_available=null. Aucune modification administrative de suspension pendant cette intervention. |
| Recette bout en bout avec remise effective | NON TESTÉ | Aucun identifiant de recette transmis. Aucun reçu n8n, verdict humain ou rapport réel produit. Les branches de transport isolé sont couvertes avec webhook simulé. La création de l’alerte WEB est testée, son enchaînement avec une décision finale applicable et un incident n’est pas établi. Le parcours existant de création isolée V8.1 repose sur une évaluation de préalerte qualifiée. L’espace synthétique de bout en bout dans Studio reste à réaliser. |

Tests ciblés : première série Python 205 réussis et un ignoré. Deuxième série 31 réussis et une assertion de formulation en échec. Après harmonisation du motif de blocage et ajout de deux tests, les six tests du fichier concerné passent. Tests React de revue et de rafraîchissement : 16 réussis. Les contrôles automatisés utilisent des identités de test. La recette visuelle utilise un gateway de test local avec accès en lecture aux données du laboratoire.

Fichiers source modifiés : app/prealert_panel.py, frontend_gateway/workflow.py, frontend/src/Actions.tsx, frontend/src/App.tsx, frontend/src/styles.css, frontend/check.mjs et tests/test_v34c_soc_decision.py. Livrables : frontend/dist, captures-studio-final et le présent document.

Depuis le dépôt, utiliser `pwsh -File scripts/recette.ps1 -Action Etat` puis `pwsh -File scripts/recette.ps1 -Action Verifier`. Le démarrage habituel utilise `pwsh -File scripts/recette.ps1 -Action Demarrer`.

Dans Studio, se connecter personnellement avec reviewer-demo. Ouvrir Investigation, choisir un dossier, consulter sa fenêtre et ses preuves, puis enregistrer une note ou une qualification. Pour le dossier au libellé invalide, sélectionner un type du registre uniquement si les preuves le justifient. Évaluer ensuite GRC/BIA/OPA avec gravité et justification. La création d’alerte demande une confirmation distincte. Dans SOAR, ouvrir Administration SOAR puis Tester la connexion. Vérifier séparément la connectivité et la publication. La décision humaine dans le laboratoire appartient au titulaire du compte.

## V4.0 — suivi de reprise
Contrôles initiaux Etat et Verifier réussis. L’API d’évaluation finale accepte déjà les alertes ALT-LIVE avec vérification de leur qualification persistée. Le gateway précédent réservait son action SOC aux alertes RF DDoS. Le statut Alerte SOC associée termine le traitement dans Investigation.
Gateway V4 enregistré : traitement SOC révisionné, évaluation finale, comparaison de décision avant approbation et dossiers de recette séparés dans studio-soc/operations.sqlite3. Validation en cours.
Cas ALT-LIVE confirmé à la lecture via le bridge et le moteur final : critical / request_crisis_review / human_approval_required=true / execution_allowed=false. Deux tests SOC de recette isolée réussis. Approbation désormais centralisée dans le SOC.

### Livraison et reprise V4.0

**VALIDÉ** — Depuis Investigations, « Ouvrir dans le SOC » sélectionne l’identifiant associé. Le gateway lit la qualification et les preuves du journal. Le dossier demandé répond HTTP 200 au contrôle authentifié avec identité de test. Son statut SOC initial est « À traiter ». Son évaluation technique en lecture a produit request_crisis_review. Aucune décision d’analyste n’a été enregistrée sur ce dossier pendant la recette.

**VALIDÉ en intégration isolée** — Exercices WEB et DDoS, qualification, création d’alerte synthétique, prise en charge, évaluation finale, escalade refusée ou permise, refus humain de création, nouvelle évaluation, approbation de test, persistance du lien et rejeu idempotent. Une création exige la concordance de la décision réévaluée et la politique isolée. Les anciens endpoints de création depuis une préalerte ou une prévisualisation RF redirigent désormais le traitement vers le SOC par refus HTTP 409. Le dossier Incident Manager donne accès à la remise SOAR explicite. La clôture du dossier SOC lié à un incident exige la présence du rapport.

**VALIDÉ techniquement** — 11 tests Python ciblés et 16 tests React. TypeScript et Vite réussis, bundle index-BdOohitL.js servi sur 5173, nouvelle route protégée HTTP 401 sans session. Etat et Verifier réussis après disponibilité du groupe SOC supervisé (API, Studio et Streamlit). Neuf conteneurs actifs. Les capteurs et modèles ont continué à fonctionner. Sonde administrative avec identité dédiée : REACHABLE, délai 300 secondes, simulation active, execution_allowed=false, paused=false. Version publiée n8n ae47368f-503d-46f1-bd35-df9a203baa19 vérifiée dans le stockage n8n. La sonde HTTP seule conserve workflow_available=null. Aucune modification du workflow.

**Interface** — Pages SOC, BIA et OPA dans la navigation. La sélection, la révision du brouillon et les identifiants de requête sont conservés lors des lectures périodiques du dossier SOC. Captures : captures-studio-v40, 16 pages dans chaque thème, 1440 × 960, aucun débordement horizontal détecté. Affichage mobile NON TESTÉ.

**BLOQUÉ pour la recette humaine** — Aucune approbation réelle au nom de reviewer-demo. Aucun reçu de remise V4, rapport final réel ou durée d’expiration constatée sur n8n. Les décisions du transport sont testées avec webhook simulé. Dans Studio : SOC → Recette isolée → nouveau signal DDoS → qualifier → créer l’alerte → évaluer → demander une escalade → approuver la création si justifiée → ouvrir l’incident → transmettre → revue humaine dans SOAR. Pour tester les trois issues utiliser trois dossiers distincts et approuver, refuser ou laisser expirer. Le scénario WEB permet de vérifier la branche sans escalade. Vérifier la corrélation du rapport avant clôture.

Sources modifiées : frontend_gateway/soc_operations.py, frontend_gateway/workflow.py, frontend/src/Soc.tsx, frontend/src/App.tsx, frontend/src/Actions.tsx, frontend/check.mjs, tests/test_v40_soc.py, tests/test_v81_prealert_react.cjs, tests/test_v81_react_refresh.cjs. Livrables : frontend/dist, captures-studio-v40 et ce rapport. Nouvel historique SOC dans data/integration128/studio-soc/operations.sqlite3 ; aucune migration des anciens historiques. Les tests historiques V3.4.D qui attendent la création directe depuis une préalerte décrivent le comportement antérieur et n’ont pas été rejoués dans cette recette.

Commandes depuis la racine : `pwsh -File scripts/recette.ps1 -Action Etat`, `pwsh -File scripts/recette.ps1 -Action Verifier`, `npm.cmd --prefix frontend run build`.
