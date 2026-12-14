# RESILIXAI-127 — Correction du graphe Wait n8n

Date : 14 décembre 2026. Branche : `feature/soar-integration-sprint3`.
Cible : export n8n 2.49.9, non publié et `active=false`.

## Défaut réel signalé et reproduction automatisée

Constat utilisateur dans n8n réel : incident critique reçu, réponse HTTP 200
avec ACK conforme, puis erreur à l'ouverture du formulaire :
`Unused Respond to Webhook node found in the workflow`.
Ce constat initial provenait de l'utilisatrice. Après le correctif et la
réimportation dans n8n 2.49.9, elle confirme désormais l'ouverture réussie du
formulaire. L'agent n'a pas observé directement cette nouvelle session.

Avant correction, les trois nœuds de résultat humain rejoignaient
`Prepare Backend Handoff`, puis `Route Prepared State`. Ce routeur permettait
structurellement d'atteindre les trois réponses HTTP initiales. Le chemin vers
`Respond Accepted` revenait au Wait et créait un cycle.

Deux tests ajoutés **avant de modifier le JSON** ont échoué comme attendu :

```powershell
.venv\Scripts\python.exe -m pytest tests/test_soar_workflow.py -q -k "structural_cycles or reachable_after_human_wait"
```

Résultat : **2 failed, 69 deselected**. Ils détectaient le cycle et les nœuds
`Respond Accepted`, `Respond Dependency Error`, `Respond No Escalation`
accessibles depuis le Wait, indépendamment des valeurs de statut.

Les anciens tests exécutaient uniquement les branches choisies dans un simulateur.
Leur succès ne prouvait donc pas la compatibilité structurelle avec le formulaire
du runtime n8n. Cette limite corrige la lecture du bilan du 13 décembre.

## Correction appliquée

- Renommage de `Prepare Backend Handoff` en `Prepare Initial Backend Handoff`,
  avec conservation de son ID et de ses paramètres.
- Renommage de `Route Prepared State` en `Route Initial State`, avec conservation
  de son ID, de ses règles et des réponses HTTP cibles.
- Ajout de `Prepare Final Backend Handoff`, nœud Code terminal avec le même code
  de préparation que le handoff initial. Aucun lien sortant.
- Raccordement de `Record Approved Decision`, `Record Rejected Decision` et
  `Block Invalid Decision` exclusivement au handoff final.

Le handoff initial reçoit uniquement `Prepare Human Approval`,
`No Crisis Escalation`, `Prepare Unavailable Error` et
`Prepare Invalid Context Error`. Les états initiaux pending, non-escaladé et
d'erreur restent préparés avant leur réponse HTTP.

Le sous-graphe après le Wait contient exclusivement la validation humaine,
son routeur, les trois nœuds de résultat et le handoff final. Il ne rejoint plus
le routeur initial. Le workflow contient désormais **27 nœuds**.

Les IDs et paramètres des **26 nœuds existants** ont été comparés avant/après
par script et sont identiques, à l'exception des noms et notes explicatives
hors paramètres. Les validations, corps et codes HTTP, authentifications,
identifiants métier, dates UTC et informations BIA/GRC/OPA sont préservés.

Les quatre invariants de simulation restent imposés : `simulation=true`,
`human_approval_required=true`, `execution_allowed=false`,
`automatic_activation=false`. La justification humaine reste obligatoire.

`backend_handoff` reste une préparation locale : `identity_verified=false`,
`transmission_allowed=false`, `delivery_status=not_sent`. Aucun nouvel endpoint
n'est ajouté et aucun appel de décision/statut n'est émis. Le chemin de décision
déjà proposé dans les contrats reste une donnée préparée, non une interface
déclarée disponible.

## Tests automatisés du correctif

Quatre nouveaux tests, en complément des 69 tests SOAR existants :

1. Absence de cycle dans tout le graphe, tous types de connexion et ports inclus.
2. Aucun `Respond to Webhook` atteignable depuis `Wait - Human Approval`.
3. Handoff final terminal, destinations exactes des résultats humains et
   séparation des entrées/routage initiaux.
4. Équivalence du code de préparation des deux handoffs pour éviter leur divergence.

Les assertions des parcours existants vérifient aussi qu'après le Wait aucun
routeur initial ni réponse HTTP n'est exécuté, et que le dernier nœud est le
handoff final. Les corps `WebhookAck`, `HumanDecisionRequest` et `ErrorResponse`
restent validés par leurs schémas existants. La préparation pending et les
résultats humains sont vérifiés séparément.

```powershell
.venv\Scripts\python.exe -m pytest tests/test_soar_workflow.py -q
```

Résultat : **73 passed, 2 warnings**, en 40,68 s. Approbation, rejet, expiration,
saisie invalide, non-escalade, indisponibilité et incohérence des dépendances
sont couverts. Pour cette commande, OPA est simulé dans les tests API ordinaires.

OPA local a répondu **HTTP 200** à `/health` avec accès réseau local autorisé.
Le premier contrôle dans le bac à sable avait expiré ; aucun service n'a été
redémarré ou reconfiguré.

Régression applicative demandée, avec accès au serveur OPA local autorisé :

```powershell
$env:RESILIX_LIVE_OPA = 'true'
.venv\Scripts\python.exe -m pytest tests/ -q
Remove-Item Env:RESILIX_LIVE_OPA
```

Résultat : **537 passed, 2 skipped, 27 subtests passed, 2 warnings**, en 75,35 s.
Les quatre tests ajoutés expliquent le passage de 533 à 537 succès par rapport
au bilan live du 13 décembre. Les tests ignorés concernent les fichiers locaux
E0 et l'absence du CLI OPA dans PATH ; le serveur OPA HTTP fonctionne. Les deux
avertissements existants concernent OpenTelemetry et Starlette/httpx2.
Seuls les tests sélectionnant explicitement le client live consultent OPA réel ;
ce total ne signifie pas que tous les tests sont des intégrations réelles.

`git diff --check` est exécuté après les modifications documentaires ; les liens
locaux des documents modifiés sont également contrôlés.

## Portée des tests automatisés et retour de recette réelle

Les tests structurels inspectent le vrai fichier JSON. Les tests de parcours
exécutent ses sources Code et expressions dans le simulateur Node.js. FastAPI
est réel en mémoire avec SQLite temporaire ; le HTTP du workflow et le Wait
sont simulés. Les tests activant explicitement le client live utilisent OPA réel.
Ces tests seuls ne valident ni le chargement du formulaire ni la reprise du
moteur n8n réel ; les confirmations manuelles ci-dessous les complètent.

Lors de la phase automatisée, l'agent n'avait effectué aucune importation,
publication, soumission de formulaire réel ou modification de credential.
L'utilisatrice rapporte depuis une réimportation du workflow corrigé et les
résultats suivants. Consolidation documentaire le 14 décembre ; aucune heure
d'exécution exacte n'est fournie et aucun test n'est relancé ici.

| Essai réel | Résultat | Provenance |
|---|---|---|
| FastAPI/GRC/OPA | Intégration réussie | Résultat d'intégration rapporté par l'utilisatrice |
| Webhook critique | HTTP 200, ACK JSON conforme | Sortie PowerShell rapportée ; pas de transcription brute fournie |
| Formulaire corrigé | Ouverture réussie | Confirmation manuelle de l'utilisatrice |
| Approbation | Réussie | Confirmation manuelle de l'utilisatrice |
| Rejet | Réussi | Confirmation manuelle de l'utilisatrice |
| Incident high | escalation_required=false, recommended_action=request_analyst_review, soar_payload=null | Sortie PowerShell rapportée ; portée backend, pas un relevé complet du parcours n8n |
| Payload incomplet | HTTP 422, VALIDATION_ERROR et détails des champs manquants | Sortie PowerShell rapportée ; liste exacte des détails non fournie |
| Expiration après cinq minutes | Réussie | Confirmation manuelle de l'utilisatrice |

La résolution locale du défaut de formulaire est donc confirmée par l'utilisatrice,
sans capture, journal brut, ID d'exécution ou horodatage manuel inventé.
Une approbation locale ne prouve ni identité individuelle vérifiée, ni transmission
ou persistance de décision dans FastAPI. L'absence de dispatch automatique et
les limites de confidentialité/historique demeurent ; voir le
[bilan consolidé](RESILIXAI-127-validation.md).

Procédure conservée pour reproduire la recette locale sans publication :

1. Importer le JSON corrigé dans une **copie de test non publiée**, avec un chemin
   de webhook distinct et les credentials locaux associés.
2. Vérifier les 27 nœuds et l'absence de liaison du handoff final vers le routeur initial.
3. Préparer une alerte fictive enregistrée dans FastAPI et son incident corrélé,
   puis écouter le webhook de test. Vérifier HTTP 200 et les quatre champs ACK.
4. Ouvrir le formulaire du Wait depuis l'exécution de test ; vérifier l'absence
   du message `Unused Respond to Webhook node found in the workflow`.
5. Exécuter séparément approbation, rejet et expiration de cinq minutes ; vérifier
   le résultat terminal et `not_sent`. Vérifier aussi non-escalade et erreur.
6. Ne consigner que des résultats assainis : aucun token, header, credential,
   URL de reprise ou export brut d'exécution dans les preuves.

L'attribution humaine vérifiée, la réception backend des décisions/statuts,
l'idempotence persistante et l'audit durable restent les limites déjà documentées.
Ni ce correctif ni une approbation locale n'activent une procédure réelle PCA/PRA.

## Fichiers concernés par ce correctif

- `soar/workflows/incident-intake.json`
- `tests/test_soar_workflow.py`
- `soar/README.md`
- `docs/soar/sprint3-orchestration.md`
- `docs/evidence/soar/RESILIXAI-127-validation.md`
- Ce fichier de preuve.

Le simulateur reste inchangé. Aucun fichier FastAPI, GRC/OPA, schéma JSON ou
Docker n'est modifié. Aucun commit, push, merge ou publication n'est réalisé.
