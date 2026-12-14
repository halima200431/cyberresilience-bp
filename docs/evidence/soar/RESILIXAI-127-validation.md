# RESILIXAI-127 — Bilan final documentaire du Sprint 3

**Note de version :** les premières recettes ci-dessous concernent le workflow
au commit `157765a`. L'extension backend et sa recette réelle du 14 décembre
complètent désormais ce bilan : **recette technique de RESILIXAI-155 réussie,
sous réserve de validation collective**. Le POST de décision refuse toujours les
identités non vérifiées et le handoff reste bloqué. Les états, durées et IDs exacts
figurent dans la [preuve backend/SOAR](RESILIXAI-155-159-160-backend-validation.md).
Cette nouvelle recette est distincte des confirmations manuelles antérieures.

Consolidation : 14 décembre 2026. Branche : `feature/soar-integration-sprint3`.
Cette date est celle de la mise à jour documentaire ; les heures exactes des
essais manuels ne sont pas fournies. Aucun statut Jira n'a été modifié.

**Bilan : workflow local réimporté et parcours humains confirmés dans n8n 2.49.9 ;
US partiellement satisfaite.** La transmission et la persistance effective des
décisions dans FastAPI et l'identité individuelle vérifiée restent absentes.
Le dispatch après création explicite est désormais techniquement recetté ;
cela ne clôture pas toute l'US ni RESILIXAI-159/160.

## Complément de recette réelle RESILIXAI-155 — 14 décembre 2026

Le relevé HTTP/SQLite est fourni par l'utilisatrice ; le dispatch vers n8n et le
formulaire fonctionnel sont confirmés manuellement. Aucune observation directe
de l'agent, capture ou transcription brute supplémentaire n'est revendiquée.

- `INC-S3-DISPATCH-4dda1bfc` : HTTP 201, accepted/acknowledged, error_code=None,
  dispatch de 3,479 secondes, rejeu identique HTTP 200.
- `INC-S3-HIGH-640b8216` : escalation_required=false, soar_payload=null ;
  tentative de création de revue de crise non critique HTTP 422.
- `INC-S3-FAIL-fd3fee56`, webhook indisponible : HTTP 201, incident conservé,
  failed/dispatch_failed, SOAR_HTTP_ERROR, échec après 1,083 seconde ; rejeu HTTP 200.
- Après redémarrage de FastAPI : les incidents critique et en échec sont toujours
  consultables, et leurs rejeux retournent chacun HTTP 200.
- Audit SQLite final : exactement une réservation dispatching par incident,
  pour le critique et l'incident en échec.

La réservation unique sur ces cas ne prouve pas une garantie générale de
traitement exactement une fois dans n8n. La création explicite reste nécessaire
et aucune reprise automatique après livraison incertaine n'est disponible.
La validation collective de la recette technique reste à obtenir ; aucun statut
Jira n'est modifié. Les 600 tests ne sont pas relancés pour cette finalisation.

## Provenance des résultats et niveau de preuve

Les essais réels ci-dessous sont rapportés par l'utilisatrice après réimportation
du workflow corrigé. L'agent n'a pas assisté à ces nouvelles exécutions. Le message
de l'utilisatrice fournit un relevé des résultats, sans sorties PowerShell brutes,
captures, identifiants d'exécution ou journaux supplémentaires à joindre.
Aucun de ces artefacts n'est inventé.

| Référence | Source | Portée |
|---|---|---|
| A | Sorties automatisées obtenues précédemment par l'agent | 73 tests SOAR ; 537 tests applicatifs réussis, 2 ignorés, 27 sous-tests réussis avec option OPA live ; détails dans la preuve du correctif |
| P | Résultats des sorties PowerShell rapportés par l'utilisatrice | Statuts HTTP et champs de décision ci-dessous ; relevé fourni, pas de transcription brute disponible |
| M | Confirmation manuelle explicite de l'utilisatrice | Ouverture du formulaire, approbation, rejet et expiration ; ne vaut pas audit nominatif ni preuve de persistance backend |
| I | Confirmation de l'intégration locale par l'utilisatrice | FastAPI/GRC/OPA et réimportation dans n8n 2.49.9 ; aucun dispatch automatique déduit |
| A2 | Régression automatisée de l'extension backend, déjà exécutée | 600 réussis, 2 ignorés, 27 sous-tests réussis ; inclut 73 tests SOAR et 63 nouveaux tests backend |
| P2 | Relevé réel du 14 décembre communiqué par l'utilisatrice | HTTP 201/200/422, états/durées SQLite, consultation et rejeux après redémarrage, audit d'une réservation par incident |
| M2 | Confirmation manuelle de l'utilisatrice pour la nouvelle recette | Dispatch automatique critique vers n8n et formulaire fonctionnel ; ne prouve pas une décision backend authentifiée |

### Essais réels après réimportation

| Essai | Résultat fourni | Source / limite |
|---|---|---|
| Intégration FastAPI/GRC/OPA | Réussie | I : intégration locale rapportée ; aucun nouveau journal brut |
| Webhook critique | HTTP 200 et ACK JSON conforme | P : réception et réponse initiale, pas une décision humaine |
| Ouverture du formulaire corrigé | Réussie | M : confirmation de l'utilisatrice ; l'erreur du Wait n'est plus signalée après réimportation |
| Approbation humaine | Réussie | M : validation locale, aucune identité individuelle vérifiée ni décision FastAPI persistée |
| Rejet humain | Réussi | M : rejet local confirmé ; pas de nouvel export de résultat final |
| Incident high | escalation_required=false, recommended_action=request_analyst_review, soar_payload=null | P : décision backend sans proposition de crise ; ce relevé ne prouve pas à lui seul un parcours high complet dans n8n |
| Payload incomplet | HTTP 422, VALIDATION_ERROR et détails des champs manquants | P : noms et contenu exacts des détails non reproduits, car non fournis |
| Expiration après cinq minutes | Réussie | M : confirmation de l'utilisatrice ; pas d'horodatages bruts supplémentaires |

Les approbations et rejets manuels ne sont pas présentés comme des sorties
PowerShell observées par l'agent. L'intégration locale réelle ne signifie ni
activation d'une procédure bancaire réelle, ni livraison des décisions au backend.

## Fichiers de référence de l'orchestration initiale

| Référence | Fichier | Contenu |
|---|---|---|
| W | [incident-intake.json](../../../soar/workflows/incident-intake.json) | Workflow corrigé, 27 nœuds ; 21 nœuds Sprint 2 conservés ; handoffs initial et final séparés |
| T | [test_soar_workflow.py](../../../tests/test_soar_workflow.py) | 73 tests SOAR, dont quatre contrôles structurels |
| R | [soar_workflow_runner.cjs](../../../tests/soar_workflow_runner.cjs) | Simulateur des sources Code et expressions du véritable export |
| D | [sprint3-orchestration.md](../../soar/sprint3-orchestration.md) | Contrats, flux, validation locale et limites |
| C | [continuity-recovery-scenario.md](../../soar/continuity-recovery-scenario.md) | Scénario bancaire fictif documentaire |
| L | [soar/README.md](../../../soar/README.md) | Section Sprint 3 et résultats consolidés |
| B | Ce bilan | Provenance, neuf sous-tâches et critères restant non satisfaits |
| F | [Correctif Wait](RESILIXAI-127-wait-graph-fix.md) | Reproduction du cycle, correction, tests et retour de recette réelle |

La finalisation documentaire initiale ne modifiait que L, D, C, B et F. Le JSON W et les tests T/R
sont repris des travaux précédents, sans modification fonctionnelle ni nouvelle
exécution des tests. Aucun fichier FastAPI, GRC/OPA, schéma JSON ou Docker n'est
modifié. Aucun commit, push, merge ni publication n'est effectué.

## Bilan des neuf sous-tâches

Les appréciations ci-dessous sont documentaires, sans transition Jira ni
validation collective supposée. Un résultat local ne clôture pas un critère absent.

| Ticket | Bilan et fichiers | Preuves disponibles | Limites / critères non satisfaits |
|---|---|---|---|
| **154 — Réutiliser et adapter le workflow Sprint 2** | Adaptation locale validée ; W, T, R, D, L, F | A : graphe acyclique et aucun Respond après Wait ; I/M : réimport et ouverture du formulaire réussis | Portée locale n8n 2.49.9 ; aucune validation de production |
| **155 — Connecter le webhook aux incidents FastAPI** | **Recette technique réussie sous réserve de validation collective** ; extension backend et preuve liée en tête | P2/M2 : dispatch critique et formulaire fonctionnel, high rejeté, échec conservé, rejeux 200, persistance et audit après redémarrage | Création explicite nécessaire ; pas de garantie générale de traitement exactement une fois dans n8n ; aucune reprise automatique après livraison incertaine |
| **156 — Exploiter identifiant incident et décision GRC/OPA** | Consommation et corrélation mises en œuvre sans calcul de risque n8n ; W, T, D | A : refus des incohérences ; P : décision high avec soar_payload=null ; I : intégration locale | Pas de lecture d'un snapshot GRC/OPA déjà persisté ; idempotence persistante non garantie |
| **157 — Exploiter BIA et recommandations GRC** | Enrichissement et présentation implémentés ; W, T, D, C | A : valeurs BIA/GRC et niveaux contrôlés ; I/M : intégration et accès au formulaire confirmés | Pas de relevé manuel champ par champ fourni ; objectifs BIA hypothétiques |
| **158 — Déclencher la revue selon l'escalade** | Branches conditionnelles validées dans le périmètre local ; W, T, R, D | M2 : dispatch critique et formulaire fonctionnel ; P2 : high sans proposition SOAR et création rejetée en 422 ; A : non-escalade du graphe | Création d'incident explicite ; aucune activation réelle ni identité vérifiée déduite |
| **159 — Validation humaine PCA/PRA simulée** | **Partielle** ; W, T, R, D, F | M : approbation, rejet, expiration après cinq minutes réussis ; A : justification et dates UTC validées | Identité individuelle non vérifiée, identity_verified=false ; attribution nominative et audit durable non satisfaits |
| **160 — Transmettre statuts, décisions, dates et erreurs au backend** | **Partielle, non terminée** : états de livraison backend persistés et handoff humain bloqué | P2 : états de livraison et audit SQLite persistants ; A2 : primitives internes de décisions testées avec fixtures ; delivery_status=not_sent pour le handoff | Aucune décision humaine authentifiée reçue/persistée par HTTP, aucun callback de statut/expiration ni consultation publique de décision |
| **165 — Tester escalade, absence d'escalade, rejet et erreur** | Parcours automatisés et recettes locales documentés ; T, R, B, F et preuve backend | A2 : 600 réussis, 2 ignorés, 27 sous-tests ; P2/M2 : recette réelle 155 du 14 décembre | Pas de validation d'identité individuelle ni de réception backend des décisions humaines ; aucun artefact manuel inventé |
| **166 — Scénario de continuité/reprise bancaire fictif** | Livrable documentaire préparé ; C, D, L, B | Scénario corrélé au golden-path, BIA et parcours validés | Aucun exercice de reprise réel ni mesure RTO/RPO ; aucune procédure PCA/PRA réelle exécutée |

## Limites restantes

- **Transmission et persistance :** `backend_handoff` prépare des données locales.
  `transmission_allowed=false` et `delivery_status=not_sent`. Ni accusé initial
  ni approbation locale ne prouvent une décision enregistrée dans FastAPI.
- **Identité :** les credentials Basic Auth partagés ne vérifient pas une
  personne individuellement. Aucun decider_id vérifié n'est inventé.
- **Dispatch :** après création explicite, le dispatch automatique a été
  techniquement recetté sur les cas du 14 décembre, sous réserve de validation
  collective. Aucune création automatique depuis les évaluations SOC n'est ajoutée.
  Il n'existe ni garantie générale de traitement exactement une fois dans n8n,
  ni reprise automatique après livraison incertaine.
- **Confidentialité pendant l'exécution :** le token du webhook peut rester
  visible dans les données d'une exécution active, notamment pendant le Wait.
  L'absence de token dans les fichiers versionnés ne supprime pas cette limite.
  Les URL de reprise sont également privées et ne doivent pas être partagées.
- **Conservation et audit :** l'export conserve saveDataErrorExecution=none,
  saveDataSuccessExecution=none, saveManualExecutions=false et
  saveExecutionProgress=false. Cette configuration réduit les historiques
  disponibles ; elle ne garantit ni effacement physique, ni journal d'audit
  immuable, ni confidentialité des données encore actives. La disparition d'une
  exécution de l'interface ne prouve pas sa suppression physique.
- **Continuité simulée :** les objectifs RTO/RPO restent hypothétiques. Aucun
  résultat de formulaire ne permet une activation PCA/PRA réelle.

## Résultats automatisés conservés, sans réexécution

Le dernier résultat applicable est celui de l'extension backend :
**600 tests applicatifs réussis, 2 ignorés et 27 sous-tests réussis**, dont
73 tests SOAR et 63 nouveaux tests backend, avec RESILIX_LIVE_OPA=true.
Les tests du graphe restent simulés ; seuls les tests sélectionnant le client
live consultent OPA réel. Les sorties et commandes précédemment exécutées sont
conservées dans F et la preuve backend/SOAR liée en tête. Aucun test n'est relancé
pour cette mise à jour documentaire ; seul `git diff --check` est exécuté après modification.

## Contrôle historique des fichiers de l'orchestration initiale

Les huit fichiers W, T, R, D, C, L, B et F ont été contrôlés : recherche de secrets
littéraux, références de credentials d'instance, données épinglées/exportées
et URL privées de formulaire. Aucune occurrence réelle n'a été détectée dans
ce périmètre. Le JSON ne contient aucune référence de credential d'instance.
Les deux marqueurs du simulateur sont explicitement synthétiques : valeur de
test et URL du domaine réservé example.invalid. Les noms de mécanismes
d'authentification et les expressions dynamiques de reprise ne sont pas des
credentials ou liens privés littéraux.

Les empreintes SHA-256 du workflow et des deux fichiers de tests sont identiques
avant/après cette finalisation documentaire. Aucun journal brut d'exécution,
capture ou autre artefact manuel n'est ajouté. Ce contrôle des fichiers ne
garantit pas la confidentialité du token dans une exécution active.
Les contrôles Git de remise sont `git diff --check` et `git status --short` ;
ils ne réalisent aucun commit.

## Résultats historiques exécutés le 13 décembre

Environnement : Python du `.venv`, Node.js local, OPA existant sur
`http://127.0.0.1:8181`. Les modèles RF des tests API et les bases SQLite sont
synthétiques/temporaires. Aucun secret réel n'est inclus dans les fixtures.

| Vérification | Résultat observé |
|---|---|
| État initial, `python -m pytest tests/ -q` | **462 passed, 4 skipped, 27 subtests passed**, 2 warnings |
| Première suite SOAR, `python -m pytest tests/test_soar_workflow.py -q` | **67 passed**, avant les deux contrôles supplémentaires d'état pending et de format du risque |
| Régression intermédiaire sans option live | **529 passed, 4 skipped, 27 subtests passed**, 2 warnings |
| Suite ciblée GRC/API/OPA/SOAR avec option live, avant les deux derniers contrôles | **188 passed**, 2 warnings |
| **Régression finale complète avec option live** | **533 passed, 2 skipped, 27 subtests passed**, 2 warnings, 51,37 s |
| Intégrité du workflow | 26 nœuds ; les 21 IDs d'origine conservés ; un seul nœud HTTP ; credentials non exportés ; active=false |
| `git diff --check` | Aucun défaut de whitespace ; Git signale seulement sa conversion habituelle LF→CRLF sur le README |

Commande finale, exécutée avec l'accès réseau local autorisé :

```powershell
$env:RESILIX_LIVE_OPA = 'true'
.venv\Scripts\python.exe -m pytest tests/ -q
Remove-Item Env:RESILIX_LIVE_OPA
```

Le passage de 462 à 533 succès correspond à **69 nouveaux tests** et à
**deux tests live existants réactivés**. Les deux tests encore ignorés concernent
les fichiers locaux E0 de validation et l'absence du CLI OPA dans PATH.
Le serveur HTTP OPA est, lui, accessible. Les deux avertissements existants
concernent OpenTelemetry et la transition Starlette vers httpx2.

Deux essais initiaux non concluants sont conservés dans le bilan :

- `python -m pytest -q` depuis la racine : dix erreurs de collecte dans les
  expériences IA, dont PyTorch/modules expérimentaux absents. La régression
  applicative documentée se lance dans `tests/` ; aucune dépendance IA n'a été ajoutée.
- Premier essai des tests live dans le bac à sable : deux échecs 503 à cause de
  l'accès à OPA local bloqué. Le même périmètre, puis la régression finale, passent
  avec l'accès local autorisé. Aucun changement OPA n'a été nécessaire.


## Validation finale du Sprint 3

Date : 14 decembre 2026.

Branche : feature/soar-integration-sprint3.

Commit fonctionnel final : 6a80c00.

### Tests automatises rapportes

| Suite | Reussis | Echecs | Ignores |
| --- | --- | --- | --- |
| Workflow SOAR | 147 | 0 | 0 |
| Application tests/ | 682 | 0 | 4 |

La suite applicative comprend egalement 27 sous-tests reussis.

La suite SOAR est incluse dans la suite applicative.
Les deux nombres ne doivent pas etre additionnes.

La commande pytest lancee a la racine presente 10 erreurs
de collecte dans les suites experimentales IA, liees
a torch et aux imports experimentaux.

### Validations manuelles

| Scenario | Resultat |
| --- | --- |
| Reception incident critique | Valide |
| Escalade OPA | Validee |
| Incident non critique | Absence d'escalade validee |
| Approbation individuelle | Validee |
| Rejet individuel | Valide |
| Expiration | Validee |
| Persistance backend | Validee |
| Synchronisation finale | Validee |
| Verify Final Status | Succes confirme par l'utilisatrice |

La derniere validation reelle a ete effectuee sur
une copie temporaire du workflow final.

L'utilisatrice a confirme :
- Le statut expired dans FastAPI.
- Le code APPROVAL_EXPIRED.
- execution_allowed=false.
- L'execution reussie du noeud Verify Final Status.

Cette derniere preuve repose sur une confirmation manuelle,
sans capture supplementaire jointe a cette section.

### Securite et limites

Les tests automatises couvrent notamment les reponses
incoherentes, les identifiants incorrects, les decisions
non autorisees et les invariants de simulation.

Le prototype ne constitue pas un systeme de production.

Les limites concernent notamment :
- L'authentification locale de demonstration.
- La confidentialite des executions n8n.
- La retention des traces.
- L'absence de garantie exactly-once.
- L'environnement des suites experimentales IA.

Aucune action reelle de continuite ou de reprise
n'a ete executee.

