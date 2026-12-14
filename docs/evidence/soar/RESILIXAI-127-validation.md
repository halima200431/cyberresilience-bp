# RESILIXAI-127 — Bilan final documentaire du Sprint 3

Consolidation : 14 décembre 2026. Branche : `feature/soar-integration-sprint3`.
Cette date est celle de la mise à jour documentaire ; les heures exactes des
essais manuels ne sont pas fournies. Aucun statut Jira n'a été modifié.

**Bilan : workflow local réimporté et parcours humains confirmés dans n8n 2.49.9 ;
US partiellement satisfaite.** La transmission et la persistance effective des
décisions dans FastAPI, l'identité individuelle vérifiée et le dispatch automatique
restent absents. Ces critères ne sont pas déclarés terminés.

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

## Fichiers à versionner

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

Cette finalisation ne modifie que L, D, C, B et F. Le JSON W et les tests T/R
sont repris des travaux précédents, sans modification fonctionnelle ni nouvelle
exécution des tests. Aucun fichier FastAPI, GRC/OPA, schéma JSON ou Docker n'est
modifié. Aucun commit, push, merge ni publication n'est effectué.

## Bilan des neuf sous-tâches

Les appréciations ci-dessous sont documentaires, sans transition Jira ni
validation collective supposée. Un résultat local ne clôture pas un critère absent.

| Ticket | Bilan et fichiers | Preuves disponibles | Limites / critères non satisfaits |
|---|---|---|---|
| **154 — Réutiliser et adapter le workflow Sprint 2** | Adaptation locale validée ; W, T, R, D, L, F | A : graphe acyclique et aucun Respond après Wait ; I/M : réimport et ouverture du formulaire réussis | Portée locale n8n 2.49.9 ; aucune validation de production |
| **155 — Connecter le webhook aux incidents FastAPI** | Interface locale validée, intégration automatique partielle ; W, T, R, D | P : critique HTTP 200/ACK conforme, incomplet HTTP 422 ; I : FastAPI/GRC/OPA fonctionne | Dispatch automatique backend→n8n absent ; ne pas déclarer ce critère terminé |
| **156 — Exploiter identifiant incident et décision GRC/OPA** | Consommation et corrélation mises en œuvre sans calcul de risque n8n ; W, T, D | A : refus des incohérences ; P : décision high avec soar_payload=null ; I : intégration locale | Pas de lecture d'un snapshot GRC/OPA déjà persisté ; idempotence persistante non garantie |
| **157 — Exploiter BIA et recommandations GRC** | Enrichissement et présentation implémentés ; W, T, D, C | A : valeurs BIA/GRC et niveaux contrôlés ; I/M : intégration et accès au formulaire confirmés | Pas de relevé manuel champ par champ fourni ; objectifs BIA hypothétiques |
| **158 — Déclencher la revue selon l'escalade** | Branches conditionnelles validées dans le périmètre local ; W, T, R, D | M : formulaire critique ouvert ; P : high sans escalade backend ; A : non-escalade du graphe | Pas de preuve fournie d'un parcours high complet dans le runtime n8n ; dispatch automatique absent |
| **159 — Validation humaine PCA/PRA simulée** | **Partielle** ; W, T, R, D, F | M : approbation, rejet, expiration après cinq minutes réussis ; A : justification et dates UTC validées | Identité individuelle non vérifiée, identity_verified=false ; attribution nominative et audit durable non satisfaits |
| **160 — Transmettre statuts, décisions, dates et erreurs au backend** | **Non terminée : préparation seule** ; W, T, D | A : corps HumanDecisionRequest et erreurs conformes, états initiaux/finaux préparés ; delivery_status=not_sent | Aucune transmission ni persistance effective de décision dans FastAPI ; endpoint/contrat de statuts-erreurs et authentification individuelle manquants |
| **165 — Tester escalade, absence d'escalade, rejet et erreur** | Parcours automatisés couverts et recette locale complétée selon P/M/I ; T, R, B, F | A : 73 tests SOAR, 537 succès applicatifs, 2 ignorés, 27 sous-tests ; P/M : essais réels listés ci-dessus | Aucune validation de livraison/persistance backend ni d'identité réelle ; pas de capture ou journal manuel inventé |
| **166 — Scénario de continuité/reprise bancaire fictif** | Livrable documentaire préparé ; C, D, L, B | Scénario corrélé au golden-path, BIA et parcours validés | Aucun exercice de reprise réel ni mesure RTO/RPO ; aucune procédure PCA/PRA réelle exécutée |

## Limites restantes

- **Transmission et persistance :** `backend_handoff` prépare des données locales.
  `transmission_allowed=false` et `delivery_status=not_sent`. Ni accusé initial
  ni approbation locale ne prouvent une décision enregistrée dans FastAPI.
- **Identité :** les credentials Basic Auth partagés ne vérifient pas une
  personne individuellement. Aucun decider_id vérifié n'est inventé.
- **Dispatch :** l'envoi automatique des incidents depuis FastAPI vers n8n reste
  absent. Les tests locaux ne prouvent pas un déclenchement automatique de bout en bout.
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

Le dernier résultat applicable est celui du correctif du 14 décembre :
**73 tests SOAR réussis**, puis **537 tests applicatifs réussis, 2 ignorés et
27 sous-tests réussis**, avec RESILIX_LIVE_OPA=true pour la suite applicative.
Les tests du graphe restent simulés ; seuls les tests sélectionnant le client
live consultent OPA réel. Les sorties et commandes précédemment exécutées sont
conservées dans F. Aucun test n'est relancé pour cette mise à jour documentaire.

## Contrôle des fichiers destinés au commit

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

