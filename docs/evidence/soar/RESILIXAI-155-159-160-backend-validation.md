# RESILIXAI-155/159/160 — Validation backend/SOAR

Branche : `feature/soar-integration-sprint3`. Base : `157765a`.
L'[analyse préalable](../../soar/backend-integration-analysis.md) a été écrite
avant les changements des interfaces. L'arbre était propre au départ.

## Choix de périmètre confirmés

L'utilisatrice a explicitement choisi :

1. Conserver le refus des décisions jusqu'au choix d'un fournisseur d'identité.
2. Implémenter seulement les routes prévues et conserver le blocage du handoff.

Il n'existe donc aucune nouvelle authentification, aucun callback de statut,
aucun contrat d'expiration ou GET public de décision. Les schémas communs et le
workflow restent inchangés. Les tests de stockage des décisions ne prouvent
pas une identité humaine vérifiée et ne clôturent pas les critères 159/160.

## Recette réelle RESILIXAI-155 — 14 décembre 2026

**Recette technique réussie, sous réserve de validation collective.** Les
résultats ci-dessous sont le relevé HTTP/SQLite communiqué par l'utilisatrice.
Le dispatch automatique et le formulaire fonctionnel sont confirmés manuellement.
L'agent n'a pas assisté aux essais et ne dispose pas de nouvelles captures ou
transcriptions brutes à joindre ; aucun artefact supplémentaire n'est inventé.

| Cas | Résultat réellement rapporté |
|---|---|
| Critique `INC-S3-DISPATCH-4dda1bfc` | Création HTTP 201 ; dispatch automatique vers n8n et formulaire fonctionnel confirmés manuellement |
| SQLite du critique | dispatch_status=accepted, workflow_status=acknowledged, error_code=None |
| Durée du dispatch critique | 3,479 secondes |
| Rejeu identique du critique | HTTP 200 |
| High `INC-S3-HIGH-640b8216` | escalation_required=false, soar_payload=null |
| Tentative de création de revue de crise non critique | HTTP 422 |
| Webhook indisponible, `INC-S3-FAIL-fd3fee56` | Création HTTP 201 ; incident conservé |
| SQLite de l'incident en échec | dispatch_status=failed, workflow_status=dispatch_failed, error_code=SOAR_HTTP_ERROR |
| Durée avant échec | 1,083 seconde |
| Rejeu de l'incident en échec | HTTP 200 |
| Après redémarrage de FastAPI | Le critique et l'incident en échec restent consultables |
| Rejeu après redémarrage | HTTP 200 pour `INC-S3-DISPATCH-4dda1bfc` et `INC-S3-FAIL-fd3fee56` |
| Audit SQLite final | Exactement une réservation dispatching par incident, pour ces deux incidents |

Le statut HTTP précis renvoyé par le webhook indisponible n'est pas fourni.
Ce cas observé est failed/SOAR_HTTP_ERROR ; il n'est pas requalifié en timeout
ou en livraison unconfirmed. Les durées sont celles de ces essais, pas une
mesure générale de performance ni un engagement de service.

La réservation unique constatée dans l'audit atteste le comportement backend
sur ces cas ; elle ne constitue pas une garantie générale de traitement
exactement une fois dans n8n. La création explicite de l'incident reste nécessaire.
Aucune reprise automatique après livraison incertaine n'est ajoutée ni validée.
L'ACK et le formulaire fonctionnel ne prouvent ni attribution humaine vérifiée,
ni réception d'une décision humaine dans FastAPI : **159 reste non terminé et
160 partiel**. Aucun statut Jira ou accord collectif n'est supposé.

Cette finalisation modifie uniquement cinq documents existants : cette preuve,
`docs/soar/backend-soar-integration.md`, `docs/soar/sprint3-orchestration.md`,
`soar/README.md` et `docs/evidence/soar/RESILIXAI-127-validation.md`.
Aucun code fonctionnel n'est modifié et les 600 tests ne sont pas relancés.
Le seul contrôle exécuté après ces modifications est `git diff --check`.

## Réalisation et statut par ticket

| Ticket | Travail réalisé | Preuves disponibles | Limites restantes |
|---|---|---|---|
| **155** | Création/lecture, stockage avant dispatch, activation explicite, réservation unique et ACK strict ; **recette technique réussie sous réserve de validation collective** | Tests automatisés antérieurs ; recette réelle du 14 décembre : critique et formulaire, high rejeté en 422, échec conservé, rejeux 200 et consultation après redémarrage, une réservation par incident dans l'audit | Création explicite nécessaire ; aucune garantie générale de traitement exactement une fois dans n8n ; aucune reprise automatique après livraison incertaine |
| **159** | Modèles HumanDecisionRequest/HumanDecision stricts ; POST prévu mais toujours refusé sans identité vérifiée ; parcours humains n8n inchangés | 401 sans service token valide, 403 avec Bearer partagé et nom libre, aucune écriture HTTP ; schéma interdit expired et identité dans le corps | **Non terminé** : aucun fournisseur ni rôle individuel validé ; aucune approbation/rejet backend authentifié |
| **160** | SQLite additive, états de livraison et audit assaini ; primitives internes de décision/lecture, résultat final immuable et rejeu idempotent | Données relues après nouvelle instance FastAPI ; fixtures approved/rejected persistantes ; conflits et mauvaise transition refusés ; échec SQLite après ACK sans renvoi | **Partiel** : aucune décision humaine autorisée reçue, pas de retour de statut/expiration n8n, ni consultation publique de décision ; handoff bloqué |

Les états backend sont des états de livraison internes. Un ACK ne prouve ni
attente du formulaire ni approbation. L'expiration reste un résultat local n8n,
car le contrat humain ne permet que approved/rejected et aucun callback de
statut n'a été approuvé. Aucune donnée d'identité n'est inventée pour combler cet écart.

## Tests ciblés exécutés

```powershell
.venv\Scripts\python.exe -m pytest tests/test_soar_backend.py tests/test_soar_workflow.py -q
```

Première passe : **131 passed**, 2 warnings, en 59,62 s (58 nouveaux tests backend
et 73 tests SOAR existants). Une vérification supplémentaire de panne SQLite
après ACK a ensuite passé seule : **1 passed, 58 deselected**, en 19,47 s.

Après ajout de la validation des caractères de token de transport et de ses
quatre cas négatifs, le périmètre backend final a été rejoué :

```powershell
.venv\Scripts\python.exe -m pytest tests/test_soar_backend.py -q
```

Résultat final ciblé : **63 passed**, 2 warnings, en 39,15 s. Ce sont 63 nouveaux
tests. Les 73 tests du workflow existant restent distincts, sans changement de
source ou de graphe. La suite applicative complète est ensuite lancée une seule
fois avec l'option live, après ces vérifications ciblées.

## Régression applicative complète — une seule exécution

```powershell
$env:RESILIX_LIVE_OPA = 'true'
.venv\Scripts\python.exe -m pytest tests/ -q
Remove-Item Env:RESILIX_LIVE_OPA
```

Résultat : **600 passed, 2 skipped, 27 subtests passed, 2 warnings**, en 118,79 s.
Le passage de 537 à 600 correspond aux **63 nouveaux tests backend**. Les
73 tests SOAR existants sont inclus dans le total. Les deux tests ignorés
concernent les fichiers locaux E0 et l'absence du CLI OPA dans PATH ; le serveur
HTTP OPA est accessible. Les avertissements existants concernent OpenTelemetry
et Starlette/httpx2. Seuls les tests sélectionnant explicitement le client live
consultent OPA réel ; les 600 tests ne sont pas 600 intégrations réseau réelles.

Le premier contrôle OPA depuis le bac à sable a expiré ; le contrôle avec accès
local autorisé a renvoyé HTTP 200. La régression complète a été exécutée avec
cet accès autorisé, sans redémarrage ni modification du service OPA.

## Matrice des cas

Couverture des cas demandés :

- Critique et non critique : création sous décision OPA conforme ; aucune
  création/envoi de revue de crise pour low/medium/high.
- Approbation/rejet : parcours du workflow simulé et primitive de stockage
  testée avec ID fictif explicite, sans acceptation d'une identité HTTP.
- Expiration : parcours du Wait simulé et schéma qui refuse expired comme
  décision humaine ; aucune prétention de propagation d'expiration au backend.
- Identité non vérifiée : refus systématique, y compris avec token partagé
  valide et header de nom libre ; aucune décision écrite.
- Backend/n8n indisponibles : stockage en échec avant envoi et après ACK,
  erreurs réseau/5xx, réponses invalides et redirection refusée.
- Doublons : rejeu identique, conflit de contenu/identifiants, réservation
  concurrente, reprise après redémarrage et absence de second envoi.
- Persistance : incidents, états et fixtures de décisions relus par une nouvelle
  application sur le même SQLite temporaire ; aucune écriture de n8n en base.
- Graphe : tests structurels existants d'absence de cycle, handoff final terminal
  et aucun Respond to Webhook après Wait.
- Simulation : incident/schema strict, champs true/false imposés, aucune activation réelle.

## Portée des preuves

**Réel dans les tests :** FastAPI en mémoire, SQLite temporaire, transactions,
réouverture d'application et validation des contrats. Le serveur HTTP OPA local
a répondu 200 à son contrôle de santé avec accès local autorisé.

**Simulé :** réseau FastAPI→n8n via httpx.MockTransport, callback GRC de n8n
représenté par une requête TestClient, exécution du graphe/Wait par le simulateur
Node.js, IDs de décideurs des tests de stockage. Aucun fournisseur d'identité
réel n'a été implémenté ou validé.

**Recette locale réelle rapportée :** le nouveau chemin FastAPI→n8n et la
consultation des incidents après redémarrage sont désormais couverts par les
résultats du 14 décembre ci-dessus. Les confirmations manuelles antérieures
du formulaire au commit de base restent distinctes de cette nouvelle recette.

**Non validé :** authentification individuelle, réception des décisions et
callbacks de statut/expiration, consultation publique des décisions et reprise
automatique des livraisons incertaines. Aucune capture, URL de reprise ou sortie
brute supplémentaire n'est inventée. La
[procédure de reproduction](../../soar/backend-soar-integration.md) est conservée.

## Fichiers de l'implémentation précédente

| Fichier | Changement |
|---|---|
| `.env.example` | Dispatch désactivé par défaut ; aucun secret ajouté |
| `api/main.py` | Initialisation du stockage/client SOAR et enregistrement des routes prévues |
| `api/soc_grc.py` | Retour du callable existant pour réutilisation ; logique et effets de la route inchangés |
| `api/soar_schemas.py` | Modèles stricts correspondant aux contrats déjà prévus |
| `api/soar_repository.py` | Tables additives, réservations, audit et primitives de décisions |
| `api/soar_dispatch.py` | Transport local, ACK strict et erreurs assainies, sans retry automatique |
| `api/soar_routes.py` | POST/GET incident et POST décision bloqué faute d'identité |
| `tests/test_soar_backend.py` | 63 nouveaux tests de l'intégration compatible |
| `docs/soar/backend-integration-analysis.md` | Analyse préalable et décisions de périmètre |
| `docs/soar/backend-soar-integration.md` | Fonctionnement, limites et recette minimale réelle |
| Ce fichier | Preuves de validation et bilan des trois tickets |
| `docs/soar/sprint3-orchestration.md` | État backend actuel et limites restantes |
| `docs/soar/continuity-recovery-scenario.md` | Étape de création/dispatch mise à jour |
| `docs/evidence/soar/RESILIXAI-127-validation.md` | Relevé historique identifié comme tel, lien vers l'état actuel |
| `soar/README.md` | Entrée documentaire pour cette extension |

Les contrats communs, le JSON n8n, `api/database.py`, les modèles et politiques
GRC/OPA ne sont pas modifiés. La comparaison des fichiers partagés tient compte
de la normalisation habituelle LF/CRLF de Git sous Windows.
Aucun secret ou lien privé n'est ajouté aux preuves. Les mots de passe/tokens et
URL invalides dans les tests sont explicitement fictifs, notamment pour les
tests négatifs ; aucun credential d'instance n'est exporté.

Les traces SQLite n'ajoutent ni token, header, URL de transport/reprise, réponse
brute ni message d'exception de transport. Les états ambigus restent persistés
sans renvoi automatique. Cela ne garantit ni traitement exactement une fois
dans n8n ni confidentialité du token dans une exécution active du Wait.

## Contrôles de remise de l'implémentation précédente

- Quinze fichiers modifiés/ajoutés relus dans le périmètre du diff.
- Recherche de clés privées, tokens littéraux, JWT et URL sensibles : aucune
  occurrence réelle détectée ; sept correspondances de tests fictifs revues.
- Trente-trois liens documentaires locaux vérifiés, tous résolus.
- `git diff --check` réussi ; Git signale seulement la conversion habituelle
  LF→CRLF pour les documents existants. Les fichiers nouveaux ont aussi été
  contrôlés pour leurs fins de ligne et espaces terminaux.
- `git status --short` exécuté ; aucun contrat partagé, workflow, modèle ou
  fichier Docker modifié. Le workflow reste inactif avec ses 27 nœuds.

Aucun commit, push, merge, changement Jira, publication ou opération sur les
autres projets Docker n'est effectué.
