# Intégration backend/SOAR — RESILIXAI-155, 159, 160

Base : commit `157765a` sur `feature/soar-integration-sprint3`.
L'[analyse préalable](backend-integration-analysis.md) précède les changements.
L'utilisatrice a choisi de conserver le refus des décisions tant qu'aucun
fournisseur d'identité n'est validé, et de limiter les routes aux contrats
existants. Aucun nouveau callback de statut ou mécanisme d'authentification
n'est introduit ; le handoff n8n reste bloqué et terminal.

## Validation réelle du 14 décembre 2026

**La recette technique de RESILIXAI-155 est réussie, sous réserve de validation
collective.** L'utilisatrice rapporte la création critique
`INC-S3-DISPATCH-4dda1bfc` en HTTP 201, puis son rejeu en HTTP 200. Elle confirme
manuellement le dispatch automatique et le formulaire fonctionnel. SQLite indique
accepted/acknowledged, error_code=None ; durée rapportée : 3,479 secondes.

Pour `INC-S3-HIGH-640b8216`, escalation_required=false et soar_payload=null ;
la tentative de création de revue de crise non critique retourne HTTP 422.
Avec webhook indisponible, `INC-S3-FAIL-fd3fee56` est créé et conservé en HTTP 201,
avec failed/dispatch_failed et SOAR_HTTP_ERROR après 1,083 seconde. Son rejeu
retourne HTTP 200.

Les deux incidents persistés restent consultables après redémarrage de FastAPI,
et leurs rejeux retournent chacun HTTP 200. L'audit SQLite final compte exactement
une réservation dispatching par incident. Il s'agit de résultats HTTP/SQLite
rapportés par l'utilisatrice, distincts de ses confirmations manuelles ; aucune
capture ou transcription brute supplémentaire n'est fournie ou inventée.
Le [relevé détaillé](../evidence/soar/RESILIXAI-155-159-160-backend-validation.md)
conserve les états exacts. Les 600 tests antérieurs ne sont pas relancés.

Cette recette ne clôture pas 159/160, ne dispense pas de créer explicitement
l'incident et ne garantit pas un traitement exactement une fois dans n8n.
Aucune reprise automatique après livraison incertaine n'est introduite.

## Routes implémentées et responsabilités

| Route | Comportement |
|---|---|
| POST `/api/v1/incidents` | Bearer de service ; Incident strict de 12 champs ; 201 création, 200 rejeu identique, 409 conflit ; persistance avant un éventuel envoi |
| GET `/api/v1/incidents/{incident_id}` | Bearer de service ; Incident strict, sans ajout de champs de statut ou de décision ; 404 si inconnu |
| POST `/api/v1/incidents/{incident_id}/decision` | HumanDecisionRequest prévu ; 401 sans Bearer valide, 403 même avec Bearer partagé valide, faute d'identité individuelle vérifiée |

Ces routes étaient déjà décrites dans `docs/contracts/openapi.json`, qui n'est
pas modifié. Le contrat commun conserve son statut de proposition à valider
collectivement ; l'implémentation n'en constitue pas une approbation collective.

L'appel de création retrouve l'alerte déjà stockée et réutilise la fonction
de la route SOC–GRC existante. L'incident doit correspondre exactement au
`soar_payload` corrélé produit par FastAPI. Une décision non critique produit
`soar_payload=null` : la tentative de création d'un incident de revue de crise
est rejetée en 422, sans enregistrement ni envoi. Une défaillance GRC/OPA renvoie
l'erreur existante et ne persiste pas d'incident non validé.

L'attribution de l'ID d'incident reste explicite dans le message transmis à la
route backend. Les IDs d'événement, d'alerte, d'incident, de risque et de service
sont conservés. Aucun score ML n'est promu automatiquement en alerte/incidence.

La route `/api/v1/grc/incidents/evaluate` conserve sa réponse et ses responsabilités
de lecture/évaluation. Elle ne persiste ni ne dispatch. Seul le retour de sa
fonction de traitement à l'initialisation permet sa réutilisation sans dupliquer
la logique SOC/GRC. Les routes d'alertes, surveillance et risques sont inchangées.

## Dispatch local explicite

Le dispatch est automatique **après la création explicite d'un incident valide**,
si la configuration l'active. Il ne crée pas automatiquement les incidents
à partir des évaluations SOC, des alertes ou des scores de surveillance.

- `SOAR_DISPATCH_ENABLED=false` par défaut dans `.env.example`.
- `N8N_WEBHOOK_URL` et `N8N_WEBHOOK_TOKEN` sont fournis uniquement dans la
  configuration locale, sans secret dans Git. Avec workflow non publié, employer
  `http://127.0.0.1:5678/webhook-test/resilix-incident` et l'écoute de test n8n.
- Seuls les hôtes locaux prédéfinis, un port explicite et les deux chemins
  `resilix-incident` existants sont acceptés. Identifiants dans l'URL, query,
  fragment, URL de reprise et redirection sont refusés ; timeout HTTP de 10 s.
- Le token de transport doit être non vide et composé de caractères ASCII
  imprimables sans espace ni saut de ligne. Il n'est jamais copié dans SQLite.

Le flux est :

```text
POST incident → validation SOC/GRC/OPA → transaction SQLite → réservation d'envoi
  → POST webhook n8n → ACK corrélé → statut de livraison interne
                       n8n → POST évaluation GRC (sans dispatch) → pas de boucle
```

Le backend ne détient aucune transaction SQLite pendant l'appel réseau. Les
consultations de contexte par n8n ne déclenchent aucun nouvel envoi. n8n continue
de consommer les données backend, sans calcul du risque dans son workflow.

L'ACK doit être HTTP 200, respecter ses quatre champs stricts et reprendre
event_id/incident_id. Il signifie uniquement prise en charge. Le POST incident
retourne l'incident persisté en 201/200, même si la livraison n'est pas confirmée ;
sa réponse ne prétend jamais qu'un formulaire ou une personne a approuvé.

## SQLite, transitions et idempotence

Les tables additives `soar_incidents` et `soar_audit` sont initialisées via la
connexion et les transactions du backend existant. Les tables existantes ne
sont pas remplacées et n8n n'écrit pas dans SQLite.

| Situation | État de livraison interne | Portée |
|---|---|---|
| Création validée | pending | Incident et snapshot GRC/OPA enregistrés |
| Dispatch désactivé | disabled | Aucune tentative ; rejeu identique possible après activation explicite |
| Réservation transactionnelle | dispatching | Une seule tentative réservée ; aucun second envoi concurrent |
| ACK valide et corrélé | accepted | workflow_status=acknowledged ; aucune approbation humaine déduite |
| Configuration invalide ou HTTP non-200 hors 5xx | failed | Code interne assaini, sans réponse brute |
| Timeout/connexion/5xx ou ACK invalide | unconfirmed | Une réception n8n a pu avoir lieu ; aucun retry automatique |

Les mêmes identifiants avec contenu différent renvoient 409. Un rejeu identique
ne réévalue pas le risque et ne renvoie jamais une tentative déjà réservée.
Un élément disabled n'a jamais été tenté : après activation et redémarrage du
backend, son rejeu explicite peut libérer sa première tentative.

Les erreurs persistées sont des codes limités : SOAR_CONFIG_INVALID,
SOAR_HTTP_ERROR, SOAR_UNAVAILABLE, SOAR_ACK_INVALID. Aucun header, token, URL
configurée, lien privé de formulaire, réponse brute ou exception de transport
n'est enregistré. Le snapshot conserve contexte/assessment/OPA, pas la référence
explanation_ref de l'alerte source.

Après interruption du processus pendant une livraison, dispatching peut rester
persisté : il doit être considéré comme un résultat incertain, sans second
envoi automatique. Il n'existe pas de worker ni d'endpoint de retry. Après ACK
suivi d'une panne SQLite, le POST peut retourner 503 ; le rejeu conserve l'incident
et ne renvoie pas le webhook. Cette stratégie privilégie l'absence de doublon
automatique, **sans garantir livraison ni traitement exactement une fois**.
Une déduplication persistante dans n8n reste nécessaire pour les autres chemins
d'entrée, ainsi qu'un protocole de reprise approuvé pour les états incertains.

## Décisions humaines et limites assumées

La route de décision refuse les comptes partagés, le Bearer de service et les
noms/headers libres comme preuve d'identité. Aucune nouvelle architecture
d'authentification n'est choisie. `execution_allowed=false` reste imposé dans
le modèle de décision et dans le workflow simulé.

La primitive interne `record_human_decision` prépare la persistance du contrat
HumanDecision et de son état final. Elle exige un ACK confirmé et impose un
résultat final immuable, avec rejeu identique idempotent. Les tests utilisent
des IDs explicitement fictifs. **Aucun appel HTTP de production ne peut accéder
à cette écriture actuellement**, et la primitive ne vérifie pas une identité.
Elle ne remplace pas le futur contrôle d'authentification et d'habilitation.

La consultation interne `get_human_decision` et la relecture après création
d'une nouvelle application vérifient la durabilité des fixtures en SQLite.
Aucune route GET de décision ou de statut n'est ajoutée, conformément au choix
de l'utilisatrice. La consultation publique et les décisions authentifiées
restent donc non satisfaites.

Les validations approved/rejected/expired du workflow restent intactes.
`expired` est un état système du Wait, non une valeur de HumanDecisionRequest.
Sans callback de statut approuvé, l'expiration n'est pas transmise au backend.
Les dates du Wait et la fenêtre humaine de cinq minutes ne sont pas déduites
du simple ACK ; aucun statut awaiting_approval ou expired n'est inventé en base.

Le handoff n8n est inchangé : terminal après validation humaine, identity_verified=false,
transmission_allowed=false, delivery_status=not_sent. L'absence de tokens dans
SQLite/Git ne protège pas les headers d'une exécution n8n active ; les limites
de conservation de son historique et d'audit durable restent applicables.

## Bilan par ticket

| Ticket | Réalisation compatible | Critères restant ouverts |
|---|---|---|
| 155 | Incidents persistés et dispatch après création avec opt-in ; recette technique réelle du 14 décembre réussie | Validation collective encore requise ; traitement exactement une fois dans n8n non garanti ; aucune reprise automatique après livraison incertaine ; création explicite nécessaire |
| 159 | Modèle strict et route protégée par refus explicite ; parcours locaux n8n préservés | Identité individuelle non disponible, décisions HTTP refusées ; ticket non terminé |
| 160 | Tables internes, audit assaini, états de livraison, primitives de stockage et lecture de décisions, idempotence et durabilité testables | Aucun callback de statut/expiration, aucune décision humaine authentifiée reçue, aucune consultation publique de décision ; ticket partiel |

## Procédure de reproduction locale, sans publication

La recette 155 ci-dessus a été réalisée. Les étapes suivantes restent une
procédure de reproduction, pas des essais supplémentaires revendiqués par
cette mise à jour. Les contrôles de décision ne constituent pas une validation
d'identité individuelle ni une clôture de 159/160.

1. Démarrer les services locaux existants ; ne pas modifier d'autre projet Docker.
   Conserver un workflow non publié et l'export corrigé existant. Configurer
   localement les credentials, sans les exporter ou les afficher dans une preuve.
2. Activer explicitement SOAR_DISPATCH_ENABLED et choisir le webhook de test
   autorisé ; redémarrer FastAPI pour charger la configuration. Lancer l'écoute
   de test n8n avant la création de l'incident.
3. Enregistrer une alerte fictive qualifiée avec des IDs de test distincts,
   obtenir son évaluation existante et envoyer son soar_payload exact à
   POST `/api/v1/incidents` avec l'authentification de service locale.
4. Vérifier l'incident créé, une seule réception n8n, l'ACK corrélé et l'ouverture
   du formulaire ; vérifier qu'un rejeu identique donne 200 sans nouvelle exécution.
   Contrôler les états SQLite via le backend/outillage local autorisé, sans
   leur attribuer de contrat HTTP public. Ne pas partager l'URL de reprise.
5. Répéter avec une alerte high : pas de proposition SOAR ; une tentative de
   création de revue de crise doit être rejetée sans envoi.
6. Tester une indisponibilité locale de n8n en laissant simplement le webhook
   de test sans écoute, sans arrêter de conteneur tiers : incident persisté,
   résultat de livraison assaini, aucun second envoi automatique au rejeu.
7. Vérifier qu'une soumission de décision au backend, même avec le jeton de
   service valide, donne 403 et n'écrit aucune décision. Les parcours manuels
   du formulaire restent des décisions locales non attribuées individuellement.
8. Redémarrer FastAPI et relire l'incident ; vérifier qu'aucune tentative déjà
   réservée n'est renvoyée. Ne pas tester une fausse identité comme authentifiée.

Les nouveaux tests automatisés et leurs résultats sont consignés dans la
[preuve backend/SOAR](../evidence/soar/RESILIXAI-155-159-160-backend-validation.md).
Ils utilisent un transport n8n simulé ; la recette réelle rapportée du 14 décembre
les complète. Les essais et confirmations manuelles conservent une provenance distincte.
