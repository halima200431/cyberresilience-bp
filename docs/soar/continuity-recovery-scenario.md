# Continuité et reprise du portail bancaire fictif — RESILIXAI-166

Exercice documentaire et simulé. Aucun trafic d'attaque, basculement,
restauration de données, modification réseau ou ordre PCA/PRA réel n'est exécuté.
Une approbation du formulaire autorise uniquement la poursuite de la revue simulée.

## Situation et données de référence

Le portail fictif de consultation bancaire devient indisponible dans le scénario
DDoS historique de `docs/contracts/examples/golden-path.json` : événement EVT-001,
alerte ALT-001, incident INC-001, risque RISK-001, actif AST-001,
service SVC-PORTAL-DEMO. Ces identifiants sont des fixtures reproductibles ;
pour une démonstration manuelle distincte, employer des identifiants de test
cohérents dans l'alerte enregistrée et le message incident.

| Donnée fournie par le backend GRC/BIA | Valeur de référence |
|---|---|
| Criticité métier | 4/5 |
| Score inhérent GRC | 16/25, critical |
| Sévérité SOC de cet exercice | critical |
| OPA v1.0.0 | escalation_required=true, request_crisis_review |
| RTO hypothétique | 240 minutes |
| RPO hypothétique | 60 minutes |

Ces objectifs sont des hypothèses BIA, pas des engagements de service ni des
mesures de temps de reprise. Le contournement présenté au responsable est copié
du champ `context.workaround` du backend, issu de `grc/bia.csv`. Le workflow ne
recompose ni la recommandation métier ni le score. Le RPO désigne un objectif
de perte de données admissible ; il ne constitue pas un délai d'attente.

## Déroulement de l'exercice

1. Le SOC prépare et qualifie explicitement l'alerte fictive. Le backend
   l'enregistre, attribue l'identifiant d'incident et évalue le contexte GRC/OPA.
   Le nouveau POST `/api/v1/incidents` persiste l'incident de revue de crise et
   peut déclencher son envoi automatique si le dispatch local est explicitement
   activé. Il ne crée pas automatiquement d'incident depuis l'évaluation SOC.
   Ce chemin backend reste à recetter en n8n réel ; les essais précédents
   utilisaient l'envoi manuel des douze champs au webhook.
2. n8n valide le message puis consulte le connecteur FastAPI. Le service,
   le risque, l'attaque, les identifiants et la sévérité doivent correspondre.
   Toute incohérence suspend le parcours, sans décision inventée.
3. La décision OPA vérifiée demande une revue de crise. Le formulaire présente
   le service, la criticité, le score GRC, les RTO/RPO, le contournement et le motif OPA.
4. Un participant choisit approved ou rejected et saisit une justification.
   Demande, échéance, soumission et fin sont horodatées en UTC. La fenêtre de
   cinq minutes concerne la démonstration du formulaire ; elle ne remplace pas le RTO.
5. L'approbation produit `approved_simulation` et prépare un
   `HumanDecisionRequest`. Le refus produit `rejected_by_human`. Une absence de
   réponse produit `expired`, une décision invalide `blocked`. Aucun de ces
   résultats n'autorise une action sur une infrastructure.
6. Le retour reste local et `not_sent`, dans l'attente des interfaces backend
   d'attribution humaine, de persistance et d'audit. L'identité individuelle du
   participant n'est pas vérifiée par les credentials Basic Auth partagés.

## Actions à discuter après approbation simulée

Ces étapes servent de trame de revue humaine. Elles ne sont pas des nœuds
d'exécution n8n et ne sont reliées à aucun système bancaire.

| Phase | Travail du participant dans l'exercice | Critère de validation documentaire |
|---|---|---|
| Continuité | Examiner le contournement BIA, prioriser la consultation bancaire et préparer une communication fictive | Responsable désigné pour l'exercice, justification et impact sur les usagers décrits |
| Préparation de reprise | Recenser les dépendances supposées, l'état de la dernière sauvegarde fictive et les contrôles attendus | Hypothèses de restauration et compatibilité avec le RPO de 60 min explicitées |
| Reprise simulée | Décrire le retour progressif du portail de démonstration et les contrôles de consultation/cohérence | Résultats attendus définis, aucune opération effective exécutée |
| Retour au service | Faire relire la décision de retour nominal et les critères de retour arrière | Validation humaine distincte de l'approbation initiale, toujours hypothétique |
| Clôture | Comparer les durées fictives au RTO et la perte supposée au RPO, noter les écarts | Compte rendu de l'exercice et actions d'amélioration préparés pour l'audit futur |

Un responsable de continuité et un analyste SOC sont des **rôles d'exercice**,
pas des personnes dont l'identité serait attestée par ce dépôt. Leur attribution
réelle devra provenir de l'authentification et des habilitations du backend.

## Variantes et critères d'arrêt

- **Sans escalade** : une sévérité SOC low, medium ou high conduit à la décision
  OPA correspondante (surveillance ou revue analyste), sans ouvrir une revue PCA/PRA.
  Un score GRC élevé ne force pas une escalade SOAR.
- **Rejet** : conserver la justification et l'horodatage locaux, arrêter la revue
  simulée, ne préparer aucun ordre d'activation.
- **Erreur backend/BIA/OPA ou corrélation invalide** : retourner une erreur
  contractuelle et suspendre le traitement. Une reprise manuelle contrôlée doit
  attendre la résolution ; aucun retry automatique n'est garanti en l'absence
  d'idempotence persistante.
- **Expiration ou saisie invalide** : bloquer la décision ; une date de soumission
  antérieure ne permet pas de contourner une arrivée après l'échéance.

## Preuves et limites

Les parcours automatisés sont couverts par `tests/test_soar_workflow.py`, qui
exécute le graphe exporté dans un simulateur ; FastAPI en mémoire et certains
appels OPA locaux sont réels. Après réimportation du workflow corrigé dans
n8n 2.49.9, l'utilisatrice confirme manuellement l'ouverture du formulaire,
l'approbation, le rejet et l'expiration après cinq minutes. Le relevé PowerShell
fourni rapporte aussi HTTP 200 pour le webhook critique, HTTP 422 pour le payload
incomplet et l'absence d'escalade backend pour high.

Ces confirmations concernent un moteur n8n réel traitant des incidents fictifs.
Les actions de continuité restent documentaires et simulées. Aucun objectif
RTO/RPO n'a été mesuré sur un service réel ; ni audit nominatif ni persistance
de décision dans FastAPI ne doivent être déduits de ces essais. La provenance
et le bilan des neuf sous-tâches figurent dans le
[bilan consolidé](../evidence/soar/RESILIXAI-127-validation.md).

Ne pas conserver de token, d'URL de reprise ou de données brutes d'exécution
dans les preuves. Voir les interfaces manquantes et la procédure de test dans
[`sprint3-orchestration.md`](sprint3-orchestration.md).

## Validation finale du scenario de continuite

Service fictif : SVC-PORTAL-DEMO.

Objectifs de reprise hypothetiques :
- RTO : 240 minutes.
- RPO : 60 minutes.

Le contexte BIA permet de presenter les recommandations
de continuite au responsable de crise.

La decision est enregistree dans FastAPI apres
authentification individuelle du reviewer.

Trois scenarios principaux ont ete valides manuellement :

| Scenario | Statut final |
| --- | --- |
| Approbation | approved_simulation |
| Rejet | rejected_by_human |
| Absence de decision avant echeance | expired |

Le delai de decision backend est de cinq minutes
apres confirmation de la reception de l'incident.

Le workflow relit la decision enregistree par FastAPI.
Il ne genere pas de decision a partir du formulaire seul.

La validation finale du statut d'expiration a ete
confirmee manuellement apres execution du noeud
Verify Final Status.

Les recommandations restent indicatives et fictives.
Une approbation ne declenche aucune action reelle.

simulation=true
execution_allowed=false

