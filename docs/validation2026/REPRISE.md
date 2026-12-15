# Reprise du laboratoire le 15 décembre 2026

## Bilan actualisé après rattrapage à 10 h 06 UTC

[Troisième série en direct](continu-1797329001.json) · [Contrôle consolidé des neuf fenêtres et des neuf tables](controle_reprise_1797329170956942900.json)

Trois réponses 200 et trois scores persistés après reprise. Délais de clôture au score de 89,166 s, 89,896 s et 90,114 s. Les trois lots RF correspondants contiennent quatre flux BENIGN, sans attribution individuelle. Sur les trois séries, la médiane des neuf délais est de **90,281 s**, soit 33,87 % de moins que les 136,530 s du groupe historique filtré. La médiane de transformation et d’inférence est de 27,351 ms. Comparaison descriptive sur trafic normal.

Les 30 fenêtres du dernier audit sont stables pour chaque source. Concordance des enregistrements visibles de 49/49 pour Suricata, 6/6 pour Tstat et 3/3 pour AMiner. Wazuh ne produit aucune alerte sur cet horizon, avec 36/36 alertes du jour retrouvées séparément. Une indexation Suricata a dépassé 200 s pendant la période de reprise. Aucune garantie de délai maximal.

À 10 h 06 min 10 s UTC, les neuf tables ne montrent aucune ligne antérieure manquante ou modifiée. Les observations passent de 4 399 à 4 610, les scores de 47 à 58 et les lots de 7 à 16. Les neuf alertes et cinq incidents restent intacts.

## Six décisions observées avant l’interruption

Deux séries de trois consultations HTTP HEAD / sur la banque locale ont répondu 200. Les scores proviennent du processus permanent et ont été retrouvés dans SQLite par empreinte. Aucun franchissement du seuil gelé. L'association par fenêtre ne prouve pas l'attribution à une requête particulière.

| Fin UTC | Clôture → score | Score brut |
|---|---:|---:|
| 04:02:30 | 96,581 s | 0,00019771 |
| 04:03:00 | 92,616 s | 0,00027576 |
| 04:03:30 | 90,281 s | 0,00034354 |
| 04:04:00 | 89,909 s | 0,00021565 |
| 04:04:30 | 90,956 s | 0,00018793 |
| 04:05:00 | 95,772 s | 0,00026084 |

[Première série](continu-1797307320.json) · [Deuxième série](continu-1797307414.json) · [Intégrité et médianes](controle_reprise.json)

Médiane de **91,786 s** sur six fenêtres contre **136,530 s** sur les 43 observations précédentes de délai compris entre 0 et 180 s. Quatre rattrapages antérieurs exclus. Écart descriptif de 44,744 s, soit 32,77 %. Les conditions diffèrent et les séries ne sont pas appariées. Aucune attaque ni mesure de MTTD bancaire.

Médianes par étape, à ne pas additionner entre elles. Clôture au rapport amont utilisé 82,169 s, rapport à rapprochement 8,869 s, audit au début du calcul 0,851 s et transformation plus calcul 31,531 ms. Le rapport amont inclut la réserve de 60 s et le délai jusqu'au rapport retenu lors du second rapprochement. La production native, le transport et l'indexation ne sont pas séparément identifiables pour toutes les sources.

## Capteurs

La grille finale de la deuxième série comporte 30 fenêtres stables, dont 7 actives. Parmi les enregistrements lisibles sur cet horizon, 90/90 Suricata, 7/7 Tstat et 6/6 AMiner concordent avec SQLite, sans conflit. Pour Wazuh, aucune alerte sur cette période. La fraction 0/0 est indéfinie. Suricata a fourni 89 paires de compteurs couvrant 890,258 s, sans hausse observée du compteur kernel_drops. Cette mesure ne porte pas sur toutes les pertes possibles.

Lors d'un contrôle distinct, wazuh-logcollector et wazuh-analysisd étaient actifs. Les 599 alertes écrites se décomposaient en 563 lignes dans le journal archivé du 14 et 36 dans le fichier actif du 15. Ces 36 événements du jour sont identiques à ceux de la base. Le rapport de collecte Wazuh montre des lectures HTTP et EVE sans perte déclarée pour son intervalle. Cela ne démontre aucune garantie de délai maximal ou de production exhaustive. Les zéros certifiés et fenêtres autorisées restent à zéro. V8.1 charge le CSV vérifié, avec comparaison descriptive.

## RF E0

Les trois premières requêtes traversaient les limites des lots de capture sans donner de flux complet exploitable dans les fenêtres correspondantes. Après fermeture explicite de la réponse HTTP avant la pause, trois flux complets ont reçu une classification expérimentale BENIGN. Des paquets hors connexion observée restent visibles dans les diagnostics. La capture est sensible aux frontières de lots.

[Audit numérique](conventions_rf.json) · [Dernière capture de contrôle](rf_reprise.json)

La trace synthétique originale et la sortie de référence ont été vérifiées par SHA-256. La reconstruction hors ligne applique les conventions du commit CICFlowMeter installé. Le traitement à la seconde fermeture FIN laisse 13 écarts au lieu de 25. La division entière et les PSH au premier paquet en laissent 10. Les conventions de sous-flux et d'activité des flux courts en laissent 3. Le premier paquet compté deux fois dans les statistiques globales de taille explique les trois derniers. Résultat limité à cette fixture, 77/77 colonnes modernes concordantes. Aucun de ces résultats n'est envoyé comme entrée certifiée.

Les 178 465 lignes d'entraînement et 44 617 lignes de test confirment chacune l'égalité des deux longueurs d'en-tête historiques et la division entière du ratio. Le fichier moderne ne contient pas la seconde colonne. Les 97 344 flux historiques de moins d'une seconde ont tous un nombre de paquets aller par sous-flux positif, en contradiction avec la règle moderne sans intervalle supérieur à une seconde. Seule la division entière prouvée est appliquée à la nouvelle projection expérimentale bancaire. Le compteur brut et les lignes historiques restent intacts. Le nouveau lot de 04:06:48 UTC comporte 22 trames et deux flux BENIGN, sans perte ni quarantaine rapportée. Inférence 84,25 ms, résultat 196 ms après fin de capture. Aucun envoi SOC.

## Décisions et exploitation

La classification et l'escalade restent évaluées sur OPA HTTP. Le module supplémentaire de priorité reste absent du serveur HTTP. La précédente tentative de chargement a été rejetée par le contrôle automatique. Le lancement local utilise désormais explicitement RESILIX_PRIORITY_ENGINE=opa-cli pour cette seule décision. OPA évalue le fichier monté en lecture seule dans le conteneur existant via son entrée standard. Aucun changement de politique serveur, aucune écriture de décision dans OPA, aucune substitution de valeur si OPA échoue. Le client conserve la validation de schéma, des identifiants, de la décision amont et des interdictions d'exécution. La disponibilité de Docker est nécessaire. Le mode http reste celui de l'API hors lanceur, configurable explicitement.

Après redémarrage de FastAPI et Streamlit, la route authentifiée /api/v1/risks/prioritize a retourné P2, risque 16, simulation et approbation obligatoires, exécution interdite. Le test service couvre P1 à P4. Le contrôle Verifier distingue le module HTTP absent de la route API fonctionnelle. Aucun nouvel incident ni envoi n8n.

Les processus Feature Engineering, Coverage Audit, Qualified Snapshot, RF bancaire et le lanceur API/UI ont reçu un arrêt coopératif dans leurs consoles dédiées, puis ont été relancés. Le rapprochement se réveille au changement de grille, et le calcul au changement d'audit. Deux lectures stables restent nécessaires. Les conteneurs, volumes et l'apprentissage AMiner sont préservés.

Les sauvegardes SQLite cohérentes se trouvent sous demo_lab/sensors/runtime/reprise/20261215T035933. Vérification des neuf tables métier et d'observations par comparaison intégrale de chaque ancienne ligne, sans suppression ni modification détectée. Le curseur et les compteurs techniques évoluent normalement. Les résultats de recette restent historiques si le pipeline devient indisponible.

### Vérification

Depuis le dépôt avec PowerShell, après une reprise authentifiée du pipeline, contrôler les rapports avant la série de requêtes.

```powershell
Set-Location -LiteralPath 'D:\RESILIX_AI\cyberresilience-integration128'
pwsh -NoProfile -File scripts/recette.ps1 -Action Verifier
pwsh -NoProfile -File scripts/recette.ps1 -Action Continu
```

Continu attend jusqu'à 260 s et retourne un échec si les trois fenêtres ne sont pas retrouvées dans la base. La commande ne déclenche aucune opération de crise. Les deux séries en référence ont été exécutées avant la discontinuité de l'horloge de l'hôte. Une interruption de plusieurs heures a ensuite été observée entre les contrôles de 04 h et 09 h UTC. L'origine exacte du saut n'est pas établie. Le processus REST a cessé de fonctionner pendant la reprise. Une nouvelle tentative a avancé le curseur avant une PipelineError générique. Le correctif conserve le curseur, limite les recherches récentes pendant le rattrapage, journalise uniquement les motifs internes et réessaie les erreurs temporaires avec temporisation. Les refus d'authentification et erreurs de certificat restent bloquants. Le démarrage de ce processus exige une saisie interactive locale.

Tests ciblés en partie superposés, 18 tests Qualified Snapshot réussis, 194 tests backend, SOC, OPA, RF, capteurs et interface réussis, puis 14 tests du pipeline réussis après le correctif de récupération. Les tests avec OPA actif utilisent le mode local explicite. La suite complète du dépôt n'a pas été rejouée.

### Contrôle après rattrapage

À 10 h 03 min 13 s UTC, le rapport Live Pipeline indique RUNNING et un retard de rattrapage nul. La validation du gestionnaire confirme la fraîcheur du pipeline et de V8.1 ainsi que la disponibilité de la banque, de l’interface, de l’API de priorité et de l’escalade. Ce retour à jour ne démontre pas la continuité de la production durant l’interruption.

Le script de vérification accepte les identifiants des séries sauvegardées, contrôle l’unicité des fenêtres, puis compare les bases actuelles aux sauvegardes. Chaque exécution écrit un nouveau rapport horodaté. Les comptages peuvent donc augmenter.

```powershell
& ..\cyberresilience-bp\.venv\Scripts\python.exe scripts\verification_reprise.py 1797307320 1797307414 1797329001
```
