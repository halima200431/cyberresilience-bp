# Protocole de validation scientifique indépendante

Version 1.0, figée le 15 décembre 2026, **avant toute évaluation sur les données concernées**. Toute modification ultérieure crée une nouvelle version datée ; les résultats obtenus avec une version antérieure restent publiés.

## 0. Constat préalable : aucun jeu indépendant compatible n'est disponible aujourd'hui

| Modèle | Données utilisées | Données disponibles non utilisées | Compatibilité avec le contrat |
|---|---|---|---|
| V8.1 (12 caractéristiques, fenêtres 30 s) | AIT-LDS v2 : Fox, Harrison, Russellmitchell, Santos, Shaw (entraînement), Wardbeck (calibration du seuil), Wheeler, Wilson (test, réutilisés depuis V6) | AIT-LDS v1.1 (cup, insect, onion, wiki), BOTS v1, IoT-23 | Aucune : pas de NetFlow AIT ni d'alertes AMiner/Suricata équivalentes. Les audits `ait_lds_deep_v2` et `bots_deep_audit` concluent NOT_READY / BLOCKED. |
| RF E0 (78 colonnes CICFlowMeter ancienne version) | Friday CICIDS2017 (partage aléatoire) | Monday CICIDS2017 (BENIGN seul, utilisé comme contrôle négatif), CICIDS2017 amélioré, CSE-CIC-IDS2018 amélioré, TSD-DDoS | Monday : compatible. Les versions « améliorées » utilisent un extracteur corrigé dont les conventions diffèrent (Engelen et al., 2021) : un nouvel audit de conventions est requis avant tout usage. TSD-DDoS : séries temporelles, contrat différent. |

**Conséquence.** Les démonstrations WEB (Wheeler, Wilson) et DDoS (Friday) sont des **démonstrations fonctionnelles**. Elles ne constituent pas une nouvelle validation indépendante et ne doivent pas être présentées comme telles.

## 1. Catégories de résultats, à ne jamais mélanger

1. **Tests logiciels** : pytest, OPA test. Ils prouvent le respect des contrats, pas une performance.
2. **Démonstrations fonctionnelles positives** : exercices Wheeler/Wilson et Friday, rejoués avec inférence réelle.
3. **Résultats historiques** : `test_report.json`, `reseau.json`, `ddos.json`, validation croisée V8.1.
4. **Observations bancaires réelles** : scores V8.1 et lots RF de la banque fictive, couverture non certifiée.
5. **Évaluations indépendantes** : uniquement les jeux P1 à P3 ci-dessous, définis avant évaluation.

## 2. Règles communes

* Les modèles restent gelés (SHA-256 vérifiés avant chaque exécution). Aucun réentraînement, aucun réglage de seuil, aucune sélection de caractéristiques après avoir vu les données.
* Les annotations ne sont lues qu'après l'inférence, par `scripts/evaluation_exercices.py` ou un script équivalent versionné.
* **Toutes** les fenêtres ou flux du jeu défini sont évalués. Aucun exemple n'est retiré parce qu'il est mal classé. Les exclusions (valeurs non finies, doublons exacts avec l'entraînement, fenêtres frontières) sont fixées ici et comptées dans le rapport.
* Les résultats négatifs sont publiés au même niveau que les positifs.
* Le MTTD se calcule sur l'horloge de la trace. La latence d'inférence et les délais de la chaîne (T4 à T7) sont rapportés séparément, sur l'horloge réelle.
* Une détection postérieure au début de la reconnaissance est une **préalerte avant la phase critique**, jamais une prédiction avant toute activité malveillante.

## 3. Jeux indépendants prévus

### P1, V8.1, scénario WEB nouveau (prospectif)

Prérequis : un scénario multi-étapes annoté, jamais vu (nouvelle publication AIT-LDS ou trace produite par un tiers dans un banc isolé, jamais contre la banque), fournissant NetFlow et alertes Suricata/AMiner équivalentes. Avant d'ouvrir les données : audit de compatibilité des 12 caractéristiques, enregistré et daté.

Critères définis maintenant :
* cible : fenêtres chevauchant les phases précoces annotées, avant la phase critique (définition `web_proactive.target`) ;
* succès d'épisode : première décision V8.1 (avec maintien) avant T3 ;
* métriques : précision, rappel, F1, FPR, FNR, FP/h = FP × 120 / (FP + TN), MTTD apparié V8.1 vs règle `scan_alerts > 0 or web_alerts > 0`, marge T3 − T1, part d'épisodes manqués ;
* seuil de recevabilité annoncé : au moins 3 épisodes et 10 heures de trafic hors cible, sinon le résultat est publié comme « effectif insuffisant ».

### P2, RF E0, DDoS d'une autre capture

Jeu : CSE-CIC-IDS2018 (20/02/2018, DDoS-LOIC-HTTP) ou toute capture DDoS hors Friday 2017, après audit de conventions `scripts/audit_rf_conventions.py` étendu à la version de l'extracteur. Si plus de 3 colonnes divergent sans transformation documentée, P2 est déclaré **non réalisable** plutôt que forcé.
Métriques : matrice de confusion complète, précision, rappel, F1, FPR, FNR, rapport par phase (avant, pendant, après), comparaison avec P99.

### P3, chaîne bancaire, contrôle négatif prospectif

Période fixée à l'avance (par exemple 8 h ouvrées consécutives), activité bancaire normale et tests fonctionnels non destructifs uniquement. Mesures : nombre de fenêtres actives, scores V8.1, franchissements, FP/h, lots RF et classes, complétude par capteur (compteur natif vs indexé), délai clôture → score par étape. Aucun trafic offensif.

## 4. Rapport attendu

Pour chaque jeu : version du protocole, empreintes des données et des modèles, effectifs, exclusions, toutes les métriques ci-dessus avec intervalle de confiance de Wilson à 95 % pour les proportions, épisodes un par un, limites. Les résultats P1 à P3 ne remplacent pas et ne sont pas agrégés avec les démonstrations fonctionnelles.
