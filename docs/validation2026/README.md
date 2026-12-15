# RESILIX AI | Recette du 15 décembre 2026

**Mise à jour du 15 décembre** — [Résultats après redémarrage et état actuel de la priorité OPA](REPRISE.md). Les constats ci-dessous décrivent la recette initiale.

**Décision de recette : démonstration historique reproductible et chaîne bancaire expérimentale. Détection opérationnelle non acquise.** [Support hors ligne](soutenance.html) · [Inventaire](inventaire.csv) · [Tableau réseau](reseau.csv) · [Tableau DDoS](ddos.csv) · [Démarrage et tests](EXPLOITATION.md)

## Ce que démontre l'anticipation

Sur deux épisodes AIT déjà connus, le premier signal V8.1 survient en moyenne **135 secondes avant la règle**. L'écart tombe à 60 s sur Wilson. Le résultat est sensible au délai de collecte et à la politique de décision. Il ne démontre ni une performance indépendante ni un gain sur la banque en exploitation.

[Husák et al.](https://www.ics.muni.cz/en/research/publications/1434138) distinguent la projection de la suite d'une attaque, la prédiction d'une intrusion et la prévision de situation réseau. RESILIX identifie une phase de reconnaissance en cours et mesure la marge avant une phase ultérieure. La cible est un intervalle annoté, sans horizon fixe de survenue. [Arp et al., USENIX Security 2022](https://www.usenix.org/conference/usenixsecurity22/presentation/arp) analysent les biais de conception et d'évaluation en sécurité. D'où les séparations par scénario, la conservation des échecs et le contrôle des recouvrements. [Engelen et al., WTMC 2021](https://intrusion-detection.distrinet-research.be/WTMC2021/) documentent les problèmes d'extraction et de labellisation de CICIDS2017. Changer de version de l'extracteur oblige à revérifier le sens des colonnes.

### Corpus et antériorité

L'inventaire indexe les chemins relatifs à D:\RESILIX_AI, avec les rôles présumés d'après les chemins. Les versions inconnues et l'usage non établi restent signalés. Les environnements, caches et outils sont recensés à haut niveau. Les fichiers sensibles, dépendances, sessions, données internes SQLite et contenus des ZIP ne sont pas détaillés. Une présence sur disque ne prouve aucune indépendance.

| Ressource | Utilisation et limite |
|---|---|
| proactive_ait à V3 | Priorisation d'anomalies. Deux exports windows_scored.csv identiques, empreinte 0105afe55eb2afe6454d076a5deacd7f90421fba6f3bf3ae62e83c0e5dda6b25. Référence retenue dans artifacts/proactive/20261211-220603-1b0274e9/results. |
| V4 à V6 | Comparateurs empiriques, Isolation Forest, régression logistique et boosting selon version. Le tableau V6 réévalue V3 à V6 avec F1 de 38,33 %, 72,34 %, 61,43 % et 95,56 % sur les mêmes épisodes historiques. |
| V7, V8 et V8.1 | Réseau V7 puis V8 avec RF, LSTM, boosting et règles. Modèles V8 du run 20261212-023845-396dd3d0, branche network. Politique V8.1 du run 20261212-025922-a2eaa46b. La branche web Onion est distincte, RF à 14,29 % de précision sur ce test. |
| datasets/PROACTIVE/AIT-Netflow et AIT-Alerts | Huit archives de flux, archive d'alertes et labels.csv. Sources du développement, distinctes du dossier AIT_LDS_V1_1. Empreintes dans ai/proactive_v81/evidence/source_manifest.json. |
| artifacts/ait_lds_deep_v2 et bots_deep_audit | Audits historiques NOT_READY_FOR_V8_TRAINING et BLOCKED_STRICT_V6_VALIDATION. Aucun contrat V8.1 complet démontré. |
| cyberresilience-bp/results/lstm/reactive_final | Comparaison E3 LSTM et RF temporel sur 1 979 462 séquences. F1 respectifs 79,41 % et 43,56 %. Tâche et représentation distinctes des 78 colonnes E0. |
| Monday, Friday, données améliorées, CSE-CIC, TSD | Monday sert de contrôle négatif. Friday a servi à apprendre. Aucune trace positive indépendante réunissant contrat, chronologie, étiquettes et absence d'usage antérieur n'a été établie. |

### Protocole réseau

Entraînement final sur Fox, Harrison, Russellmitchell, Santos et Shaw. Calibration sur Wardbeck. Développement en six plis 4/1/1. Les scénarios de développement ont aussi contribué à la sélection. Wheeler et Wilson ont été réutilisés depuis V6. Le rejeu sépare les annotations et les entrées numériques. Les indicateurs de scénario, heures absolues, labels et scores V3 ne sont pas des prédicteurs. Les clés et les décisions sont comparées aux deux archives V8 et V8.1. Les règles testent scan_alerts > 0 ou web_alerts > 0 à la clôture. Il s'agit de la logique de référence, aucune latence d'exécution Splunk ne lui est attribuée.

Les horodatages sont en secondes UTC. La grille utilise [début, fin[ sur 30 s. La cible retient le chevauchement avec les phases précoces sous les conditions de web_proactive.target, après le début annoté et avant la phase webshell. Quatre frontières sont exclues. 31 110 fenêtres évaluables dont 87 positives sur 31 114 actives. Couverture des décisions sur les fenêtres évaluables de 100 %, couverture des épisodes de 2/2, temps silencieux non évalué. Les négatifs sont hors cible et peuvent inclure d'autres incidents. FP/h = FP × 120 / (FP + TN).

| Méthode | Précision | Rappel | F1 | FP/h | MTTD logique | Épisodes manqués |
|---|---:|---:|---:|---:|---:|---:|
| Gradient Boosting V8.1 avec maintien | 75,44 % | 98,85 % | 85,57 % | 0,1083 | 60 s | 0/2 |
| Même score sans maintien | 95,56 % | 98,85 % | 97,18 % | 0,0155 | 60 s | 0/2 |
| RF proactif V8 | 95,56 % | 98,85 % | 97,18 % | 0,0155 | 60 s | 0/2 |
| LSTM V8 | 90,32 % | 96,55 % | 93,33 % | 0,0348 | 75 s | 0/2 |
| Boosting V8 | 100 % | 94,25 % | 97,04 % | 0 | 60 s | 0/2 |
| Règle conventionnelle | 79,38 % | 88,51 % | 83,70 % | 0,0774 | 195 s | 0/2 |

Le maintien ajoute 24 fausses fenêtres sans gagner de vrai positif ici. Le modèle principal reste gelé. Le RF et le modèle brut ont des matrices identiques, sans identité des scores. Le LSTM reçoit dix pas masqués, avec écarts historiques causaux à chaque pas. Il peut donc indirectement résumer davantage de passé que le vecteur plat, sans donnée future. Les aires trapézoïdales ROC et PR utilisent les scores bruts. Une règle binaire ne fournit pas de courbe de scores. Les durées par lot incluent deux appels par scénario au total pour les modèles réseau, sans prétendre mesurer la décision unitaire. Les mesures sont ponctuelles, sans contrôle de la charge de la machine.

**Robustesse insuffisante.** Les six objectifs sont atteints sur les deux scénarios historiques. Sur les six plis de développement, la sélection agrégée optimiste donne précision 70,19 %, rappel 58,86 %, F1 64,03 %. La sélection par calibration seule donne 29,46 %, 70,57 %, 41,57 % et 0,808 FP/h. MTTD de 125 s contre 965 s sur six paires dans ces deux protocoles. Les politiques par pli ne constituent pas un test indépendant du modèle final. Voir cv_selected.json et calibration_only_cv.json dans ai/proactive_v81/evidence.

### Chronologie et continuité

| Scénario | T0 UTC | T1 − T0 | T2 − T0 | T3 − T0 | T3 − T1 | T2 − T1 |
|---|---|---:|---:|---:|---:|---:|
| Wheeler | 30/01/2022 07:35:13 | 47 s | 257 s | 1 293 s | 1 246 s | 210 s |
| Wilson | 07/02/2022 10:57:17 | 73 s | 133 s | 1 390 s | 1 317 s | 60 s |

T0 est le début de la reconnaissance. T1 et T2 sont les premières clôtures positives en cible avant T3, début de webshell. Réduction des moyennes appariées (195 − 60) / 195 = 69,23 %. Une méthode sans décision avant T3 compte comme manquée, sans délai inventé. Un surcoût relatif IA de 60 s annulerait le gain sur Wilson. Cette analyse de sensibilité ne superpose pas les délais bancaires aux traces AIT.

T4 qualification, T5 évaluation GRC/OPA, T6 réception SOAR et T7 approbation ne sont pas observés dans ces épisodes. Les 101 s de l'alerte à l'approbation sont fournis par une simulation DDoS séparée. L'écart de 210 s excède cette durée de 109 s et celui de 60 s lui est inférieur de 41 s. Ce repère ne mesure pas la préparation PCA. Une préparation ne finit avant T3 que si sa durée, les délais de qualification et les surcoûts de disponibilité tiennent dans la marge. RTO de 240 min et RPO de 60 min sont des objectifs du cas RISK-001. Sans début d'indisponibilité, restauration et point de récupération mesurés, aucun respect du RTO/RPO ne peut être conclu.

### Contrats et recette locale

V8.1 utilise HistGradientBoostingClassifier, variante hard_positive, seuil strict 0,8223336775570512 et maintien de 120 s renouvelé seulement sur nouveau franchissement, réinitialisé au premier trou. SHA-256 71d0cf081ea3f2fe20e7ca6bfc541a61f527ae4b4dcc586d66b7b03edba1d8f9.

* Tstat compte les flux au dernier paquet observé, les TCP incomplets, UDP et maxima par client de destinations et de ports distincts. Wazuh utilise l'heure du journal d'origine. AMiner utilise le dernier DetectionTimestamp en détection. Les sept compteurs sont alertes totales, Suricata relayées par Wazuh, AMiner, sévérité ≥ 10, reconnaissance, échecs d'authentification et web selon les expressions originales de proactive.alert_event.
* Les 56 valeurs sont les 12 log1p, six ratios du contrat, 12 écarts logarithmiques à la moyenne des fenêtres actives des 300 s précédentes et deux groupes de 13 sur 60 et 300 s incluant le courant. Chaque groupe inclut sommes ou maxima transformés et fraction active. Onze créneaux de rapprochement sont requis, dont le courant. Un vide rapproché reste un trou. Une relation de couverture incertaine interdit les zéros certifiés.
* Les contrôles HTTP et compteurs Suricata ne suffisent pas. Dans la [recette isolée](bank-1797305662.json), 25 fenêtres vides, 4 actives, 1 en stabilisation. Suricata 90, Tstat 5, AMiner 2, Wazuh 0 enregistrements. Wazuh avait 36 enregistrements analysés toutes périodes confondues. L'absence de production pendant l'intervalle ne peut être certifiée. Les médianes événement → indexation sont 22,162 s, 33,486 s et 40,345 s pour les trois sources actives. Maximum 50,787 s. L'export source et le transport ne sont pas séparables a posteriori.
* Après HEAD / HTTP 200, fenêtre de 03:34:30 UTC. Score conditionnel 0,0002686714 disponible à 03:36:29,235 en lecture isolée. Clôture → rapport amont utilisé 101,708 s, puis 15,656 s jusqu'à l'audit, 1,848 s d'attente et contrôles, 22,547 ms de calcul. Le rapport amont inclut le recul de 60 s, la grille et le rapprochement sur deux passages. Ne pas additionner à nouveau l'indexation. Le diagnostic Feature Engineering est parallèle au rapprochement qui lit le pipeline directement.
* Même empreinte d'entrée et même score dans le service existant après 136,522 s. L'écart de 17,287 s correspond à deux lectures différentes, pas à une estimation générale du gain. Base consultée à 03:45 UTC, 43 entrées pour 43 fins distinctes, médiane 136,53 s, quatre rattrapages > 180 s. Le seuil d'affichage de 180 s reprend la tolérance de fraîcheur du diagnostic. Il ne certifie pas la détection.

### E0 réactif

SHA-256 000a90eeae683176b4de16798a7af352efc66dc5d9016f19069a5857ca868b87. Les 78 noms et leur ordre sont vérifiés contre le modèle, api/features.json et les partitions, puis exportés dans [ddos.json](ddos.json). Prétraitement Friday d'origine, colonnes nettoyées, BENIGN 0 et DDoS 1, retrait des non-finis et doublons, partage stratifié 80/20 graine 42. 178 465 lignes d'apprentissage, 44 617 évaluées sans recouvrement de vecteurs détecté par hachage numérique. Les comparateurs sont entraînés en mémoire sans recherche de seuil, même décision par classe majoritaire. La règle P99 de ml/baseline_rules.py utilise les débits des flux normaux d'apprentissage et concorde avec les prédictions archivées.

E0 compte 5 FN et 0 FP, HistGradientBoosting 2 FN et 1 FP, XGBoost 1 FN et 0 FP, la règle 25 599 FN et 258 FP. Les flux aléatoirement séparés ne définissent pas des épisodes indépendants. 180 558 des 225 745 lignes Friday horodatées correspondent aux vecteurs d'entraînement selon ce contrôle, répétitions incluses. Le LSTM temporel ne peut pas être évalué équitablement sur les lignes mélangées. MTTD, Lead Time, attaques manquées et FP/h de ce test ne sont pas identifiables.

[Monday](monday.json) contient 529 918 lignes négatives. Après 437 lignes non finies et 2 293 recouvrements avec Friday, 527 188 observations dont 329 FP, soit 0,0624 %. Couverture 99,48 %. Les répétitions internes sont conservées pour estimer le nombre de classifications erronées en flux. Cette mesure sur une autre journée ne permet pas d'estimer le rappel.

**Capture.** Npcap boucle locale Windows, liaison Docker vérifiée 127.0.0.1:8080. La consultation ordinaire GET / a coïncidé avec 11 trames et un tuple en quarantaine pour taille IP supérieure à 1 500 octets. L'offloading demeure une hypothèse. HEAD / et GET /health ont donné [22 trames, 2 flux complets avec données](rf_capture.json), aucune perte rapportée, deux BENIGN, 85,315 ms par lot, environ 198 ms de fin de capture à résultat. Activité technique légère, sans preuve de représentativité transactionnelle. Les fenêtres vides précédentes ne permettent pas d'attribuer une panne à Npcap.

[Différences CICFlowMeter](rf_differences.json) sur la fixture préexistante du commit 98a5ebad0df579cc8b43eedd3421b3ae87699901. 52 concordances sur un cas, 25 écarts, Fwd Header Length.1 absente côté moderne. La durée de 90 000 contre 80 000 µs et les 6 contre 5 paquets aller modifient débits, intervalles et statistiques. Les tailles locales mesurent la charge utile en octets, les en-têtes TCP sont additionnés par sens, les débits sont par seconde, les temps en µs. Les flags sont comptés par paquet, le ratio retour/aller est réel, les sous-flux utilisent des écarts > 1 s et les périodes inactives > 5 s. La duplication historique n'est pas une observation indépendante. Aucun ajustement fondé sur une seule fixture. Aucune paire trace bancaire et extracteur original de référence ne permet de certifier ces conventions.
