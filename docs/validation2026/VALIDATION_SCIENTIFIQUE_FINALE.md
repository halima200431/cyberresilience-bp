# Validation scientifique finale · V8.1 et Random Forest E0

Consolidation des audits gelés, des rapports archivés et d'une lecture des états du laboratoire le 19 décembre 2026. Les empreintes des deux binaires locaux correspondent aux références. Aucun réentraînement, changement de seuil ou recalcul non justifié de métriques.

## V8.1 · `INSUFFICIENT_EVIDENCE`

- HistGradientBoosting, SHA-256 `71d0cf081ea3f2fe20e7ca6bfc541a61f527ae4b4dcc586d66b7b03edba1d8f9`. Les 56 features, le seuil strict `0.8223336775570512`, le hold de 120 s et la fenêtre de 30 s restent gelés. `max_client_targets` compte les IP de destination distinctes par client. La couverture reste `UNVERIFIED_PARTIAL`.
- **Historique AIT**. Sur les 31 110 fenêtres du test historique, précision 75,44 %, rappel 98,85 %, F1 85,57 % et 0,1083 FP/h. Sur les deux épisodes déjà exploités, MTTD logique 60 s contre 195 s pour la règle et avance de 240 s sur Wheeler et 60 s sur Wilson. Les signaux suivent le début de la reconnaissance. Cette anticipation concerne une phase ultérieure des épisodes historiques. Les F1 de 64,03 % et 41,57 % dans les protocoles de développement montrent la sensibilité au choix de calibration. [Résultats historiques](README.md) · [Démonstrations et limites](FINALISATION.md)
- **Laboratoire**. L'évaluation indépendante du 19 décembre à 17:50 UTC retient 802 scores après déduplication et exclusion du backfill. Elle constate 117 trous de plus de 30 s, 44 fenêtres au-dessus du seuil, une médiane des scores de 0,000691 et un p95 de 0,853048. Pour les 755 scores classés `RECENT_EXPERIMENT`, fin de fenêtre → score atteint 84,2 s en médiane et 127,6 s au p95. La médiane de 53,6 s du snapshot V3.5 porte sur un autre échantillon. Ces mesures sont des latences techniques. Les franchissements ne sont pas des attaques confirmées. Le rapport ne dispose d'aucune vérité terrain associée. [Rapport indépendant](../../../V81_VALIDATION/results/v81_eval_20261219T175048Z/evaluation.md)
- **Continuité et mesure**. Le contrôle V3.5 avait rapproché 964 alertes EVE avec 964 relais Wazuh. Pour les horodatages EVE et Splunk dans la même seconde, l'ordre intra-seconde reste indéterminé et est exclu des percentiles concernés. La rotation ultérieure d'EVE conserve l'archive et impose la réconciliation après la borne. Une source sans événement dans un extrait reste indéterminée pour la couverture.

## Random Forest E0 · `NOT_ESTABLISHED`

- SHA-256 `000a90eeae683176b4de16798a7af352efc66dc5d9016f19069a5857ca868b87`. Le modèle charge avec les 78 noms et leur ordre attendus. Le contrat local mesure notamment les durées en µs, les longueurs en octets et les débits par seconde. La fixture CICFlowMeter moderne fournit 52 concordances, 25 écarts et une colonne historique `Fwd Header Length.1` absente. Aucun appariement bancaire avec l'extracteur d'entraînement ne certifie la sémantique des 78 colonnes. [Différences](rf_differences.json) · [Conventions RF](conventions_rf.json)
- **Historique CICIDS2017**. Sur la partition Friday stratifiée de 44 617 flux, précision 100 %, rappel 99,9805 %, F1 99,9902 %, 25 598 VP, 5 FN et 0 FP. La partition provient d'une même capture et ne mesure pas des épisodes indépendants. Le contrôle négatif Monday compte 329 FP sur 527 188 flux BENIGN, soit 0,0624 %. Il ne permet pas de mesurer le rappel. [Friday](ddos.json) · [Monday](monday.json)
- **Laboratoire**. La capture bancaire du 19 décembre à 17:54:25–17:54:55 UTC comporte 26 trames, zéro perte rapportée et un flux scoré. Le lot est archivé. Inférence du lot 59,52 ms, fin de capture → score 0,205 s. La vue expose jusqu'à 20 lots expérimentaux. Ni la classification RF ni l'absence de flux exploitable ne permettent de qualifier une menace.

## Preuves nécessaires pour conclure

Constituer des plages normales et des épisodes autorisés, annotés indépendamment avant comparaison aux scores, avec début, phases, fin, horloge et traçabilité des capteurs. Confirmer l'intégrité de la collecte et de l'indexation, conserver les fenêtres exclues et rapporter les épisodes manqués. Pour RF, comparer les mêmes traces autorisées à une référence d'extraction compatible, en vérifiant unités, valeurs, pertes et chronologie. Ensuite seulement, calculer les métriques du laboratoire sur les dénominateurs vérifiés et mesurer MTTD et délai d'anticipation sur les épisodes appariables. [Protocole existant](PROTOCOLE_VALIDATION.md)

## Procédure reproductible sur observations annotées

1. Fixer la période UTC avant de consulter les scores. Conserver un journal indépendant `resilix.truth.v1` contenant les périodes normales et les phases observées. Archiver des copies cohérentes SQLite et les rapports contemporains, puis consigner leurs SHA-256. Le journal d'exemple sert à lire le format des annotations.
2. Pour V8.1, lancer l'évaluateur existant sur la copie des scores du même intervalle. Utiliser la politique gelée avec hold de 120 s comme résultat principal. Conserver les exclusions et les épisodes sans score. L'évaluateur fournit la matrice, la précision, le rappel, le F1, les faux positifs par heure et les délais logiques. Ne retenir le FP/h que si les heures normales ont une couverture contrôlée. Calculer l'accuracy à partir de la même matrice.

   ```powershell
   $root = 'D:\RESILIX_AI\V81_VALIDATION'
   python "$root\evaluate_v81_validation.py" --db "$root\scores_copy.sqlite3" --report "$root\latest.json" --truth $truth --run-id $run --since $fromUtc --until $toUtc --out $out
   ```

   Remplacer les copies et variables par celles de la nouvelle période annotée. N'utiliser ni l'option d'exemple ni le backfill comme preuve en temps réel.

3. Pour RF, lire les lots réellement archivés dans `demo_lab/sensors/runtime/rf_bank_live_experiment/scores.sqlite3`. Conserver la borne de capture, l'heure de score, les pertes et les classes. Associer chaque prédiction à une annotation de flux indépendante. L'archive actuelle ne contient ni identité ni horodatage individuel de flux. N'utiliser une annotation au niveau du lot que si la vérité terrain établit une classe homogène pour tous les flux du lot. Exclure et compter les lots mixtes impossibles à apparier.
4. Pour une comparaison, utiliser des épisodes où les cibles de chaque modèle sont annotées. Publier précision, rappel, F1 et accuracy sur leurs unités d'origine, fenêtre V8.1 ou flux RF. Pour comparer le FP/h, fixer une même règle de regroupement en épisodes et des heures normales vérifiées pour chaque moteur. Indiquer aussi les heures non couvertes et les épisodes manqués. Comparer le MTTD à partir du même début d'épisode et du premier signal effectivement disponible, et le lead time par rapport à la même phase critique indépendante. Identifier séparément les délais calculés sur la clôture logique d'une fenêtre. Pour la latence technique, distinguer transformation et inférence, fin de fenêtre → score et fin de capture → score. Un dénominateur nul ou une heure non attestée donne une métrique indisponible.
