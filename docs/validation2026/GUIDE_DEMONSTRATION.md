# Guide de démonstration : anticipation WEB (V8.1) et détection DDoS (RF E0)

Durée conseillée : 15 minutes. Tout se passe dans **IA & SOC → Surveillance bancaire** (http://127.0.0.1:8518). Les résultats bancaires réels restent en haut de la page, le **Canal expérimental isolé** en dessous.

## 0. Préparation (la veille)

```powershell
Set-Location -LiteralPath 'D:\RESILIX_AI\cyberresilience-integration128'
pwsh -NoProfile -File .\scripts\recette.ps1 -Action Etat
pwsh -NoProfile -File .\scripts\recette.ps1 -Action Demarrer
pwsh -NoProfile -File .\scripts\recette.ps1 -Action Verifier
pwsh -NoProfile -File .\scripts\recette.ps1 -Action TestsExercices
```

* Après l'installation du correctif, la console SOC (FastAPI + Streamlit) doit être relancée pour charger le nouveau code : fermer sa console par Ctrl+C, puis relancer `Demarrer`. Les autres collecteurs n'ont pas besoin d'être relancés.
* Splunk : la livraison des exercices utilise la configuration HEC existante de `.env` (`SPLUNK_ENABLED=true`, `SPLUNK_INDEX=resilix_alerts`, HEC local port 8088). Rien n'est modifié par le correctif.
* SOAR (facultatif, pour l'étape T6) : ajouter dans `.env` les variables dédiées au laboratoire `EXERCISE_N8N_ENABLED=true`, `EXERCISE_N8N_URL=http://127.0.0.1:5678/webhook-test/resilix-incident` (ou `/webhook/...` si le workflow est publié) et `EXERCISE_N8N_TOKEN=<jeton du webhook>`. Sans elles, la chaîne s'arrête proprement à OPA et l'indique.
* Approbation humaine : un compte individuel de revue doit exister (`app/create_reviewer.py`, puis `REVIEWER_ACCOUNTS_PATH` dans `.env`).
* Faire un premier passage complet la veille pour vérifier Splunk, puis exporter les preuves.

## 1. Situation normale (1 min)

En haut de la page, montrer les cases bancaires réelles : scores V8.1 faibles (aucun franchissement), lots RF classés BENIGN, couverture `UNVERIFIED_PARTIAL`. Message à faire passer : la collecte et l'inférence fonctionnent sur la banque, mais la banque ne fournit pas d'attaque. D'où le canal expérimental.

## 2. Scénario WEB proactif (5 min)

1. Dans **Contrôle des exercices**, choisir une pause de 1 s, cliquer **Démarrer la simulation WEB**.
2. Pendant la phase de contexte (fenêtres avant T0), le score V8.1 reste proche de 0.
3. Au franchissement, la case **État · exercice WEB** passe à **Préalerte expérimentale**, avec le score calculé, le seuil 0.8223336775570512 et le message « Signal précurseur WEB — qualification SOC requise. »
4. Montrer le tableau **Anticipation mesurée** : préalerte 240 s avant la règle SIEM sur Wheeler et 1 276 s avant la phase critique (Wilson : 60 s et 1 317 s).
5. Insister sur les limites, affichées sous le tableau : horloge de la trace, jeu de test déjà exploité, détection après le début de la reconnaissance.
6. **Mettre en pause** puis **Reprendre** pour montrer les contrôles.

## 3. Qualification et continuité WEB (3 min)

1. Dans **Preuves et qualification SOC**, sélectionner le run WEB, ouvrir **Qualification SOC, GRC/BIA, OPA, SOAR et PCA/PRA**.
2. Gravité `high`, saisir une justification, cocher la confirmation, cliquer **Qualifier et consulter GRC / OPA**.
3. Résultat attendu : RISK-011, score 12, RTO 240 min, RPO 60 min, OPA `request_analyst_review`, `execution_allowed=false`. Les recommandations PCA/PRA sont préparées avant la phase critique.

## 4. Scénario DDoS réactif (4 min)

1. Cliquer **Démarrer la simulation DDoS**.
2. Phase A : flux BENIGN classés BENIGN. Phase B : premières classifications DDoS, la case **État · exercice DDoS** passe à **Alerte DDoS expérimentale**. Phase D : retour à des classifications BENIGN, sans nouvelle alerte.
3. Montrer le tableau par phase (erreurs vs annotation) et la règle P99, qui ne détecte aucun flux DDoS.
4. Qualification : gravité `critical`, justification d'au moins 24 caractères, cocher « Impact critique documenté… ». OPA renvoie `request_crisis_review`. Si `EXERCISE_N8N_*` est configuré, SOAR doit répondre `accepted` (T6).
5. **Décision humaine** : saisir le compte de revue, choisir `approved` ou `rejected`, motiver. T7 est enregistré, aucune action n'est exécutée.

## 5. Preuves (2 min)

```powershell
pwsh -NoProfile -File .\scripts\recette.ps1 -Action VerifierSimulation -RunId <identifiant_du_run>
pwsh -NoProfile -File .\scripts\recette.ps1 -Action EvaluerSimulation -RunId <identifiant_du_run>
```

`VerifierSimulation` demande un compte Splunk local en lecture et doit afficher `verified: True` et `signals_verified: True`. `EvaluerSimulation` écrit `docs/validation2026/exercice-<type>-<run>.json` (matrices complètes, toutes les fenêtres ou tous les flux).

Recherche Splunk à montrer :

```
index=resilix_alerts source="resilix:exercise" (sourcetype="resilix:exercise:prealert" OR sourcetype="resilix:exercise:alert" OR sourcetype="resilix:exercise:qualification") | spath | table _time sourcetype run_id scenario score status severity opa_action soar
```

Le bouton **Exporter les preuves de l'exercice** produit un ZIP avec l'état, les observations, les préalertes et alertes, la revue et la recherche SPL.

## Si un résultat ne vient pas

* Pas de préalerte : vérifier `failed_checks` dans le message rouge (contrat du modèle, provenance, traçabilité du score). Ne jamais modifier le seuil.
* Splunk `blocked` dans `delivery.json` : la configuration HEC de `.env` ne correspond pas au périmètre local (index `resilix_alerts`, hôte local, port 8088).
* SOAR `failed` ou `unconfirmed` : vérifier le workflow n8n et `EXERCISE_N8N_*`. La qualification et OPA restent valides.
