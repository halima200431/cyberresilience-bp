# RESILIXAI-143 — Vérification locale du modèle V8.1

Source : sortie PowerShell communiquée par Hidaya le 12 décembre 2026.

- Python V7, numpy 2.3.5, scikit-learn 1.8.0, scipy 1.17.0, joblib 1.5.3, torch 2.10.0+cpu, threadpoolctl 3.6.0.
- SHA-256 attendu vérifié : `71d0cf081ea3f2fe20e7ca6bfc541a61f527ae4b4dcc586d66b7b03edba1d8f9`.
- HistGradientBoostingClassifier ; 12 variables initiales, 56 variables dérivées, fenêtre 30 s ; seuil 0.8223336775570512 ; persistance 120 s.
- Matrice (20,56), scores finis dans [0,1]. Aucun franchissement du seuil.
- MODEL INTEGRITY: OK ; MODEL LOADING: OK ; PREPROCESSING: OK ; SYNTHETIC INFERENCE: OK ; RESILIXAI-143: PASS.

Validation du chargement et du prétraitement, pas de performance indépendante ni d'intégration réelle.
