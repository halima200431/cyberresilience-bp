# Rapports RESILIX AI

Page Rapports : lecture seule par alerte ou incident. Les GET existants sont réutilisés ; aucun nouveau backend, stockage, workflow ou appel POST. Recherche des incidents sur une page de 1000 maximum (offset réglable) ; recherche RF ou V8.1 sur la première page de 1000. Les résultats absents ne sont pas une preuve d’absence globale. Les évaluations sans incident ne sont accessibles que si la réponse de session contient source_alert corrélé. Les rapports sont des instantanés, pas un journal exhaustif.

PDF généré en mémoire avec ReportLab, export JSON facultatif ; champs autorisés explicites, aucune donnée de features brute ni en-tête. Les justifications libres peuvent contenir des informations sensibles : vérifier avant partage. Le statut humain est distinct de l’ACK. RTO/RPO sont des objectifs, pas des mesures de reprise.

Installation : `python -m pip install -r requirements-reports.txt` dans le venv existant. Puis `python -m pytest tests/test_reporting.py tests/test_studio_presentation.py -q`. Démarrer Streamlit comme avant et tester Rapports avec les services locaux.
