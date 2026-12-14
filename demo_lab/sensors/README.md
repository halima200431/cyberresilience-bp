# RESILIX BANK — capteurs Docker de laboratoire (V8.1)

**Statut : configuration de déploiement préparée, non démarrée avec Docker dans l'environnement de création.** Les tests Python contrôlent les adaptateurs et la configuration statique, pas les quatre moteurs. La présence de conteneurs ne valide ni la qualité de collecte ni le modèle V8.1.

## Démarrage sous Windows

Prérequis : Docker Desktop Linux containers, connexion Internet pour les builds, RESILIX BANK déjà lancé avec `python -m demo_lab.scripts.manage start`. Prévoir plusieurs Go libres et suffisamment de mémoire (limites des quatre capteurs : environ 4,1 Gio au total, en plus de Splunk, n8n, OPA et de la banque). En cas de manque de RAM, arrêter les autres projets non utilisés, pas les services RESILIX. Les builds peuvent échouer selon les versions, l'accès au registre, les ressources ou le réseau ; ne pas contourner les erreurs de certificats ou de signatures.

Depuis `D:\RESILIX_AI\cyberresilience-integration128` :

```powershell
$py = 'D:\RESILIX_AI\cyberresilience-bp\.venv\Scripts\python.exe'
& $py .\demo_lab\sensors\setup.py start
& $py .\demo_lab\sensors\setup.py status
```

Le script vérifie le conteneur exact `resilix-demo-lab-nginx-1` et l'interface frontend (réseau `resilix-demo-lab_bank_frontend`). Il ne modifie ni le compose bancaire, ni ses secrets, ni les services déjà lancés. Aucun nouveau port hôte, aucun montage docker.sock, aucun conteneur privilégié, aucun réseau hôte. Tstat et Suricata ont seulement NET_RAW pour la capture passive dans l'espace réseau du proxy, côté frontend uniquement ; on ne double pas le flux proxy-backend. Wazuh et AMiner sont sans réseau. Le trafic de l'hôte et des autres projets est exclu. Le laboratoire ne doit contenir que des données fictives et du trafic autorisé.

Le build Tstat utilise le dépôt officiel et enregistre la révision Git réelle dans `/etc/tstat-source-revision`. Wazuh installe le paquet depuis son dépôt signé 4.x ; Suricata utilise Debian stable avec ses règles ET Open téléchargées au build ; AMiner 2.6.1-2 utilise Debian trixie. Les versions non épinglées et les règles sont variables selon la date du build : conserver les versions et images observées pour la reproductibilité. AMiner n'est plus maintenu en amont ; réserver ce déploiement au laboratoire isolé.

Dans un autre terminal, lancer l'alimentation des journaux applicatifs :

```powershell
$py = 'D:\RESILIX_AI\cyberresilience-bp\.venv\Scripts\python.exe'
& $py .\demo_lab\sensors\feed_bank.py
```

Garder ce terminal ouvert et naviguer normalement dans la banque fictive (consultation, connexion, déconnexion). Ce lecteur utilise les journaux Docker réels, n'envoie pas de requêtes, et écrit uniquement les champs autorisés. Les données Nginx sont aussi converties au format Apache combiné pour le parseur AMiner (champs identité/referer/user-agent indisponibles marqués `-`). Il ne remplace pas le collecteur Splunk existant et n'envoie aucun doublon HEC. Les fichiers sont limités par défaut à 50 Mio chacun ; le lecteur s'arrête explicitement à la limite. Pas de reprise automatique sur un écart de collecte. Laisser un seul lecteur actif.

## AMiner : apprendre puis détecter

Au premier démarrage AMiner est en mode apprentissage. Utiliser exclusivement des sessions légitimes représentatives, distinctes des futures sessions de test. Vérifier l'absence d'erreur de parsing. Ne pas utiliser les scénarios de test pour apprendre. Lorsque la référence est constituée :

```powershell
& $py .\demo_lab\sensors\setup.py detect
& $py .\demo_lab\sensors\setup.py status
```

Cette commande recrée uniquement AMiner, en conservant son volume de persistance et en désactivant LearnMode. Attention à la relecture possible des logs et à la sauvegarde de la baseline au redémarrage : vérifier les messages AMiner et ne pas prendre une période de réinitialisation comme du trafic normal. Ne pas exécuter `start` de nouveau durant l'évaluation : il remet AMiner en apprentissage. Cette baseline est spécifique à RESILIX BANK, pas celle de l'AIT.

## Vérifier les quatre capteurs

```powershell
& $py .\demo_lab\sensors\setup.py status
Get-ChildItem .\demo_lab\sensors\runtime\tstat -Recurse -File
Get-Content .\demo_lab\sensors\runtime\suricata\eve.json -Tail 5
Get-Content .\demo_lab\sensors\runtime\bank\access.log -Tail 5
& $py .\demo_lab\sensors\setup.py export
```

- Tstat : vérifier le nom d'interface, présence des journaux `log_tcp_complete`, `log_tcp_nocomplete`, `log_udp_complete` et lignes de flux réellement clôturés. Une session TCP ouverte n'est pas nécessairement exportée immédiatement. Ne pas interpréter l'absence d'UDP comme une panne ni comme une couverture vérifiée.
- Suricata : vérifier la présence de statistiques EVE et des compteurs de paquets, puis les pertes ; une absence d'alertes pendant une navigation normale est possible. Les règles ET Open sont une nouvelle référence, pas une reproduction garantie des règles AIT. Aucun mode IPS.
- Wazuh : manager seul sans indexer, dashboard ni Filebeat (Splunk reste le SIEM). Lit le fichier EVE JSON et les deux JSONL de la banque. Utilise les règles Suricata livrées par Wazuh et quatre règles locales expérimentales, non équivalentes au corpus AIT. Vérifier les erreurs de configuration, la consommation effective des trois fichiers et le format `rule.description`, `rule.level`, `data.timestamp`. Les alertes Wazuh sont exportées via `setup.py export`. Ce script ne copie pas les secrets ni le contenu des requêtes HTTP. Le déploiement n'utilise pas d'agent sur l'hôte Windows et ne fournit pas la télémétrie système AIT.
- AMiner : vérifier démarrage, mode d'apprentissage, progression de la lecture et format JSON des anomalies. `setup.py export` sauvegarde sa sortie console (logs bornés). Les absences d'anomalies ne prouvent pas que le capteur fonctionne.

La commande `export` ne produit pas de fenêtres scellées ; elle conserve les sorties natives pour diagnostic. Les données Tstat et EVE sont en `demo_lab/sensors/runtime/`, exclu de Git. Ne jamais publier ce dossier, le fichier `.env` ou les observations brutes ; ne pas partager les éventuels détails sensibles d'alertes IDS. Les sorties Tstat et EVE ne sont pas automatiquement limitées en taille par Docker, surveiller le disque pour les sessions prolongées. Ce pack ne vise que de courtes sessions locales.

## Connexion à V8.1 : validation restante (obligatoire)

Réutiliser `RESILIXAI_V81_Live_Sensor_Bridge.zip`. Ce premier déploiement ne produit **pas** automatiquement les cinq fichiers normalisés de chaque fenêtre. Avant de le brancher au modèle, vérifier :

1. Tstat : conversion du texte natif en CSV exact pour les trois types de flux, unités et timestamps de fin originaux, et délai réel de clôture ; aucune approximation à partir des logs HTTP.
2. Wazuh : seules les alertes réelles, `data.timestamp` ou timestamp original vérifié, description `Suricata:` pour ses alertes relayées, pas de double comptage EVE. Les règles locales ne recréent pas les signaux d'origine AIT.
3. AMiner : JSON réel avec `LogData.DetectionTimestamp` et `AnalysisComponent.AnalysisComponentName` ; ne pas assimiler l'heure de calcul à l'heure du trafic sans vérifier la sémantique.
4. Mesurer continuité, pertes, retards et couvrir chaque fenêtre avant de générer `coverage.json`. Ne jamais créer de fausse attestation ou compléter arbitrairement les variables absentes par des zéros.
5. Une fois les entrées réellement compatibles, utiliser `seal_sensor_window.py` et `live_sensor_bridge.py` existants. V8.1 reste gelé. L'extension du contrat API/Streamlit pour les nouveaux scores reste séparée.

Même si les quatre services démarrent, la différence de topologie, règles, télémétrie et baseline reste un changement de distribution. Le Blind Test sera indispensable avant toute conclusion scientifique. Ne pas présenter le démarrage Docker comme une preuve d'efficacité de V8.1.

## Arrêt sans perte de données

Arrêter `feed_bank.py` avec Ctrl+C, puis :

```powershell
& $py .\demo_lab\sensors\setup.py stop
```

Le script supprime uniquement les conteneurs de `resilix-bank-sensors`, garde les volumes, logs et la baseline, et ne touche ni Splunk ni la banque. Si Nginx est recréé, stopper les capteurs puis les redémarrer pour rejoindre le nouvel espace réseau ; tout écart de capture doit être documenté. Pour un nouveau test indépendant, archiver les anciens journaux avant de commencer une nouvelle session et ne pas mélanger les baselines. Pas de suppression de volumes automatique.

## Sources techniques

- Tstat : https://github.com/Tstat-TCP-STatistic-and-Analysis-Tool/tstat et https://tstat.polito.it/HOWTO.shtml
- Suricata : https://suricata.io/ et https://docs.suricata.io/en/latest/rule-management/suricata-update.html
- Wazuh : https://documentation.wazuh.com/current/installation-guide/wazuh-server/step-by-step.html et https://documentation.wazuh.com/current/proof-of-concept-guide/integrate-network-ids-suricata.html
- AMiner : https://github.com/ait-aecid/logdata-anomaly-miner/wiki/Getting-started-(tutorial) et https://packages.debian.org/trixie/logdata-anomaly-miner

## Tests locaux du package

Voir `tests/results.txt`. Python, YAML et scripts shell analysés statiquement ; aucun Docker disponible lors de la création. Tests des vrais moteurs à faire sur le PC Windows. Les fichiers de ce package sont des ajouts uniquement sous `demo_lab/sensors/`.
