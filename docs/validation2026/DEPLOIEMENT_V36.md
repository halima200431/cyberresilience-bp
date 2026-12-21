# V3.6 · Déploiement contrôlé du SOAR simulé

Ce plan n'a pas été exécuté. Les commandes de sauvegarde, d'arrêt, de configuration, de publication et de démarrage ci-dessous sont réservées à la fenêtre de déploiement autorisée.

## État constaté avant déploiement

- FastAPI `api.soc_live_main:app` sur `127.0.0.1:8010` et Studio `frontend_gateway.main:app` sur `127.0.0.1:5173` répondent. Les routes isolées V3.6 renvoient encore 404. Le lanceur `app.launch_soc_live` supervise aussi Streamlit sur 8518. Relancer ce lanceur redémarrera donc ses trois enfants. Les collecteurs, les modèles, Splunk et OPA ne nécessitent aucune opération.
- n8n 2.49.9 utilise le volume `resilix-soar_n8n_data`. Le workflow publié `rRCRdjSSIPInkcJF`, projet propriétaire `bTClSbFLl1123RiF`, version `effdbad0-3e13-4f99-9842-265bde043154`, utilise déjà le port backend 8010. Le brouillon et la version publiée correspondent. Le nouveau nœud de compte rendu est absent. Aucun traitement n8n n'était en cours ou en attente lors du contrôle. Depuis n8n, l'API protégée répond 401 sans jeton. Le service n8n répond 200 sur `/healthz`.
- Les références de credentials du webhook, du formulaire historique et des appels backend existent. Les cinq appels HTTP publiés partagent le même credential bearer. Les secrets n'ont pas été lus depuis n8n. La correspondance effective des jetons sera vérifiée à la recette.
- `SIMULATION_MODE=true` et `SOAR_DISPATCH_ENABLED=true` figurent dans `.env`. La seconde valeur appartient au transport historique et reste conservée. Les deux opt-ins V3.6 sont absents. Un compte individuel de revue est présent dans le fichier de comptes configuré. Aucun nouveau rôle administrateur n'est accordé par ce plan. OPA expose classification, escalade et priorité métier. Le démarrage OPA ne change pas.
- Le dépôt SQLite isolé est vide et son marqueur est valide. L'inventaire n'a retrouvé ni alerte RF DDoS qualifiée SOC dans la réponse consultée, ni évaluation V8.1 liée à une qualification dans le journal. Aucun ensemble de trois dossiers autorisés n'est disponible à ce stade.

## 1. Contrôles et sauvegardes

Ouvrir PowerShell à la racine du dépôt. Conserver la même session pour les étapes n8n. Une commande qui échoue arrête la phase en cours.

```powershell
Set-Location D:\RESILIX_AI\cyberresilience-integration128
$ErrorActionPreference = 'Stop'
$py = 'D:\RESILIX_AI\cyberresilience-bp\.venv\Scripts\python.exe'
$workflow = 'rRCRdjSSIPInkcJF'
$previous = 'effdbad0-3e13-4f99-9842-265bde043154'
$project = 'bTClSbFLl1123RiF'
$container = 'resilix-soar-n8n-1'
$stamp = Get-Date -Format yyyyMMdd-HHmmss
$backup = Join-Path $env:LOCALAPPDATA "RESILIX\rollback-v36-$stamp"
New-Item -ItemType Directory -Path $backup | Out-Null
$principal = [Security.Principal.WindowsIdentity]::GetCurrent().Name
icacls $backup /inheritance:r /grant:r "${principal}:(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Sauvegarde privée non confirmée' }
Copy-Item -LiteralPath .env -Destination (Join-Path $backup 'lab.env')
docker exec $container n8n export:workflow "--id=$workflow" --published "--output=/tmp/resilix-v36-published-$stamp.json"
if ($LASTEXITCODE -ne 0) { throw 'Export publié impossible' }
docker cp "${container}:/tmp/resilix-v36-published-$stamp.json" (Join-Path $backup 'published.json')
if ($LASTEXITCODE -ne 0) { throw 'Copie de la version publiée impossible' }
docker exec $container n8n export:workflow "--id=$workflow" "--output=/tmp/resilix-v36-draft-$stamp.json"
if ($LASTEXITCODE -ne 0) { throw 'Export du brouillon impossible' }
docker cp "${container}:/tmp/resilix-v36-draft-$stamp.json" (Join-Path $backup 'draft.json')
if ($LASTEXITCODE -ne 0) { throw 'Copie du brouillon impossible' }
Get-FileHash -LiteralPath (Join-Path $backup 'lab.env'),(Join-Path $backup 'published.json'),(Join-Path $backup 'draft.json')
```

Vérifier l'identité du workflow, rattacher les credentials existants sans les exporter en clair, et préparer le fichier d'import inactif.

```powershell
$env:RESILIX_DEPLOY_BACKUP_DIR = $backup
@'
import copy, json, os
from pathlib import Path

folder = Path(os.environ['RESILIX_DEPLOY_BACKUP_DIR'])
def workflow(file):
    obj = json.loads(file.read_text(encoding='utf-8-sig'))
    if isinstance(obj, list):
        assert len(obj) == 1
        return obj[0]
    return obj

published = workflow(folder/'published.json')
draft = workflow(folder/'draft.json')
candidate = workflow(Path('soar/workflows/incident-intake.json'))
assert published['id'] == draft['id'] == 'rRCRdjSSIPInkcJF'
assert published['versionId'] == draft['versionId'] == 'effdbad0-3e13-4f99-9842-265bde043154'
assert candidate['active'] is False and len(candidate['nodes']) == 40
assert len([n for n in candidate['nodes'] if n['type'].endswith('.httpRequest')]) == 6
assert all('host.docker.internal:8010/api/v1/' in n['parameters']['url']
           for n in candidate['nodes'] if n['type'].endswith('.httpRequest'))
assert not candidate.get('pinData')
previous_nodes = {n['name']: n for n in published['nodes']}
bearer = previous_nodes['Identify Business Service']['credentials']['httpBearerAuth']
for node in candidate['nodes']:
    existing = previous_nodes.get(node['name'])
    if existing and existing.get('credentials'):
        assert existing['type'] == node['type']
        node['credentials'] = copy.deepcopy(existing['credentials'])
    if node['type'].endswith('.httpRequest'):
        node.setdefault('credentials', {})['httpBearerAuth'] = copy.deepcopy(bearer)
assert candidate['active'] is False
assert next(n for n in candidate['nodes'] if n['name']=='Webhook')['credentials']['httpHeaderAuth']['id']
candidate['id'] = published['id']
for key in ('versionId','activeVersionId','versionCounter','shared','pinData'):
    candidate.pop(key,None)
(folder/'candidate.json').write_text(json.dumps([candidate],ensure_ascii=False),encoding='utf-8')
'@ | & $py -
if ($LASTEXITCODE -ne 0) { throw 'Export ou rattachement de credentials non conforme' }
```

Sauvegarder les bases FastAPI et Studio via l'API de sauvegarde SQLite. Les originaux restent en place.

```powershell
@'
import os, sqlite3
from contextlib import closing
from pathlib import Path
from dotenv import dotenv_values

env = dotenv_values('.env')
folder = Path(os.environ['RESILIX_DEPLOY_BACKUP_DIR'])
for path, name in (
    (Path(env.get('API_DB_PATH') or 'data/resilix.sqlite3'), 'api.sqlite3'),
    (Path('data/studio-isolated-simulation/incidents.sqlite3'), 'isolated.sqlite3'),
):
    with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True)) as source:
        with closing(sqlite3.connect(folder/name)) as destination:
            source.backup(destination)
            assert destination.execute('PRAGMA quick_check').fetchone() == ('ok',)
'@ | & $py -
if ($LASTEXITCODE -ne 0) { throw 'Sauvegarde SQLite non confirmée' }
```

## 2. Déployer après autorisation

1. Geler les remises pendant la bascule. Revérifier qu'aucune exécution n8n n'est en cours ou en attente. Si la version publiée, le brouillon ou le projet a changé depuis la sauvegarde, reprendre à l'étape 1.
2. Arrêter n8n seul depuis sa composition. Les commandes CLI d'import et de publication se font ensuite dans un conteneur temporaire utilisant le même volume, avec le service n8n principal arrêté.

```powershell
@'
const {DatabaseSync}=require('node:sqlite');
const db=new DatabaseSync('/home/node/.n8n/database.sqlite',{readOnly:true});
const n=db.prepare("select count(*) n from execution_entity where status in ('new','running','waiting')").get().n;
const w=db.prepare("select versionId,activeVersionId from workflow_entity where id=?").get('rRCRdjSSIPInkcJF');
if (n || w?.versionId !== 'effdbad0-3e13-4f99-9842-265bde043154' || w?.activeVersionId !== w?.versionId) process.exitCode=1;
'@ | docker exec -i $container node -
if ($LASTEXITCODE -ne 0) { throw 'Exécutions non terminées ou workflow modifié' }
docker compose -f soar/compose.yaml stop n8n
if ($LASTEXITCODE -ne 0) { throw 'Arrêt ciblé n8n non confirmé' }
docker compose -f soar/compose.yaml run --rm --no-deps -T --entrypoint node --volume "${backup}:/deploy" n8n -e 'require("node:fs").cpSync("/home/node/.n8n","/deploy/n8n-volume",{recursive:true,errorOnExist:true,force:false})'
if ($LASTEXITCODE -ne 0) { throw 'Sauvegarde du volume n8n non confirmée' }
docker compose -f soar/compose.yaml run --rm --no-deps -T --volume "${backup}:/deploy:ro" n8n import:workflow --input=/deploy/candidate.json "--projectId=$project"
if ($LASTEXITCODE -ne 0) { throw 'Import V3.6 non confirmé' }
docker compose -f soar/compose.yaml run --rm --no-deps -T n8n publish:workflow "--id=$workflow"
if ($LASTEXITCODE -ne 0) { throw 'Publication V3.6 non confirmée' }
docker compose -f soar/compose.yaml start n8n
if ($LASTEXITCODE -ne 0) { throw 'Démarrage n8n non confirmé' }
```

3. Arrêter proprement le lanceur SOC existant avec **Ctrl+C dans sa console**, puis vérifier que 8010, 8518 et 5173 sont libérés. Démarrer le même lanceur avec les paramètres V3.6 limités à ce processus et ses enfants. Le fichier `.env` reste intact. Cette commande réutilise le jeton de webhook déjà configuré côté FastAPI pour le credential historique conservé dans n8n. Si le jeton n'est pas disponible, interrompre cette phase.

```powershell
npm.cmd --prefix frontend run build
if ($LASTEXITCODE -ne 0) { throw 'Build Studio en échec' }
@'
import os, subprocess, sys
from dotenv import dotenv_values

old = dotenv_values('.env')
assert old.get('SIMULATION_MODE') == 'true' and old.get('N8N_WEBHOOK_TOKEN')
env = os.environ.copy()
env.update(SIMULATION_MODE='true', RESILIX_ISOLATED_INCIDENTS='true',
           RESILIX_ISOLATED_SOAR_ENABLED='true',
           RESILIX_ISOLATED_N8N_WEBHOOK_URL='http://127.0.0.1:5678/webhook/resilix-incident',
           RESILIX_ISOLATED_N8N_WEBHOOK_TOKEN=old['N8N_WEBHOOK_TOKEN'])
raise SystemExit(subprocess.call([sys.executable,'-m','app.launch_soc_live',
    '--api-port','8010','--ui-port','8518'],env=env))
'@ | & $py -
```

## 3. Contrôles après démarrage et feuille de recette

Depuis une seconde console PowerShell, vérifier la santé et le verrouillage des routes. Les requêtes ci-dessous ne transmettent aucun dossier.

```powershell
Set-Location D:\RESILIX_AI\cyberresilience-integration128
$py = 'D:\RESILIX_AI\cyberresilience-bp\.venv\Scripts\python.exe'
(Invoke-WebRequest -UseBasicParsing http://127.0.0.1:5678/healthz).StatusCode
(Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8010/health).StatusCode
docker exec resilix-soar-n8n-1 node -e 'fetch("http://host.docker.internal:8010/api/v1/live/overview",{redirect:"manual",signal:AbortSignal.timeout(3000)}).then(r=>{console.log(r.status);if(r.status!==401)process.exitCode=1}).catch(()=>{process.exitCode=1})'
(Invoke-RestMethod http://127.0.0.1:8181/v1/policies).result.id
@'
import httpx
from dotenv import dotenv_values
token = dotenv_values('.env')['API_TOKEN']
with httpx.Client(timeout=4,trust_env=False,follow_redirects=False) as c:
    route = 'http://127.0.0.1:8010/api/v1/isolated-soar/engine'
    assert c.get(route).status_code == 401
    r = c.get(route, headers={'Authorization':'Bearer '+token})
    r.raise_for_status()
    d = r.json()
    assert d['configured'] and d['enabled'] and d['simulation'] is True
    assert d['execution_allowed'] is False and d['approval_seconds'] == 300
    assert c.get('http://127.0.0.1:5173/studio-api/isolated-soar').status_code == 401
    print('Routes V3.6 protégées. Connecteur configuré. Remises suspendues :', d['paused'])
'@ | & $py -
if ($LASTEXITCODE -ne 0) { throw 'Contrôles V3.6 non confirmés' }
@'
const {DatabaseSync}=require('node:sqlite');
const db=new DatabaseSync('/home/node/.n8n/database.sqlite',{readOnly:true});
const row=db.prepare('select active,activeVersionId from workflow_entity where id=?').get('rRCRdjSSIPInkcJF');
const graph=db.prepare('select nodes from workflow_history where workflowId=? and versionId=?')
  .get('rRCRdjSSIPInkcJF',row?.activeVersionId);
if (!row?.active || !graph || !JSON.parse(graph.nodes).some(n=>n.name==='Persist Isolated Report' && n.credentials?.httpBearerAuth?.id)) {
  process.exitCode=1;
} else console.log('Workflow V3.6 publié :',row.activeVersionId);
'@ | docker exec -i resilix-soar-n8n-1 node -
if ($LASTEXITCODE -ne 0) { throw 'Publication V3.6 non confirmée' }
```

Vérifier que le workflow publié comporte le nœud `Persist Isolated Report`. Ouvrir Studio et se connecter avec le compte individuel habituel. La section **SOAR & OPA** doit charger. L'inventaire des trois dossiers doit être constitué à partir de qualifications réelles et d'une décision `request_crisis_review` applicable. Les trois cas sont distincts. Une préalerte expérimentale, un lot RF expérimental ou une preuve absente ne fournit pas un dossier de recette.

| Dossier | Action exclusivement dans Studio | Critère de réussite |
| --- | --- | --- |
| A | Transmettre, attendre `awaiting_approval`, puis approuver avec justification | Décision persistée avec identité et heure, `approved_simulation`, compte rendu corrélé |
| B | Transmettre, attendre `awaiting_approval`, puis refuser avec justification | Décision persistée, `rejected_by_human`, compte rendu corrélé |
| C | Transmettre, laisser passer les cinq minutes sans décision | `expired`, aucune décision persistée, compte rendu corrélé et refus d'une décision tardive |

Le workflow peut publier le compte rendu après son attente de six minutes. Après rafraîchissement de Studio, relever pour chacun le couple `incident_id` et `event_id`, l'identifiant d'exécution n8n, les états, les heures UTC, la décision et le compte rendu. Vérifier les deux invariants `simulation=true` et `execution_allowed=false`, ainsi que l'absence de deuxième remise pour le même dossier. Une décision humaine enregistrée sans compte rendu du moteur reste un résultat de recette incomplet.

Le contrôle de persistance suivant lit les trois références choisies dans SQLite. Il ne copie ni les justifications ni les noms des réviseurs dans la console.

```powershell
$env:RESILIX_RECIPE_APPROVED = Read-Host 'Incident approuvé'
$env:RESILIX_RECIPE_REJECTED = Read-Host 'Incident refusé'
$env:RESILIX_RECIPE_EXPIRED = Read-Host 'Incident expiré'
@'
import json, os, re, sqlite3
from contextlib import closing
from pathlib import Path
cases = [('APPROVED','approved_simulation','approved'),
         ('REJECTED','rejected_by_human','rejected'),('EXPIRED','expired',None)]
ids = [os.environ['RESILIX_RECIPE_'+label] for label,_,_ in cases]
assert len(set(ids)) == 3 and all(re.fullmatch(r'SIM-INC-[a-f0-9]{64}',x) for x in ids)
path = Path('data/studio-isolated-simulation/incidents.sqlite3')
with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True)) as db:
    for ident,(_,expected,verdict) in zip(ids,cases):
        row = db.execute("""SELECT i.event_id,i.dispatch_status,i.workflow_status,i.decision_json,
                                  r.payload,r.recorded_at
                          FROM soar_incidents i JOIN studio_approvals a USING (incident_id)
                          JOIN studio_soar_reports r USING (incident_id)
                          WHERE i.incident_id=?""",(ident,)).fetchone()
        assert row is not None, ident
        event,dispatch,status,decision,body,recorded_at = row
        assert (dispatch,status) == ('accepted',expected)
        report = json.loads(body)
        assert (report['incident_id'],report['event_id'],report['final_status']) == (ident,event,expected)
        assert report['simulation'] is True and report['execution_allowed'] is False
        assert report['engine_execution_id']
        if verdict:
            human = json.loads(decision)
            assert human['decision'] == verdict and all(human[k] for k in ('timestamp','decider_id','reason'))
        else:
            assert decision is None
        count = db.execute("SELECT count(*) FROM soar_audit WHERE incident_id=? AND status='dispatching'",(ident,)).fetchone()[0]
        assert count == 1
        print(ident,event,status,report['engine_execution_id'],recorded_at)
'@ | & $py -
if ($LASTEXITCODE -ne 0) { throw 'Recette intégrée incomplète ou incohérente' }
```

## 4. Retour arrière

En cas d'échec, suspendre les nouvelles remises si le compte administrateur le permet. Sinon, arrêter proprement le lanceur SOC. Si une remise est incertaine, conserver son dossier pour rapprochement. Ne pas la renvoyer. Après la fin des exécutions en cours, restaurer la publication antérieure par son identifiant de version.

```powershell
docker compose -f soar/compose.yaml stop n8n
if ($LASTEXITCODE -ne 0) { throw 'Arrêt ciblé n8n non confirmé' }
docker compose -f soar/compose.yaml run --rm --no-deps -T n8n publish:workflow "--id=$workflow" "--versionId=$previous"
if ($LASTEXITCODE -ne 0) { throw 'Retour à la publication antérieure non confirmé' }
docker compose -f soar/compose.yaml start n8n
if ($LASTEXITCODE -ne 0) { throw 'Retour du service n8n non confirmé' }
$env:RESILIX_ISOLATED_SOAR_ENABLED = 'false'
$env:RESILIX_ISOLATED_INCIDENTS = 'false'
& $py -m app.launch_soc_live --api-port 8010 --ui-port 8518
```

Ce retour arrière opérationnel désactive V3.6 côté Studio/FastAPI et rétablit le workflow n8n précédent. Il conserve les historiques et les modifications locales. Les copies SQLite et le volume sauvegardé servent à une récupération de données sur décision séparée. Ne pas les recopier sur les bases actives lors d'un retour arrière normal. Si l'ancienne version ne peut pas être publiée par son ID, maintenir n8n arrêté et valider l'import de `published.json` avant toute nouvelle remise.

## État des preuves

- **Banc automatisé V3.6** — 15 tests backend, 53 tests du graphe exporté, 16 tests React et build Vite vérifiés lors de la livraison.
- **Laboratoire** — précontrôles en lecture seule effectués. Publication V3.6, redémarrage et recette à trois dossiers en attente. Aucun résultat de recette intégré n'est attesté.
