"""Create a local copy of the existing n8n export with the agreed FastAPI port."""
import argparse
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]


def configured_workflow(port=8010):
    if type(port) is not int or not 1024<=port<=65535 or port in (8000,8088,8089,5678,8181,8501):
        raise ValueError('Choose a dedicated API port (8010 recommended)')
    p=json.loads((ROOT/'soar/workflows/incident-intake.json').read_text(encoding='utf-8-sig'))
    count=0
    for node in p['nodes']:
        if node['type']=='n8n-nodes-base.httpRequest':
            url=node['parameters'].get('url','')
            if 'http://host.docker.internal:8000/' in url:
                node['parameters']['url']=url.replace('http://host.docker.internal:8000/',f'http://host.docker.internal:{port}/')
                count+=1
    if count==0: raise ValueError('No expected backend URLs found; review the source export')
    return p,count


def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--port',type=int,default=8010);a=ap.parse_args()
    p,n=configured_workflow(a.port)
    folder=ROOT/'data/integration128'; folder.mkdir(parents=True,exist_ok=True)
    path=folder/f'incident-intake-{a.port}.json'
    with path.open('x',encoding='utf-8') as f:json.dump(p,f,indent=2,ensure_ascii=False)
    print(f'{n} existing HTTP node URLs adapted. Import locally: {path}')

if __name__=='__main__':main()
