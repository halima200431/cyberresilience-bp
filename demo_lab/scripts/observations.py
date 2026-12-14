"""Bounded local exports. Raw observations stay ignored by Git."""
from datetime import datetime, timezone
import json
from .manage import LAB, compose


def export():
    folder=LAB/'observations'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    folder.mkdir(parents=True,exist_ok=False)
    collected={}; diagnostics=[]
    for service,kind in [('nginx','http_access'),('webapp','application')]:
        result=compose('logs','--no-color','--no-log-prefix','--tail','2000',service,capture_output=True,text=True,encoding='utf-8')
        if result.returncode: raise RuntimeError('Unable to export '+service)
        rows=[]
        for line in (result.stdout+'\n'+result.stderr).splitlines():
            if not line.strip(): continue
            try: row=json.loads(line)
            except json.JSONDecodeError: diagnostics.append(service+': '+line); continue
            if row.get('kind')==kind: rows.append(row)
            else: diagnostics.append(service+': unexpected JSON record')
        collected[kind]=rows
        (folder/(kind+'.jsonl')).write_text(''.join(json.dumps(row,separators=(',',':'))+'\n' for row in rows),encoding='utf-8')
    (folder/'diagnostics.log').write_text('\n'.join(diagnostics),encoding='utf-8')
    print('Local observation export: demo_lab/observations/'+folder.name)
    return collected,diagnostics


if __name__=='__main__': export()
