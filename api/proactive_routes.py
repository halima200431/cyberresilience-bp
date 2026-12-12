"""Additive V8.1 intake. Never publishes to HEC or creates incidents."""
import json
from datetime import datetime, timezone
from fastapi import Depends, Query, Request, Response
from jsonschema import ValidationError
from .database import canonical, Conflict
from .proactive_contract import validate_surveillance


def initialize_surveillance(db):
    with db.connection(write=True) as conn:
        conn.execute('''CREATE TABLE IF NOT EXISTS surveillance_v81 (
            score_id TEXT PRIMARY KEY, run_id TEXT NOT NULL,
            priority INTEGER NOT NULL, payload_json TEXT NOT NULL,
            ingested_at TEXT NOT NULL)''')
        conn.execute('CREATE INDEX IF NOT EXISTS surveillance_v81_run ON surveillance_v81(run_id,priority)')


def register_surveillance(app, authorized, verify_service, ApiError):
    @app.post('/api/v1/surveillance',status_code=201,dependencies=[Depends(authorized)])
    def create_score(payload: dict, request: Request, response: Response):
        try:
            validate_surveillance(payload)
            encoded=canonical(payload)
        except (ValidationError, ValueError, TypeError, OverflowError):
            raise ApiError(422,'VALIDATION_ERROR','Invalid surveillance contract') from None
        verify_service(request,payload['service_id'])
        with request.app.state.database.connection(write=True) as conn:
            old=conn.execute('SELECT payload_json,ingested_at FROM surveillance_v81 WHERE score_id=?',(payload['score_id'],)).fetchone()
            if old:
                if old[0]!=encoded: raise Conflict('score_id already used with different surveillance data')
                response.status_code=200
                return {'score':json.loads(old[0]),'ingested_at':old[1]}
            stamp=datetime.now(timezone.utc).isoformat().replace('+00:00','Z')
            conn.execute('INSERT INTO surveillance_v81 VALUES (?,?,?,?,?)',(payload['score_id'],payload['run_id'],int(payload['priority']),encoded,stamp))
        return {'score':payload,'ingested_at':stamp}

    @app.get('/api/v1/surveillance',dependencies=[Depends(authorized)])
    def list_scores(request:Request,run_id:str|None=None,priority:bool|None=None,limit:int=Query(100,ge=1,le=1000),offset:int=Query(0,ge=0)):
        clauses=[]; args=[]
        if run_id is not None: clauses.append('run_id=?');args.append(run_id)
        if priority is not None: clauses.append('priority=?');args.append(int(priority))
        where=' WHERE '+' AND '.join(clauses) if clauses else ''
        with request.app.state.database.connection() as conn:
            rows=conn.execute('SELECT payload_json,ingested_at FROM surveillance_v81'+where+' ORDER BY rowid LIMIT ? OFFSET ?',(*args,limit,offset)).fetchall()
        return [{'score':json.loads(p),'ingested_at':t} for p,t in rows]
