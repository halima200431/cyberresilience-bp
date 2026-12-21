"""Studio SOC operator actions and explicitly isolated acceptance cases."""
import json
import sqlite3
from typing import Literal
from uuid import UUID

from fastapi import Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from api.database import Conflict
from api.risk_evaluation_schemas import RiskEvaluationResponse
from api.soc_grc import SocEvaluationResponse
from app import bank_review as journal
from app.integration import APIError, incident_id, now


class Operation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: Literal["take","note","monitor","review","evaluate","escalate","approve","reject","close","qualify","create_alert"]
    revision: int = Field(ge=0, strict=True)
    request_id: UUID
    reason: str = Field(min_length=5, max_length=2000)


class Exercise(BaseModel):
    request_id: UUID
    scenario: Literal["WEB Reconnaissance","DDoS"]


def register_soc(app, backend, auth, origin, accounts, admin, isolated, simulate, allowed, make_id):
    def connect():
        folder = journal.PATH.parent / "studio-soc"
        folder.mkdir(exist_ok=True)
        db = sqlite3.connect(folder / "operations.sqlite3", timeout=5)
        db.execute("CREATE TABLE IF NOT EXISTS cases(id TEXT PRIMARY KEY, record TEXT NOT NULL)")
        return db

    def actor(sid):
        if not accounts.get(sid):
            raise HTTPException(403, "Compte individuel requis")
        return accounts[sid]

    def read(db, aid):
        row = db.execute("SELECT record FROM cases WHERE id=?", (aid,)).fetchone()
        return json.loads(row[0]) if row else None

    def save(db, aid, case):
        db.execute("INSERT INTO cases VALUES (?,?) ON CONFLICT(id) DO UPDATE SET record=excluded.record",
                   (aid,json.dumps(case,ensure_ascii=False,allow_nan=False)))

    def source(aid):
        a = backend().get("/api/v1/alerts/"+aid)
        if (a.get("alert_id") != aid or a.get("simulation") is not True
                or a.get("attack_type_source") != "soc_qualification"):
            raise HTTPException(409,"Qualification SOC de simulation requise")
        if a.get("detector") == "random_forest" and a.get("attack_type") == "DDoS":
            return a, "RF", aid, {}
        if not aid.startswith("ALT-LIVE-") or a.get("detector") != "gradient_boosting":
            raise HTTPException(409,"Provenance de qualification non prise en charge")
        with journal.store() as db:
            row = db.execute("SELECT id FROM reviews WHERE alert_id=?", (aid,)).fetchone()
            entry = journal.case_from_store(db,row[0]) if row else None
        if not entry or not journal.eligible_review(row[0],entry):
            raise HTTPException(409,"Préalerte source ou références de couverture indisponibles")
        return a,"V8.1",row[0],dict(qualification=entry["qualification"],audit=entry.get("audit"),
                                     review=entry["review"],revision=entry["revision"])

    def evaluate(case):
        a=case["alert"]
        if case["origin"]=="RECETTE":
            payload=dict(incident_id=make_id("RECETTE",case["key"]),service_id=a["service_id"],
                         attack_type=a["attack_type"],severity=a["severity"],simulation=True)
            r=RiskEvaluationResponse.model_validate(backend().post("/api/v1/risks/evaluate",payload)).model_dump(mode="json")
        else:
            payload=dict(alert_id=a["alert_id"],incident_id=incident_id(a))
            r=SocEvaluationResponse.model_validate(backend().post("/api/v1/grc/incidents/evaluate",payload)).model_dump(mode="json")
            if r["source_alert"]!=a:
                raise HTTPException(409,"Alerte modifiée depuis son ouverture")
        d=r["opa_decision"]
        if (d["incident_id"]!=payload["incident_id"] or d["service_id"]!=a["service_id"]
                or d["source_severity"]!=a["severity"] or d["attack_type"]!=a["attack_type"]
                or d["simulation"] is not True or d["execution_allowed"] is not False or not d["human_approval_required"]):
            raise HTTPException(409,"Décision OPA non corrélée")
        return r

    def actions(c):
        state=c["status"]
        if state=="Clôturé": return []
        if state=="Signal de recette": return ["qualify"]
        if state=="Signal qualifié": return ["create_alert"]
        if state=="Escalade demandée": return ["approve","reject"]
        if state=="Incident créé":
            record=isolated.orchestration(c["incident_id"]) if isolated else {}
            return ["note","close"] if record.get("report") else ["note"]
        result=["note","monitor","review","evaluate","close"]
        if state=="À traiter": result.insert(0,"take")
        if (c.get("evaluation") and isolated and c["evaluation"]["opa_decision"]["escalation_required"] is True and allowed(c["evaluation"])): result.append("escalate")
        return result

    def load(db, aid, sid):
        actor(sid)
        import re
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,160}",aid): raise HTTPException(404,"Identifiant inconnu")
        c=read(db,aid)
        if aid.startswith("REC-"):
            if not admin(sid) or not isolated: raise HTTPException(403,"Recette administrateur isolée requise")
            if not c: raise HTTPException(404,"Dossier de recette inconnu")
        elif not c:
            a,kind,key,proof=source(aid)
            c=dict(alert=a,origin=kind,key=key,evidence=proof,status="À traiter",revision=0,history=[])
        return c

    from contextlib import closing

    @app.post("/studio-api/soc-exercises",dependencies=[Depends(origin)])
    def exercise(body:Exercise,sid=Depends(auth)):
        if not admin(sid) or not isolated: raise HTTPException(403,"Recette isolée indisponible")
        aid="REC-"+str(body.request_id)
        with closing(connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            c=read(db,aid)
            if c and (c["alert"]["attack_type"]!=body.scenario or c["owner"]!=actor(sid)):
                raise HTTPException(409,"Identifiant déjà utilisé")
            if not c:
                c=dict(origin="RECETTE",key=aid,owner=actor(sid),status="Signal de recette",revision=0,history=[],
                       evidence={"scenario":body.scenario,"source":"Exercice synthétique isolé"},
                       alert=dict(timestamp=now(),service_id="SVC-PORTAL-DEMO",
                                  attack_type=body.scenario,severity="critical" if body.scenario=="DDoS" else "high"))
                save(db,aid,c)
        return {"id":aid}

    @app.get("/studio-api/soc-exercises")
    def exercises(sid=Depends(auth)):
        actor(sid)
        if not admin(sid) or not isolated: return {"enabled":False,"ids":[]}
        with closing(connect()) as db:
            return {"enabled":True,"ids":[r[0] for r in db.execute("SELECT id FROM cases WHERE id LIKE 'REC-%' ORDER BY rowid DESC")]}

    @app.get("/studio-api/soc-register")
    def register_view(sid=Depends(auth)):
        actor(sid)
        with closing(connect()) as db:
            rows=db.execute("SELECT id,record FROM cases ORDER BY rowid DESC")
            result=[]
            for aid,raw in rows:
                c=json.loads(raw)
                if c["origin"]=="RECETTE" and not admin(sid): continue
                decision=(c.get("evaluation") or {}).get("opa_decision",{})
                result.append(dict(id=aid,origin=c["origin"],status=c["status"],incident_id=c.get("incident_id"),
                    analyst=c["history"][-1]["actor"] if c["history"] else None,alert=c["alert"],
                    classification=decision.get("classification"),reason=decision.get("reason"),
                    policy_version=decision.get("policy_version"),recommendation=decision.get("recommended_action")))
        return result

    @app.get("/studio-api/soc/{aid}")
    def detail(aid:str,sid=Depends(auth)):
        try:
            with closing(connect()) as db: c=load(db,aid,sid)
            return dict(c,actions=actions(c))
        except APIError as exc: raise HTTPException(502,str(exc)) from None

    @app.post("/studio-api/soc/{aid}",dependencies=[Depends(origin)])
    def operate(aid:str,body:Operation,sid=Depends(auth)):
        who=actor(sid)
        why=body.reason.strip()
        if len(why)<5: raise HTTPException(422,"Justification requise")
        try:
            with closing(connect()) as db, db:
                db.execute("BEGIN IMMEDIATE")
                c=load(db,aid,sid)
                op=body.action
                event=dict(actor=who,action=op,reason=why,request_id=str(body.request_id),revision=body.revision)
                prior=next((i for i in c["history"] if i["request_id"]==event["request_id"]),None)
                if prior and all(prior[k]==v for k,v in event.items()): return dict(c,actions=actions(c))
                if prior or body.revision!=c["revision"] or op not in actions(c):
                    raise HTTPException(409,"Révision ou action indisponible. Actualisez le dossier.")
                previous=c["status"]
                if op=="create_alert": c["alert"]["alert_id"]="SIM-ALT-"+aid[4:]
                if op in ("evaluate","approve","escalate"):
                    if c["origin"]!="RECETTE":
                        a,_,key,proof=source(aid)
                        if a!=c["alert"] or key!=c["key"]: raise HTTPException(409,"Source modifiée")
                        if op!="evaluate" and proof!=c["evidence"]: raise HTTPException(409,"Réévaluation des preuves requise")
                        c["evidence"]=proof
                    result=evaluate(c)
                    if op=="evaluate":
                        c["evaluation"]=result
                        event["evaluation"]=result
                    elif result!=c.get("evaluation") or result["opa_decision"]["escalation_required"] is not True or not allowed(result):
                        raise HTTPException(409,"Décision modifiée ou escalade refusée par OPA")
                    elif op=="approve":
                        if not isolated: raise HTTPException(403,"Isolation indisponible")
                        evidence=dict(alert=c["alert"],source=c["evidence"],soc_case=aid,history=c["history"],revision=c["revision"])
                        record=simulate(c["origin"],c["key"],str(body.request_id),who,why,evidence,
                                        {k:result[k] for k in ("context","assessment","opa_decision")})
                        c["incident_id"]=record["incident"]["incident_id"]
                c["status"]={"take":"En traitement","monitor":"Surveillance","review":"Revue demandée",
                    "qualify":"Signal qualifié","create_alert":"À traiter","evaluate":"Évaluée","escalate":"Escalade demandée",
                    "approve":"Incident créé","reject":"Escalade refusée","close":"Clôturé"}.get(op,previous)
                if previous!="Incident créé" and op in ("note","monitor","review","reject","take"): c.pop("evaluation",None)
                c["revision"]+=1
                c["history"].append(dict(event,previous=previous,status=c["status"],timestamp=now()))
                save(db,aid,c)
                return dict(c,actions=actions(c))
        except (Conflict,journal.ReviewConflict) as exc: raise HTTPException(409,str(exc)) from None
        except APIError as exc: raise HTTPException(502,str(exc)) from None
