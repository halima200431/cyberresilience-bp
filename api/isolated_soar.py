"""Local background orchestration for previously approved Studio simulations."""
import os
import re
from datetime import datetime, timezone
from typing import Literal
from urllib.parse import urlsplit

import httpx
from fastapi import Depends, Request
from pydantic import field_validator

from .isolated_policy import isolated_incident_allowed
from .opa_client import OPAError
from .schemas import NonBlank, valid_timestamp
from .soar_schemas import Incident, SimulatedModel


class Report(SimulatedModel):
    incident_id: NonBlank
    event_id: NonBlank
    engine_execution_id: NonBlank
    final_status: Literal['approved_simulation', 'rejected_by_human', 'expired', 'blocked']
    execution_allowed: Literal[False]
    verified_context_at: NonBlank
    verified_opa_at: NonBlank
    review_prepared_at: NonBlank
    completed_at: NonBlank

    @field_validator('verified_context_at', 'verified_opa_at', 'review_prepared_at', 'completed_at')
    @classmethod
    def valid_time(cls, value):
        return valid_timestamp(value)

    @field_validator('execution_allowed', mode='before')
    @classmethod
    def no_execution(cls, value):
        if value is not False:
            raise ValueError('Execution must remain false')
        return value


class ContextRequest(SimulatedModel):
    simulation: Literal[True] = True
    incident_id: NonBlank
    alert_id: NonBlank


def isolated_repository(request, incident_id, ApiError):
    repository=request.app.state.isolated_soar
    if repository is None or not re.fullmatch(r'SIM-INC-[a-f0-9]{64}', incident_id):
        raise ApiError(404,'NOT_FOUND','Simulation isolée introuvable')
    repository.approval(incident_id)  # Check storage identity before accessing the repository.
    return repository


def register_isolated_soar(app, authorized, ApiError):
    auth=[Depends(authorized)]
    prefix='/api/v1/isolated-soar'
    last_probe={}

    @app.get(prefix+'/engine', dependencies=auth)
    def engine(request: Request, probe: bool=False):
        dispatcher=request.app.state.isolated_dispatcher
        repository=request.app.state.isolated_soar
        configured=dispatcher.configured_locally()
        result=dict(configured=configured, enabled=bool(repository and dispatcher.enabled),
                    paused=repository.paused() if repository else None, workflow='resilix-incident',
                    approval_seconds=300, simulation=True, execution_allowed=False,
                    connectivity='UNTESTED', workflow_available=None)
        if probe and configured:
            target=urlsplit(dispatcher.url)
            origin=f'{target.scheme}://{target.netloc}'
            try:
                with httpx.Client(timeout=2,trust_env=False,follow_redirects=False) as client:
                    response=client.get(origin+'/healthz')
                    reachable=response.status_code==200 and response.json().get('status')=='ok'
                    result['connectivity']='REACHABLE' if reachable else 'UNCONFIRMED'
                    identifier=os.getenv('RESILIX_N8N_WORKFLOW_ID','')
                    key=os.getenv('RESILIX_N8N_API_KEY','')
                    if reachable and key and target.hostname in ('127.0.0.1','localhost','::1') and re.fullmatch(r'[A-Za-z0-9_-]{1,64}',identifier):
                        workflow=client.get(origin+'/api/v1/workflows/'+identifier,headers={'X-N8N-API-KEY':key})
                        if workflow.status_code==200:
                            data=workflow.json()
                            nodes=data.get('nodes')
                            result['workflow_available']=(data.get('active') is True and isinstance(nodes,list) and
                                any(n.get('type')=='n8n-nodes-base.webhook' and
                                    n.get('parameters',{}).get('path')=='resilix-incident'
                                    for n in nodes if isinstance(n,dict)) and
                                any(n.get('name')=='Persist Isolated Report' for n in nodes if isinstance(n,dict)))
            except (httpx.HTTPError,ValueError,AttributeError):
                if result['connectivity']=='UNTESTED':
                    result['connectivity']='UNCONFIRMED'
            last_probe.update(connectivity=result['connectivity'],workflow_available=result['workflow_available'],
                              checked_at=datetime.now(timezone.utc).isoformat())
        if configured:
            result.update(last_probe)
        return result

    @app.post(prefix+'/{incident_id}/dispatch', dependencies=auth)
    def dispatch(incident_id: str, request: Request):
        repo=isolated_repository(request,incident_id,ApiError)
        dispatcher=request.app.state.isolated_dispatcher
        if not dispatcher.enabled or not dispatcher.configured_locally() or repo.paused():
            raise ApiError(503,'SERVICE_UNAVAILABLE','Remise isolée indisponible')
        approval=repo.approval(incident_id)
        incident=repo.get(incident_id)
        if not approval or not incident or approval['incident']!=incident:
            raise ApiError(404,'NOT_FOUND','Incident approuvé introuvable')
        state=repo.get_incident_status(incident_id)
        if state['dispatch_started_at']:
            return state
        if incident['severity']!='critical' or incident['workflow_action']!='request_crisis_review':
            raise ApiError(422,'VALIDATION_ERROR','Revue de crise requise pour la remise')
        old=approval['evaluation']
        try:
            Incident.model_validate(incident)
            decision=request.app.state.opa_client.evaluate({
                **{key:incident[key] for key in ('incident_id','service_id','risk_id','attack_type','severity')},
                'simulation':True,
            })
        except (OPAError, ValueError):
            raise ApiError(503,'SERVICE_UNAVAILABLE','Décision OPA non confirmée') from None
        evaluation=dict(context=old['context'],assessment=old['assessment'],opa_decision=decision)
        if decision!=dict(old['opa_decision'],incident_id=incident_id) or not isolated_incident_allowed(evaluation):
            raise ApiError(409,'CONFLICT','Décision OPA divergente ou autorisation non confirmée')
        dispatcher.deliver(repo,incident_id,isolated_evaluation=evaluation)
        return repo.get_incident_status(incident_id)

    @app.post(prefix+'/{incident_id}/context', dependencies=auth)
    def context(incident_id: str, body: ContextRequest, request: Request):
        repo=isolated_repository(request,incident_id,ApiError)
        evaluation=repo.dispatch_evaluation(incident_id)
        incident=repo.get(incident_id)
        if evaluation is None or not incident or (body.incident_id,body.alert_id)!=(incident_id,incident['alert_id']):
            raise ApiError(404,'NOT_FOUND','Remise isolée non réservée')
        return dict(schema_version='1.0', **evaluation, source_alert=None, soar_payload=incident)

    @app.post(prefix+'/{incident_id}/report', dependencies=auth)
    def report(incident_id: str, body: Report, request: Request):
        if incident_id!=body.incident_id:
            raise ApiError(422,'VALIDATION_ERROR','Identifiant divergent')
        repo=isolated_repository(request,incident_id,ApiError)
        return repo.record_report(body.model_dump(mode='json'))
