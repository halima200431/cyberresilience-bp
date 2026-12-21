from .soar_schemas import IncidentStatusResponse, WorkflowStatusRequest, WorkflowStatusResponse
"""Simulated SOAR incident, reviewer decision and workflow status routes."""
from fastapi import Depends, Request, Response

from .schemas import validator
from .soc_grc import SocEvaluationRequest
from .soar_schemas import Incident, HumanDecisionRequest, HumanDecision
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from .soar_repository import utc_now
from .isolated_soar import isolated_repository, register_isolated_soar


def register_soar(app, authorized, evaluate_soc_incident, ApiError, documented_errors):
    register_isolated_soar(app, authorized, ApiError)

    def status_repository(request, incident_id):
        if request.url.path.startswith('/api/v1/isolated-soar/'):
            return isolated_repository(request,incident_id,ApiError)
        return request.app.state.soar_repository
    @app.post('/api/v1/incidents', response_model=Incident, status_code=201,
              dependencies=[Depends(authorized)],
              responses={200: {'model': Incident, 'description': 'Identical replay'},
                         **documented_errors(400, 401, 404, 409, 422, 500, 502, 503)})
    def create_incident(payload: Incident, request: Request, response: Response):
        data = payload.model_dump(mode='json')
        validator('incident').validate(data)
        if data['alert_id'].startswith('ALT-LIVE-') or data['event_id'].startswith('EVT-LIVE-'):
            raise ApiError(422,'VALIDATION_ERROR','Experimental live V8.1 cannot create or dispatch incidents')
        repository = request.app.state.soar_repository
        old = repository.matching(data)
        if old is None:
            # Reuse the existing qualified-alert/GRC/OPA function unchanged.
            # Its route never dispatches: n8n context calls cannot create a loop.
            evaluation = evaluate_soc_incident(
                SocEvaluationRequest(alert_id=data['alert_id'], incident_id=data['incident_id']), request)
            if evaluation.soar_payload is None or evaluation.soar_payload != data:
                raise ApiError(422, 'VALIDATION_ERROR', 'Incident does not match the qualified crisis recommendation')
            result, created = repository.create(data, evaluation.model_dump(mode='json'))
        else:
            result, created = old, False
        # Commit/claim before network IO. Exact replay can release a never-sent
        # disabled item after explicit configuration, but cannot resend an attempt.
        request.app.state.soar_dispatcher.deliver(repository, data['incident_id'])
        response.status_code = 201 if created else 200
        return result

    @app.get('/api/v1/incidents/{incident_id}', response_model=Incident,
             dependencies=[Depends(authorized)], responses=documented_errors(401, 404, 500, 503))
    def get_incident(incident_id: str, request: Request):
        result = request.app.state.soar_repository.get(incident_id)
        if result is None:
            raise ApiError(404, 'NOT_FOUND', 'Incident not found')
        return result
    reviewer_basic = HTTPBasic(auto_error=False)

    def require_verified_reviewer(
        request: Request,
        credentials: HTTPBasicCredentials | None = Depends(
            reviewer_basic
        ),
    ):
        auth = request.app.state.reviewer_auth

        if not auth.accounts:
            raise ApiError(
                403,
                'FORBIDDEN',
                'Individual reviewer authentication is not configured'
            )

        if (
            request.client is None
            or request.client.host not in ('127.0.0.1', '::1')
        ):
            raise ApiError(
                403,
                'FORBIDDEN',
                'Reviewer authentication requires local access'
            )

        if credentials is None:
            raise ApiError(
                401,
                'UNAUTHENTICATED',
                'Individual reviewer credentials required'
            )

        decider_id = auth.authenticate(
            credentials.username,
            credentials.password,
        )

        if decider_id is None:
            raise ApiError(
                403,
                'FORBIDDEN',
                'Reviewer authentication failed'
            )

        return decider_id

    @app.post('/api/v1/isolated-soar/{incident_id}/decision', response_model=HumanDecision, status_code=201)
    @app.post(
        '/api/v1/incidents/{incident_id}/decision',
        response_model=HumanDecision,
        status_code=201,
        responses={
            200: {
                'model': HumanDecision,
                'description': 'Identical replay'
            },
            **documented_errors(
                400, 401, 403, 404, 409, 422, 500, 503
            )
        }
    )
    def record_decision(
        incident_id: str,
        payload: HumanDecisionRequest,
        request: Request,
        response: Response,
        decider_id: str = Depends(require_verified_reviewer),
    ):
        repository = status_repository(request,incident_id)

        if repository.get(incident_id) is None:
            raise ApiError(
                404,
                'NOT_FOUND',
                'Incident not found'
            )

        decision = {
            'incident_id': incident_id,
            'decider_id': decider_id,
            'decision': payload.decision,
            'reason': payload.reason,
            'timestamp': utc_now(),
            'simulation': True,
            'execution_allowed': False,
        }

        result, created = repository.record_human_decision(
            decision
        )

        response.status_code = 201 if created else 200

        return result


    @app.get('/api/v1/isolated-soar/{incident_id}/status', response_model=IncidentStatusResponse,
             dependencies=[Depends(authorized)])
    @app.get(
        '/api/v1/incidents/{incident_id}/status',
        response_model=IncidentStatusResponse,
        dependencies=[Depends(authorized)],
        responses=documented_errors(
            401, 403, 404, 500, 503
        ),
    )
    def get_incident_status(
        incident_id: str,
        request: Request,
    ):
        repository = status_repository(request,incident_id)
        result = repository.get_incident_status(incident_id)

        if result is None:
            raise ApiError(
                404,
                'NOT_FOUND',
                'Incident not found'
            )

        return result

    @app.post('/api/v1/isolated-soar/{incident_id}/status', response_model=WorkflowStatusResponse,
              status_code=201, dependencies=[Depends(authorized)])
    @app.post(
        '/api/v1/incidents/{incident_id}/status',
        response_model=WorkflowStatusResponse,
        status_code=201,
        dependencies=[Depends(authorized)],
        responses={
            200: {
                'model': WorkflowStatusResponse,
                'description': 'Identical replay'
            },
            **documented_errors(
                400, 401, 403, 404, 409, 422, 500, 503
            )
        },
    )
    def record_workflow_status(
        incident_id: str,
        payload: WorkflowStatusRequest,
        request: Request,
        response: Response,
    ):
        if incident_id != payload.incident_id:
            raise ApiError(
                422,
                'VALIDATION_ERROR',
                'Incident identifier mismatch'
            )

        repository = status_repository(request,incident_id)

        if repository.get(incident_id) is None:
            raise ApiError(
                404,
                'NOT_FOUND',
                'Incident not found'
            )

        result, created = repository.record_workflow_status(
            payload.model_dump(mode='json')
        )

        response.status_code = 201 if created else 200

        return result
