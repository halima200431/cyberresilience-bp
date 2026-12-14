"""Only routes already present in the common OpenAPI; no status/auth extension."""
from fastapi import Depends, Request, Response

from .schemas import validator
from .soc_grc import SocEvaluationRequest
from .soar_schemas import Incident, HumanDecisionRequest, HumanDecision


def register_soar(app, authorized, evaluate_soc_incident, ApiError, documented_errors):
    @app.post('/api/v1/incidents', response_model=Incident, status_code=201,
              dependencies=[Depends(authorized)],
              responses={200: {'model': Incident, 'description': 'Identical replay'},
                         **documented_errors(400, 401, 404, 409, 422, 500, 502, 503)})
    def create_incident(payload: Incident, request: Request, response: Response):
        data = payload.model_dump(mode='json')
        validator('incident').validate(data)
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

    def require_verified_reviewer():
        # Explicitly blocked by the user's decision: do not promote a shared
        # API token, form name, header or n8n account to an individual identity.
        raise ApiError(403, 'FORBIDDEN', 'Individual reviewer authentication is not configured')

    @app.post('/api/v1/incidents/{incident_id}/decision', response_model=HumanDecision,
              status_code=201, dependencies=[Depends(authorized), Depends(require_verified_reviewer)],
              responses={200: {'model': HumanDecision, 'description': 'Identical replay'},
                         **documented_errors(400, 401, 403, 404, 409, 422, 500, 503)})
    def record_decision(incident_id: str, payload: HumanDecisionRequest):
        # No accepting implementation until an identity provider and roles are
        # approved. Even a valid body and service token cannot reach storage.
        raise ApiError(403, 'FORBIDDEN', 'Individual reviewer authentication is not configured')
