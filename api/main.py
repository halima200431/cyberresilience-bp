from contextlib import asynccontextmanager
from pathlib import Path
import csv
import logging
import os
import secrets
import sqlite3
from uuid import uuid4
from fastapi import FastAPI, Depends, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from starlette.exceptions import HTTPException as StarletteHTTPException
from jsonschema import ValidationError as SchemaError
from .schemas import ROOT, Alert, DetectionRequest, DetectionResult, Health, validator
from .proactive_routes import initialize_surveillance, register_surveillance
from .soc_grc import register_soc_grc, validate_v81_link, validate_live_prealert_link, QualificationError
from .prealert_bridge import initialize_prealert_qualifications, register_prealert_routes
from .business_priority import register_business_priority
from .prediction import Predictor
from .database import Database, Conflict
from .soar_repository import IsolatedIncidents, SoarRepository
from .soar_dispatch import SoarDispatcher
from .soar_routes import register_soar
from .reviewer_auth import ReviewerAuth
from .services.splunk_service import send_alert, SplunkError
from .grc_schemas import RiskContext
from .risk_evaluation_schemas import RiskEvaluationRequest, RiskEvaluationResponse
from grc.risk_engine import evaluate_risk, RiskMappingError
from grc.bia_risk_link import (
    get_risk_context,
    IntegrationError,
    UnknownRiskError,
)
from .opa_client import (
    OPAClient,
    OPAInvalidInput,
    OPAInvalidDecision,
    OPAUnavailable,
)

logger = logging.getLogger(__name__)
bearer = HTTPBearer(auto_error=False)


def publish_alert_to_splunk(alert: dict) -> None:
    """Publish a newly persisted alert to Splunk HEC."""

    enabled = os.getenv(
        "SPLUNK_ENABLED", "false"
    ).strip().lower() == "true"

    if not enabled:
        return

    try:
        send_alert(alert)

        logger.info(
            "Alert %s accepted by Splunk HEC",
            alert["alert_id"]
        )

    except SplunkError as exc:
        logger.warning(
            "Splunk delivery not confirmed for alert %s: %s",
            alert["alert_id"],
            exc
        )


class ApiError(Exception):
    def __init__(self, status, code, message):
        self.status, self.code, self.message = status, code, message


def error(status, code, message, details=None):
    body = {'error': {'code': code, 'message': message, 'details': details or []}}
    return JSONResponse(status_code=status, content=body, headers={'WWW-Authenticate': 'Bearer'} if status == 401 else None)


def create_app(*, model_path=None, db_path=None, catalog_path=None, token=None):
    @asynccontextmanager
    async def lifespan(app):
        if os.getenv('SIMULATION_MODE', 'true').lower() != 'true':
            raise RuntimeError('Only simulation mode is supported')
        app.state.token = token if token is not None else os.getenv('API_TOKEN', '')
        if not app.state.token.strip():
            raise RuntimeError('Set API_TOKEN before starting the backend')
        app.state.predictor = Predictor(Path(model_path or ROOT / 'models' / 'random_forest.joblib'))
        app.state.database = Database(db_path or os.getenv('API_DB_PATH') or ROOT / 'data' / 'resilix.sqlite3')
        with Path(catalog_path or ROOT / 'grc' / 'services.csv').open(encoding='utf-8-sig', newline='') as handle:
            reader = csv.DictReader(handle)
            if 'service_id' not in (reader.fieldnames or []):
                raise RuntimeError('Service catalog has no service_id column')
            app.state.services = {row['service_id'].strip() for row in reader if row['service_id']}
        if not app.state.services:
            raise RuntimeError('Service catalog is empty')
        app.state.database.initialize()
        app.state.reviewer_auth = ReviewerAuth()
        initialize_surveillance(app.state.database)
        initialize_prealert_qualifications(app.state.database)
        app.state.soar_repository = SoarRepository(app.state.database)
        app.state.soar_repository.initialize()
        app.state.soar_dispatcher = SoarDispatcher()
        app.state.isolated_soar = None
        if os.getenv('RESILIX_ISOLATED_INCIDENTS') == 'true':
            isolated = IsolatedIncidents(Database(ROOT/'data/studio-isolated-simulation/incidents.sqlite3'))
            try:
                isolated.initialize()
            except (OSError, ValueError, sqlite3.Error):
                logger.warning('Isolated SOAR storage unavailable')
            else:
                app.state.isolated_soar = isolated
        app.state.isolated_dispatcher = SoarDispatcher(
            enabled=os.getenv('RESILIX_ISOLATED_SOAR_ENABLED') == 'true',
            url=os.getenv('RESILIX_ISOLATED_N8N_WEBHOOK_URL', ''),
            token=os.getenv('RESILIX_ISOLATED_N8N_WEBHOOK_TOKEN', ''),
        )
        app.state.opa_client = OPAClient()
        app.state.validators = {name: validator(name) for name in ('alert', 'detection-request', 'detection', 'error')}
        yield

    app = FastAPI(title='RESILIX AI — Detection API', version='1.0.0', lifespan=lifespan)

    def authorized(request: Request, credentials: HTTPAuthorizationCredentials | None = Depends(bearer)):
        if credentials is None or not secrets.compare_digest(credentials.credentials.encode(), request.app.state.token.encode()):
            raise ApiError(401, 'UNAUTHENTICATED', 'Missing or invalid service token')

    def verify_service(request, service_id):
        if service_id not in request.app.state.services:
            raise ApiError(404, 'NOT_FOUND', 'Service not found in demo catalog')

    @app.exception_handler(ApiError)
    async def api_error(request, exc):
        return error(exc.status, exc.code, exc.message)

    @app.exception_handler(Conflict)
    async def conflict_error(request, exc):
        return error(409, 'CONFLICT', str(exc))

    @app.exception_handler(RequestValidationError)
    async def validation_error(request, exc):
        if any(item['type'] == 'json_invalid' for item in exc.errors()):
            return error(400, 'BAD_REQUEST', 'Malformed JSON')
        # Avoid reflecting user data or raw Pydantic input/context.
        details = [{'field': str(item['loc'][0]) if item['loc'] else 'body', 'reason': item['type']} for item in exc.errors()]
        return error(422, 'VALIDATION_ERROR', 'Invalid request', details)

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request, exc):
        codes = {400: 'BAD_REQUEST', 401: 'UNAUTHENTICATED', 403: 'FORBIDDEN', 404: 'NOT_FOUND', 405: 'BAD_REQUEST', 422: 'VALIDATION_ERROR', 503: 'SERVICE_UNAVAILABLE'}
        return error(exc.status_code, codes.get(exc.status_code, 'INTERNAL_ERROR'), 'Request could not be processed')

    @app.exception_handler(sqlite3.OperationalError)
    async def database_error(request, exc):
        logger.error('SQLite unavailable', exc_info=exc)
        return error(503, 'SERVICE_UNAVAILABLE', 'Storage unavailable')

    @app.exception_handler(Exception)
    async def internal_error(request, exc):
        logger.error('Backend failure', exc_info=exc)
        return error(500, 'INTERNAL_ERROR', 'Internal backend error')

    error_content = {'application/json': {'schema': validator('error').schema}}
    def documented_errors(*codes):
        return {code: {'description': 'Common API error', 'content': error_content} for code in codes}

    @app.get('/health', response_model=Health, responses=documented_errors(503))
    def health(request: Request):
        with request.app.state.database.connection() as conn:
            conn.execute('SELECT 1 FROM detections LIMIT 1')
        return {'status': 'ok'}

    @app.post('/api/v1/detections', status_code=201, response_model=DetectionResult, dependencies=[Depends(authorized)], responses={200: {'model': DetectionResult, 'description': 'Identical replay'}, **documented_errors(400,401,404,409,422,500,503)})
    def detect(payload: DetectionRequest, request: Request, response: Response):
        data = payload.model_dump(mode='json')
        try:
            request.app.state.validators['detection-request'].validate(data)
        except SchemaError:
            raise ApiError(422, 'VALIDATION_ERROR', 'Invalid detection contract') from None
        verify_service(request, payload.service_id)
        def make_result():
            label, score = request.app.state.predictor.predict(payload.features)
            common = {'schema_version': '1.0', 'event_id': payload.event_id, 'detector': 'random_forest', 'model_version': request.app.state.predictor.version, 'predicted_label': label, 'attack_score': score, 'service_id': payload.service_id, 'timestamp': payload.timestamp, 'simulation': True}
            alert = None
            if label == 'ATTACK':
                alert = {**common, 'alert_id': 'ALT-' + uuid4().hex, 'severity': payload.severity, 'attack_type': payload.attack_type, 'attack_type_source': payload.attack_type_source}
                request.app.state.validators['alert'].validate(alert)
            result = {**common, 'detection_id': 'DET-' + uuid4().hex, 'alert': alert}
            request.app.state.validators['detection'].validate(result)
            return result
        result, created = request.app.state.database.record_detection(data, make_result)
        if created and result["alert"] is not None:
            publish_alert_to_splunk(result["alert"])

        response.status_code = 201 if created else 200

        # Return the exact persisted payload; do not inject optional null fields.
        return JSONResponse(status_code=response.status_code, content=result)
    @app.post('/api/v1/alerts', status_code=201, response_model=Alert, response_model_exclude_none=True, dependencies=[Depends(authorized)], responses={200: {'model': Alert, 'description': 'Identical replay'}, **documented_errors(400,401,404,409,422,500,503)})
    def create_alert(payload: Alert, request: Request, response: Response):
        data = payload.model_dump(mode='json', exclude_none=True)
        try:
            request.app.state.validators['alert'].validate(data)
        except SchemaError:
            raise ApiError(422, 'VALIDATION_ERROR', 'Invalid alert contract') from None
        verify_service(request, payload.service_id)
        try:
            if data.get('alert_id', '').startswith('ALT-LIVE-'):
                validate_live_prealert_link(request.app.state.database, data)
            else:
                validate_v81_link(request.app.state.database, data)
        except QualificationError:
            raise ApiError(422, 'VALIDATION_ERROR', 'Missing or inconsistent V8.1 qualification context') from None
        result, created = request.app.state.database.record_alert(data)
        if created:
            publish_alert_to_splunk(result)

        response.status_code = 201 if created else 200
        return result

    @app.get('/api/v1/alerts', response_model=list[Alert], response_model_exclude_none=True, dependencies=[Depends(authorized)], responses=documented_errors(401,500,503))
    def list_alerts(request: Request):
        return request.app.state.database.list_alerts()

    @app.get('/api/v1/alerts/{alert_id}', response_model=Alert, response_model_exclude_none=True, dependencies=[Depends(authorized)], responses=documented_errors(401,404,500,503))
    def get_alert(alert_id: str, request: Request):
        result = request.app.state.database.get_alert(alert_id)
        if result is None:
            raise ApiError(404, 'NOT_FOUND', 'Alert not found')
        return result

    @app.get(
        '/api/v1/grc/risks/{risk_id}/context',
        response_model=RiskContext,
        dependencies=[Depends(authorized)],
        responses=documented_errors(401, 404, 500, 503),
    )
    def read_risk_context(risk_id: str, request: Request):
        try:
            context = RiskContext.model_validate(
                get_risk_context(risk_id)
            )
        except UnknownRiskError:
            raise ApiError(
                404, 'NOT_FOUND', 'Risk not found'
            ) from None
        except (IntegrationError, OSError, csv.Error, ValueError):
            raise ApiError(
                503,
                'SERVICE_UNAVAILABLE',
                'GRC/BIA context unavailable',
            ) from None

        verify_service(request, context.service_id)

        return context

    @app.post(
        '/api/v1/policies/evaluate',
        dependencies=[Depends(authorized)],
        responses=documented_errors(
            400, 401, 404, 422, 500, 502, 503
        ),
    )
    def evaluate_policy(payload: dict, request: Request):
        try:
            validator('opa-input').validate(payload)
        except SchemaError:
            raise ApiError(
                422,
                'VALIDATION_ERROR',
                'Invalid OPA input contract',
            ) from None

        verify_service(request, payload['service_id'])

        try:
            context = RiskContext.model_validate(
                get_risk_context(payload['risk_id'])
            )
        except UnknownRiskError:
            raise ApiError(
                404,
                'NOT_FOUND',
                'Risk not found',
            ) from None
        except (IntegrationError, OSError, csv.Error, ValueError):
            raise ApiError(
                503,
                'SERVICE_UNAVAILABLE',
                'GRC/BIA context unavailable',
            ) from None

        if context.service_id != payload['service_id']:
            raise ApiError(
                422,
                'VALIDATION_ERROR',
                'Risk and business service mismatch',
            )

        if context.attack_type != payload['attack_type']:
            raise ApiError(
                422,
                'VALIDATION_ERROR',
                'Risk and attack type mismatch',
            )

        return evaluate_opa(payload, request)

    def evaluate_opa(payload, request):
        try:
            decision = request.app.state.opa_client.evaluate(
                payload
            )
        except OPAInvalidInput:
            raise ApiError(
                422,
                'VALIDATION_ERROR',
                'Invalid OPA input',
            ) from None
        except OPAInvalidDecision:
            raise ApiError(
                502,
                'UPSTREAM_ERROR',
                'Invalid OPA decision',
            ) from None
        except OPAUnavailable:
            raise ApiError(
                503,
                'SERVICE_UNAVAILABLE',
                'OPA service unavailable',
            ) from None

        return decision

    @app.post(
        '/api/v1/risks/evaluate',
        response_model=RiskEvaluationResponse,
        dependencies=[Depends(authorized)],
        responses=documented_errors(400, 401, 404, 422, 500, 502, 503),
    )
    def evaluate_registered_risk(payload: RiskEvaluationRequest, request: Request):
        verify_service(request, payload.service_id)
        try:
            result = evaluate_risk(
                payload.service_id, payload.attack_type, payload.risk_id
            )
        except UnknownRiskError:
            raise ApiError(404, 'NOT_FOUND', 'Risk not found') from None
        except RiskMappingError:
            raise ApiError(422, 'VALIDATION_ERROR', 'Risk and incident context mismatch') from None
        except (IntegrationError, OSError, csv.Error, ValueError, KeyError):
            raise ApiError(503, 'SERVICE_UNAVAILABLE', 'GRC/BIA assessment unavailable') from None

        # Project precisely the six fields required by the existing OPA contract.
        opa_input = payload.model_dump(mode='json')
        opa_input['risk_id'] = result['context']['risk_id']
        decision = evaluate_opa(opa_input, request)
        return RiskEvaluationResponse.model_validate({
            **result, 'opa_decision': decision,
        })

    register_surveillance(app, authorized, verify_service, ApiError)
    register_prealert_routes(app, authorized, ApiError, documented_errors)
    evaluate_soc_incident = register_soc_grc(app, authorized, evaluate_registered_risk, ApiError, documented_errors)
    register_soar(app, authorized, evaluate_soc_incident, ApiError, documented_errors)
    register_business_priority(app, authorized, evaluate_registered_risk, evaluate_soc_incident, ApiError, documented_errors)
    from .dashboard_routes import register_dashboard
    register_dashboard(app, authorized, ApiError)
    return app


app = create_app()
