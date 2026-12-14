"""Read-only, service-authenticated projections for the local Streamlit UI."""
import json
from fastapi import Depends, Query, Request


def register_dashboard(app, authorized, ApiError):
    @app.get('/api/v1/dashboard/detections', dependencies=[Depends(authorized)])
    def list_detections(request: Request, limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0)):
        with request.app.state.database.connection() as conn:
            rows = conn.execute('SELECT result_json FROM detections ORDER BY rowid DESC LIMIT ? OFFSET ?', (limit, offset)).fetchall()
        return [json.loads(row[0]) for row in rows]

    @app.get('/api/v1/dashboard/incidents', dependencies=[Depends(authorized)])
    def list_incidents(request: Request, limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0)):
        with request.app.state.database.connection() as conn:
            rows = conn.execute('SELECT payload_json FROM soar_incidents ORDER BY rowid DESC LIMIT ? OFFSET ?', (limit, offset)).fetchall()
        return [json.loads(row[0]) for row in rows]

    @app.get('/api/v1/dashboard/incidents/{incident_id}/evaluation', dependencies=[Depends(authorized)])
    def stored_evaluation(incident_id: str, request: Request):
        with request.app.state.database.connection() as conn:
            row = conn.execute('SELECT evaluation_json FROM soar_incidents WHERE incident_id=?', (incident_id,)).fetchone()
        if row is None:
            raise ApiError(404, 'NOT_FOUND', 'Incident evaluation not found')
        return json.loads(row[0])
