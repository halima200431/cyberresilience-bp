"""One reserved local simulated delivery; no real continuity action or retry loop."""
import json
import os
from urllib.parse import urlsplit

import httpx
from jsonschema import Draft202012Validator, FormatChecker, ValidationError

from .schemas import CONTRACTS, validator


class SoarDispatcher:
    def __init__(self, *, enabled=None, url=None, token=None, transport=None):
        self.enabled = (os.getenv('SOAR_DISPATCH_ENABLED', 'false').lower() == 'true'
                        if enabled is None else enabled is True)
        self.url = os.getenv('N8N_WEBHOOK_URL', '') if url is None else url
        self.token = os.getenv('N8N_WEBHOOK_TOKEN', '') if token is None else token
        self.transport = transport
        schemas = json.loads((CONTRACTS / 'openapi.json').read_text(encoding='utf-8-sig'))
        self.ack_validator = Draft202012Validator(schemas['components']['schemas']['WebhookAck'],
                                                format_checker=FormatChecker())

    def configured_locally(self):
        try:
            if (not isinstance(self.url, str) or not self.url.isascii()
                    or any(char.isspace() for char in self.url)):
                return False
            parsed = urlsplit(self.url)
            # Fixed local hosts only; never follow a redirect or log this URL.
            return (parsed.scheme in ('http', 'https') and parsed.port is not None
                    and parsed.hostname in ('127.0.0.1', 'localhost', '::1', 'host.docker.internal')
                    and parsed.username is None and parsed.password is None
                    and not parsed.query and not parsed.fragment
                    and parsed.path in ('/webhook/resilix-incident', '/webhook-test/resilix-incident')
                    and isinstance(self.token, str) and bool(self.token)
                    and all(33 <= ord(char) <= 126 for char in self.token))
        except (ValueError, TypeError):
            return False

    def deliver(self, repository, incident_id, *, isolated_evaluation=None):
        if isolated_evaluation is not None:
            if not self.enabled or not self.configured_locally():
                return
            payload = repository.claim_approved_dispatch(incident_id, True, isolated_evaluation)
        else:
            payload = repository.claim_dispatch(incident_id, self.enabled)
        if payload is None:
            return
        if not self.configured_locally():
            repository.finish_dispatch(incident_id, 'failed', 'SOAR_CONFIG_INVALID')
            return
        validator('incident').validate(payload)
        try:
            with httpx.Client(timeout=10, transport=self.transport, trust_env=False,
                              follow_redirects=False) as client:
                response = client.post(self.url, json=payload,
                                       headers={'X-Webhook-Token': self.token})
        except httpx.RequestError:
            repository.finish_dispatch(incident_id, 'unconfirmed', 'SOAR_UNAVAILABLE')
            return
        if response.status_code >= 500:
            repository.finish_dispatch(incident_id, 'unconfirmed', 'SOAR_UNAVAILABLE')
            return
        if response.status_code != 200:
            repository.finish_dispatch(incident_id, 'failed', 'SOAR_HTTP_ERROR')
            return
        try:
            ack = response.json()
            self.ack_validator.validate(ack)
            if any(ack[key] != payload[key] for key in ('event_id', 'incident_id')):
                raise ValueError('Uncorrelated ACK')
        except (ValueError, ValidationError):
            repository.finish_dispatch(incident_id, 'unconfirmed', 'SOAR_ACK_INVALID')
            return
        repository.finish_dispatch(incident_id, 'accepted')
