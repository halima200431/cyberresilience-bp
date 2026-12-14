"""Allowlisted JSON application events. No form, query, cookie or credential logs."""
from datetime import datetime, timezone
import hashlib
import hmac
import json
import sys
from flask import current_app, g, has_request_context, request


def utc():
    return datetime.now(timezone.utc).isoformat(timespec='milliseconds').replace('+00:00','Z')


def opaque(kind, value):
    digest=hmac.new(current_app.secret_key.encode(),f'{kind}:{value}'.encode(),hashlib.sha256).hexdigest()
    return kind+'_'+digest[:16]


def event(name, *, reason=None, entity=None):
    contextual=has_request_context()
    user=getattr(g,'user',None) if contextual else None
    data=dict(kind='application',component='resilix_bank',simulation=True,timestamp=utc(),event=name,
              request_id=getattr(g,'request_id',None) if contextual else None,
              route=request.url_rule.rule if contextual and request.url_rule else None,
              actor_ref=opaque('actor',user['id']) if user else 'anonymous')
    if reason is not None: data['reason_code']=reason
    if entity is not None: data['entity_ref']=opaque('entity',entity)
    sink=current_app.config.get('LOG_SINK') or sys.stdout
    print(json.dumps(data,ensure_ascii=True,separators=(',',':')),file=sink,flush=True)
