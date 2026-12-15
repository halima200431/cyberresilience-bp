"""Additive ASGI entrypoint: existing authenticated API and read-only SOC projection."""
from api.main import create_app
from api.live_soc import register_live_soc
app = register_live_soc(create_app())
