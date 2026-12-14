FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 TZ=UTC
WORKDIR /app
COPY requirements.txt .
RUN python -m pip install --no-cache-dir --disable-pip-version-check -r requirements.txt \
    && groupadd --gid 10001 bank \
    && useradd --uid 10001 --gid bank --no-create-home --shell /usr/sbin/nologin bank \
    && mkdir -p /var/lib/resilix /app/demo_lab \
    && chown bank:bank /var/lib/resilix
COPY __init__.py /app/demo_lab/__init__.py
COPY webapp /app/demo_lab/webapp
COPY gunicorn.conf.py /app/gunicorn.conf.py
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=4s --start-period=20s --retries=4 \
  CMD ["python","-c","import urllib.request; assert urllib.request.urlopen('http://127.0.0.1:8000/health',timeout=3).status==200"]
CMD ["gunicorn","--config","/app/gunicorn.conf.py","demo_lab.webapp.wsgi:app"]

FROM runtime AS tests
COPY tests /app/demo_lab/tests
HEALTHCHECK NONE
CMD ["python","-m","unittest","discover","-s","/app/demo_lab/tests","-v"]
