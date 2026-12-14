bind='0.0.0.0:8000'
workers=2
threads=1
timeout=20
graceful_timeout=10
max_requests=2000
max_requests_jitter=100
accesslog=None
errorlog='-'
loglevel='warning'
capture_output=True
worker_tmp_dir='/tmp'

# Disable unused control socket in read-only container.
control_socket_disable = True
