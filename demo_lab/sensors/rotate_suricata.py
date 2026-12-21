"""Rotate the local lab EVE log by renaming it and asking Suricata to reopen."""
import argparse
from contextlib import closing
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import subprocess
import time

from demo_lab.scripts.collection_guard import single_writer
from demo_lab.sensors.forward_native_splunk import (
    MAX_TOTAL, RUNTIME, suricata_identity, suricata_resume,
)
from demo_lab.sensors.live_pipeline import atomic_json

CONTAINER = 'resilix-bank-sensors-suricata-1'
ROTATE_AT = 96 * 1024 * 1024
SOCKET = '/var/run/suricata-command.socket'


def docker(*args):
    return subprocess.check_output(['docker', *args], text=True, timeout=20).strip()


def checkpoint(runtime):
    dbpath = runtime/'native_splunk.sqlite3'
    with closing(sqlite3.connect(dbpath.resolve().as_uri()+'?mode=ro', uri=True, timeout=3)) as db:
        db.execute('BEGIN')
        if db.execute("SELECT 1 FROM deliveries WHERE state='pending' LIMIT 1").fetchone():
            raise RuntimeError('HEC deliveries are pending')
        row = db.execute('SELECT payload FROM suricata_checkpoint WHERE slot=1').fetchone()
    if row is None:
        raise RuntimeError('Suricata checkpoint is absent')
    return json.loads(row[0])


def rotate(runtime=RUNTIME):
    folder = runtime/'suricata'
    active = folder/'eve.json'
    marker = folder/'rotation_boundary.json'
    with single_writer(folder/'rotation.lock'):
        if marker.is_file() and json.loads(marker.read_text(encoding='utf-8')).get('state') == 'ROTATING':
            raise RuntimeError('An interrupted rotation needs reconciliation')
        if active.stat().st_size < ROTATE_AT:
            return None
        cursor = checkpoint(runtime)
        with active.open('rb') as stream:
            identity = suricata_identity(stream)
            if (cursor.get('identity') != identity or type(cursor.get('offset')) is not int
                    or cursor['offset'] <= 0 or not suricata_resume(stream, cursor)
                    or active.stat().st_size-cursor['offset'] > MAX_TOTAL):
                raise RuntimeError('HEC checkpoint cannot prove recovery of the current log tail')

        mounts = json.loads(docker('inspect', '--format', '{{json .Mounts}}', CONTAINER))
        matched = [m for m in mounts if m.get('Destination') == '/out' and m.get('Type') == 'bind']
        if len(matched) != 1 or Path(matched[0]['Source']).resolve() != folder.resolve():
            raise RuntimeError('Unexpected Suricata log mount')
        available = json.loads(docker('exec', CONTAINER, 'suricatasc', '-c', 'command-list', SOCKET))
        if available.get('return') != 'OK' or 'reopen-log-files' not in available['message']['commands']:
            raise RuntimeError('Suricata cannot reopen its log')

        archive = 'eve.json.'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
        if (folder/archive).exists():
            raise RuntimeError('Suricata archive already exists')
        # The running audit already rejects horizons before resume_epoch.
        # Keep it fail-closed until the new file and archived checkpoint are verified.
        atomic_json(marker, dict(state='ROTATING', resume_epoch=4102444799, archive=archive))
        response = docker('exec', CONTAINER, 'sh', '-ec',
                          'test -f /out/eve.json; test ! -e "/out/$1"; '
                          'mv -n -- /out/eve.json "/out/$1"; test ! -e /out/eve.json; '
                          'exec suricatasc -c reopen-log-files "$2"',
                          'rotate-eve', archive, SOCKET)
        if json.loads(response).get('return') != 'OK':
            raise RuntimeError('Suricata reopen was not acknowledged')

        deadline = time.monotonic()+25
        while not active.is_file() and time.monotonic()<deadline:
            time.sleep(1)
        with (folder/archive).open('rb') as previous, active.open('rb') as current:
            if (suricata_identity(previous) != identity or not suricata_resume(previous, cursor)
                    or suricata_identity(current) == identity):
                raise RuntimeError('Rotated Suricata checkpoint could not be verified')
        atomic_json(marker, dict(state='ROTATED', resume_epoch=time.time(), archive=archive))
        return archive


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--once', action='store_true')
    args = parser.parse_args()
    while True:
        try:
            archive = rotate()
            if archive:
                print('Suricata archive preserved:', archive, flush=True)
        except (OSError, RuntimeError, ValueError, KeyError, sqlite3.Error, subprocess.SubprocessError) as error:
            print('Suricata rotation paused:', error, flush=True)
            if args.once:
                return 1
        if args.once:
            return 0
        time.sleep(60)


if __name__ == '__main__':
    raise SystemExit(main())
