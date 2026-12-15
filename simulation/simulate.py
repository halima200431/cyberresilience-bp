import json
import uuid
import argparse
from datetime import datetime, timezone

parser = argparse.ArgumentParser()
parser.add_argument("--attack", required=True)
parser.add_argument("--count", type=int, default=100)
args = parser.parse_args()

with open("security_events.jsonl", "a") as f:
    for i in range(args.count):
        event = {
            "event_id": str(uuid.uuid4()),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "attack_type": args.attack,
            "source_ip": "192.0.2.10",
            "destination_ip": "198.51.100.20",
            "asset_id": "BANK-SRV-001",
            "simulation": True
        }

        f.write(json.dumps(event) + "\n")

print(f"{args.count} synthetic events generated")