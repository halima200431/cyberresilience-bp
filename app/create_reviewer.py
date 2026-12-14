"""Optional local simulation account, using existing backend password hashing."""
import argparse
import getpass
import json
from pathlib import Path
from api.reviewer_auth import hash_password


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--username',required=True);p.add_argument('--decider-id',required=True);a=p.parse_args()
    if not a.username.strip() or not a.decider_id.strip():p.error('Nonempty identity required')
    path=Path('data/reviewers.local.json');path.parent.mkdir(exist_ok=True)
    if path.exists():p.error('Existing account file preserved; use team-managed accounts')
    pw=getpass.getpass('New individual local simulation password: ')
    if pw!=getpass.getpass('Confirm password: '):p.error('Passwords differ')
    hashed=hash_password(pw)
    with path.open('x',encoding='utf-8') as f:json.dump({a.username:{'password_hash':hashed,'decider_id':a.decider_id,'role':'crisis_reviewer','enabled':True}},f,indent=2)
    print('Local account created. Set REVIEWER_ACCOUNTS_PATH to data/reviewers.local.json before backend startup. No real identity certification.')

if __name__=='__main__':main()
