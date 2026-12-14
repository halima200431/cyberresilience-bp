"""Individual reviewer authentication for simulated crisis decisions."""

import hashlib
import hmac
import json
import os
import secrets
from pathlib import Path


PBKDF2_ITERATIONS = 600_000
REVIEWER_ROLE = "crisis_reviewer"


def hash_password(password: str) -> str:
    """Generate a salted PBKDF2-SHA256 password hash."""

    if not password or len(password) < 12:
        raise ValueError(
            "Password must contain at least 12 characters"
        )

    salt = secrets.token_bytes(16)

    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS,
    )

    return (
        f"pbkdf2_sha256${PBKDF2_ITERATIONS}"
        f"${salt.hex()}${digest.hex()}"
    )


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password without exposing its stored value."""

    try:
        algorithm, iterations, salt_hex, digest_hex = (
            stored_hash.split("$")
        )

        if algorithm != "pbkdf2_sha256":
            return False

        if int(iterations) != PBKDF2_ITERATIONS:
            return False

        salt = bytes.fromhex(salt_hex)
        expected_digest = bytes.fromhex(digest_hex)

        if len(salt) != 16 or len(expected_digest) != 32:
            return False

        actual_digest = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            PBKDF2_ITERATIONS,
        )

        return hmac.compare_digest(
            actual_digest,
            expected_digest,
        )

    except (ValueError, TypeError, AttributeError):
        return False


class ReviewerAuth:
    """Authenticate individual demo crisis reviewers."""

    def __init__(self, accounts_path=None):
        self.accounts = {}

        self._dummy_hash = hash_password(
            secrets.token_urlsafe(32)
        )

        configured_path = (
            accounts_path
            or os.getenv("REVIEWER_ACCOUNTS_PATH")
        )

        if not configured_path:
            return

        path = Path(configured_path)

        if not path.is_file():
            raise RuntimeError(
                "Reviewer accounts file does not exist"
            )

        with path.open(encoding="utf-8") as handle:
            accounts = json.load(handle)

        if not isinstance(accounts, dict):
            raise RuntimeError(
                "Invalid reviewer accounts configuration"
            )

        for username, account in accounts.items():
            if not isinstance(account, dict):
                raise RuntimeError(
                    "Invalid reviewer account"
                )

            if (
                not username.strip()
                or not isinstance(account.get("password_hash"), str)
                or not isinstance(account.get("decider_id"), str)
                or not account["decider_id"].strip()
                or not isinstance(account.get("role"), str)
                or type(account.get("enabled")) is not bool
            ):
                raise RuntimeError(
                    "Invalid reviewer account configuration"
                )

        self.accounts = accounts

    def authenticate(
        self,
        username: str,
        password: str,
    ) -> str | None:
        """Return the verified decider ID or deny access."""

        if not username or not password:
            return None

        account = self.accounts.get(username)

        stored_hash = (
            account["password_hash"]
            if account is not None
            else self._dummy_hash
        )

        password_valid = verify_password(
            password,
            stored_hash,
        )

        if account is None or not password_valid:
            return None

        if account["enabled"] is not True:
            return None

        if account["role"] != REVIEWER_ROLE:
            return None

        return account["decider_id"]