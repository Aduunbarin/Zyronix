"""Testnet public key identity and opaque, revocable application sessions."""

import base64
import binascii
import hashlib
import hmac
import re
import secrets

from stellar_sdk import Keypair, Network, StrKey
from stellar_sdk.exceptions import BadSignatureError

NETWORK_ID = hashlib.sha256(Network.TESTNET_NETWORK_PASSPHRASE.encode("ascii")).hexdigest()
CHALLENGE_TTL = 120
SESSION_TTL = 900
SESSION_MAX = 8 * 3600
TOKEN = re.compile(r"[0-9a-f]{64}")
KEY = re.compile(r"G[A-Z2-7]{55}")


class ApiError(Exception):
    def __init__(self, status, code, message):
        self.status = status
        self.code = code
        self.message = message
        super().__init__(message)


def account_key(value):
    if not isinstance(value, str) or not KEY.fullmatch(value) or not StrKey.is_valid_ed25519_public_key(value):
        raise ApiError(400, "invalid_account", "A canonical Stellar G public key is required")
    return value


def token():
    return secrets.token_hex(32)


def digest(value):
    return hashlib.sha256(value.encode("ascii")).digest()


def csrf_token(session_token):
    return digest("zyronix-nexus/csrf/v1:" + session_token).hex()


def challenge_message(origin, account, challenge_id, expires_at):
    return (
        f"Zyronix Nexus sign-in v1\nOrigin: {origin}\n"
        f"Stellar Testnet network ID: {NETWORK_ID}\nPublic key: {account}\n"
        f"Nonce: {challenge_id}\nExpires (Unix seconds): {expires_at}"
    )


def decode_signature(encoded):
    if not isinstance(encoded, str) or len(encoded) != 88:
        raise ApiError(400, "invalid_signature_encoding", "Expected canonical base64 for a 64-byte signature")
    try:
        decoded = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error):
        decoded = b""
    if len(decoded) != 64 or base64.b64encode(decoded).decode("ascii") != encoded:
        raise ApiError(400, "invalid_signature_encoding", "Expected canonical base64 for a 64-byte signature")
    return decoded


def verify_challenge(db, now, origin, challenge_id, browser_token, signature):
    denied = ApiError(401, "invalid_challenge", "Challenge or signature was rejected")
    if not browser_token:
        raise denied
    row = db.execute(
        "SELECT account, browser_digest, expires_at FROM challenges"
        " WHERE id = ? AND expires_at > ? AND consumed_at IS NULL",
        (challenge_id, now),
    ).fetchone()
    if row is None or not hmac.compare_digest(row["browser_digest"], digest(browser_token)):
        raise denied
    account = row["account"]
    message = challenge_message(origin, account, challenge_id, row["expires_at"])
    try:
        Keypair.from_public_key(account).verify_message(message, signature)
    except BadSignatureError:
        raise denied from None
    db.execute("UPDATE challenges SET consumed_at = ? WHERE id = ?", (now, challenge_id))
    return account


def require_session(db, now, session_token):
    session = session_token and db.execute(
        "SELECT account, expires_at, absolute_expiration FROM sessions"
        " WHERE token_digest = ? AND expires_at > ?",
        (digest(session_token), now),
    ).fetchone()
    if not session:
        raise ApiError(401, "session_required", "An active Nexus session is required")
    return session


def require_csrf(session_token, provided):
    if not TOKEN.fullmatch(provided) or not hmac.compare_digest(csrf_token(session_token), provided):
        raise ApiError(403, "csrf_required", "A valid X-Nexus-CSRF token is required")


def new_session(db, now, account, absolute_expiration):
    session = token()
    expires_at = min(now + SESSION_TTL, absolute_expiration)
    db.execute(
        "INSERT INTO sessions VALUES (?, ?, ?, ?)",
        (digest(session), account, expires_at, absolute_expiration),
    )
    return session, expires_at
