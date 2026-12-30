"""Optional OIDC browser authentication; applications retain account and permission policy.

Install ``signin-window[oidc]``. Only the configured identity provider receives
protocol requests. Provider credentials, backend accounts and connection controls
never belong in this browser session store.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import html
import json
import logging
import math
import os
import re
import secrets
import sqlite3
import stat
import time
import unicodedata
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qs, quote, urlsplit

from authlib.integrations.starlette_client import OAuth
from joserfc import jwt as _jwt
from joserfc.jwk import KeySet as _KeySet
from starlette.requests import HTTPConnection, Request
from starlette.responses import HTMLResponse, RedirectResponse, Response
from starlette.routing import Route

from .connections import (
    SCRIPT_SOURCE,
    PageIdentity,
    Suite,
    SuiteDirectory,
    SuiteSource,
    page,
)
from .connections import SUITE_FILE_VARIABLE as SUITE_FILE_VARIABLE
from .connections import SUITE_VARIABLE as SUITE_VARIABLE

#: Browser safety headers of every Connections page; an application's own complete policy takes precedence.
PAGE_HEADERS = {
    "cache-control": "no-store",
    "referrer-policy": "strict-origin",
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "content-security-policy": (
        f"default-src 'self'; script-src {SCRIPT_SOURCE}; style-src 'self' 'unsafe-inline'; "
        "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    ),
}
_LOGGER = logging.getLogger(__name__)
_SID = re.compile(r"[A-Za-z0-9_-]{43}\Z")
_CLAIM = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}\Z")
#: Default browser session lifetime (12 hours), paired with OIDC Back-Channel Logout for prompt revocation.
DEFAULT_SESSION_MAX_AGE = 43200
_MIN_SESSION_MAX_AGE = 60
_MAX_SESSION_MAX_AGE = 86400
_MAX_AGE = DEFAULT_SESSION_MAX_AGE
#: How long a started sign-in may take at the identity provider before its callback is refused.
_PENDING_SECONDS = 600
#: Maximum concurrent pending sign-in attempts kept per browser cookie.
_MAX_PENDING_PER_SESSION = 4
#: Maximum bytes accepted on the OIDC Back-Channel Logout POST body.
_LOGOUT_TOKEN_MAX_BYTES = 16384
#: How long a consumed back-channel logout ``jti`` is retained to block replays.
_LOGOUT_JTI_TTL = 600
#: Allowed asymmetric JWS algorithms for OIDC Back-Channel Logout tokens.
_LOGOUT_ALGORITHMS = ["RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512", "EdDSA"]
_BACKCHANNEL_LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout"
#: Minimum interval between unauthenticated forced JWKS refreshes on back-channel logout signature failure.
_JWKS_REFRESH_COOLDOWN = 60.0


def _has_allowed_jws_header(token: str) -> bool:
    """True when ``token`` is a 3-part compact JWS whose protected header names an allowed asymmetric algorithm."""
    parts = token.split(".")
    if len(parts) != 3 or not parts[0] or not parts[1] or not parts[2] or len(parts[0]) > 4096:
        return False
    try:
        padded = parts[0] + "=" * (-len(parts[0]) % 4)
        header = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")))
    except Exception:
        return False
    return isinstance(header, dict) and header.get("alg") in _LOGOUT_ALGORITHMS


#: A sign-in whose verified ``auth_time`` is at most this old already counts as a fresh confirmation.
RECENT_AUTHENTICATION_SECONDS = 300


_PENDING_KEYS = ("next", "reauth_started", "pending_expires")


def _label(value):
    if not isinstance(value, str):
        return None
    value = "".join(c for c in value if not unicodedata.category(c).startswith("C")).strip()[:100]
    return value if value and value != "Your account" else None


@dataclass(frozen=True)
class OIDCConfig:
    issuer: str
    client_id: str
    public_url: str
    state_dir: Path
    cookie_name: str = "__Host-signin-window"
    required_group: str = ""
    claim_names: tuple[str, ...] = ("person_id",)
    client_secret: str | None = field(default=None, repr=False)
    allow_loopback_http: bool = False
    label_claim: str = "display_name"
    session_max_age: int = DEFAULT_SESSION_MAX_AGE

    def __post_init__(self):
        for value in (self.issuer, self.public_url):
            parts = urlsplit(value)
            local = self.allow_loopback_http and parts.hostname in ("127.0.0.1", "localhost")
            if (
                (parts.scheme != "https" and not (local and parts.scheme == "http"))
                or not parts.hostname
                or parts.username
                or parts.password
                or parts.query
                or parts.fragment
                or not re.fullmatch(r"(?:/[A-Za-z0-9_.~-]+)*", parts.path)
                or any(segment in (".", "..") for segment in parts.path.split("/"))
                or any(c.isspace() for c in value)
            ):
                raise ValueError("OIDC addresses must be fixed HTTPS URLs without query or fragment")
        if not self.client_id or not re.fullmatch(r"__Host-[A-Za-z0-9_-]{1,64}", self.cookie_name):
            raise ValueError("OIDC requires a client id and a distinct __Host- cookie name")
        if len(self.claim_names) > 32 or any(not _CLAIM.fullmatch(name) for name in self.claim_names):
            raise ValueError("Select a bounded list of application identity claims")
        if not isinstance(self.label_claim, str) or not _CLAIM.fullmatch(self.label_claim):
            raise ValueError("Select one display label claim")
        if (
            isinstance(self.session_max_age, bool)
            or not isinstance(self.session_max_age, int)
            or not _MIN_SESSION_MAX_AGE <= self.session_max_age <= _MAX_SESSION_MAX_AGE
        ):
            raise ValueError("Browser session max age must be between 60 and 86400 seconds")


class BrowserStore:
    """Bounded opaque browser sessions in an owned private directory, without tokens."""

    def __init__(self, folder: Path, *, clock=time.time, max_age: int = DEFAULT_SESSION_MAX_AGE):
        if os.name != "posix":
            raise ValueError("Hosted browser sessions require POSIX private file permissions")
        folder = Path(folder)
        folder.mkdir(parents=True, mode=0o700, exist_ok=True)
        if (
            folder.is_symlink()
            or not folder.is_dir()
            or folder.stat().st_mode & 0o077
            or folder.stat().st_uid != os.getuid()
        ):
            raise ValueError("Browser state must be an owned private directory (0700)")
        self.path, self.clock, self.max_age = folder / "browser.sqlite3", clock, max_age
        fd = os.open(self.path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        os.close(fd)
        if (
            self.path.stat().st_mode & 0o077
            or not stat.S_ISREG(self.path.stat().st_mode)
            or self.path.stat().st_uid != os.getuid()
        ):
            raise ValueError("Browser state must be an owned private file (0600)")
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "CREATE TABLE IF NOT EXISTS sessions ("
                "id TEXT PRIMARY KEY, data TEXT, expires REAL, issuer TEXT, sub TEXT)"
            )
            cols = {row[1] for row in db.execute("PRAGMA table_info(sessions)").fetchall()}
            if "issuer" not in cols:
                db.execute("ALTER TABLE sessions ADD COLUMN issuer TEXT")
            if "sub" not in cols:
                db.execute("ALTER TABLE sessions ADD COLUMN sub TEXT")
            db.execute("CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires)")
            db.execute("CREATE INDEX IF NOT EXISTS idx_sessions_subject ON sessions(issuer, sub)")
            db.execute("CREATE TABLE IF NOT EXISTS revocations (id TEXT PRIMARY KEY, expires REAL)")
            db.execute("CREATE INDEX IF NOT EXISTS idx_revocations_expires ON revocations(expires)")
            db.execute(
                "CREATE TABLE IF NOT EXISTS session_families (id TEXT PRIMARY KEY, family TEXT NOT NULL, expires REAL)"
            )
            db.execute("CREATE INDEX IF NOT EXISTS idx_session_families_family ON session_families(family)")
            db.execute(
                "CREATE TABLE IF NOT EXISTS pending_logins ("
                "sid_digest TEXT NOT NULL, state_digest TEXT NOT NULL, data TEXT NOT NULL, expires REAL NOT NULL, "
                "PRIMARY KEY (sid_digest, state_digest))"
            )
            db.execute("CREATE INDEX IF NOT EXISTS idx_pending_logins_expires ON pending_logins(expires)")
            db.execute("CREATE TABLE IF NOT EXISTS logout_tokens (jti_digest TEXT PRIMARY KEY, expires REAL NOT NULL)")
            db.execute("CREATE INDEX IF NOT EXISTS idx_logout_tokens_expires ON logout_tokens(expires)")

    @contextmanager
    def db(self):
        db = sqlite3.connect(self.path, timeout=5)
        try:
            with db:
                yield db
        finally:
            db.close()

    @staticmethod
    def digest(sid):
        return hashlib.sha256(sid.encode()).hexdigest()

    def load(self, sid):
        import json

        if not isinstance(sid, str) or not _SID.fullmatch(sid):
            return {}
        with self.db() as db:
            row = db.execute(
                "SELECT data FROM sessions WHERE id=? AND expires>?", (self.digest(sid), self.clock())
            ).fetchone()
        return json.loads(row[0]) if row else {}

    def save(self, sid, data):
        import json

        if not _SID.fullmatch(sid):
            raise ValueError("Invalid browser session reference")
        expires = min(self.clock() + self.max_age, float(data.get("expires", self.clock() + self.max_age)))
        # A sign-in attempt kept beside an identity outlives that identity's remaining minutes, never self.max_age.
        pending = data.get("pending_expires")
        if isinstance(pending, int | float) and not isinstance(pending, bool) and math.isfinite(pending):
            expires = min(self.clock() + self.max_age, max(expires, pending))
        encoded = json.dumps(data)
        if not math.isfinite(expires) or len(encoded) > 65536:
            raise ValueError("Browser session exceeds its bounds")
        issuer = data.get("issuer") if isinstance(data.get("issuer"), str) else None
        sub = data.get("sub") if isinstance(data.get("sub"), str) else None
        with self.db() as db:
            db.execute("DELETE FROM sessions WHERE expires<=?", (self.clock(),))
            db.execute(
                "DELETE FROM sessions WHERE id IN (SELECT id FROM sessions ORDER BY expires DESC LIMIT -1 OFFSET 4095)"
            )
            db.execute(
                "INSERT OR REPLACE INTO sessions (id, data, expires, issuer, sub) VALUES (?,?,?,?,?)",
                (self.digest(sid), encoded, expires, issuer, sub),
            )

    def delete(self, sid):
        if not isinstance(sid, str) or not _SID.fullmatch(sid):
            return
        dig = self.digest(sid)
        with self.db() as db:
            db.execute("DELETE FROM sessions WHERE id=?", (dig,))
            db.execute("DELETE FROM pending_logins WHERE sid_digest=?", (dig,))

    def revoke(self, sid):
        if not isinstance(sid, str) or not _SID.fullmatch(sid):
            return
        now = self.clock()
        dig = self.digest(sid)
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT family FROM session_families WHERE id=?", (dig,)).fetchone()
            family = row[0] if row else None
            members = (
                [r[0] for r in db.execute("SELECT id FROM session_families WHERE family=?", (family,)).fetchall()]
                if family
                else []
            )
            db.execute("DELETE FROM sessions WHERE id=?", (dig,))
            db.execute("DELETE FROM pending_logins WHERE sid_digest=?", (dig,))
            db.execute("DELETE FROM revocations WHERE expires<=?", (now,))
            db.execute("DELETE FROM session_families WHERE expires<=?", (now,))
            db.execute("INSERT OR REPLACE INTO revocations VALUES (?,?)", (dig, now + _PENDING_SECONDS))
            if family:
                db.execute("INSERT OR REPLACE INTO revocations VALUES (?,?)", (family, now + _PENDING_SECONDS))
                for member_id in members:
                    db.execute("INSERT OR REPLACE INTO revocations VALUES (?,?)", (member_id, now + _PENDING_SECONDS))
                    db.execute("DELETE FROM pending_logins WHERE sid_digest=?", (member_id,))
                    db.execute("DELETE FROM sessions WHERE id=?", (member_id,))
                db.execute("DELETE FROM session_families WHERE family=?", (family,))

    def _save_if_not_revoked_in_tx(self, db, sid, data, *, old_dig: str = "", now: float | None = None) -> bool:
        if not _SID.fullmatch(sid):
            raise ValueError("Invalid browser session reference")
        now = self.clock() if now is None else now
        expires = min(now + self.max_age, float(data.get("expires", now + self.max_age)))
        pending = data.get("pending_expires")
        if isinstance(pending, int | float) and not isinstance(pending, bool) and math.isfinite(pending):
            expires = min(now + self.max_age, max(expires, pending))
        dig = self.digest(sid)
        issuer = data.get("issuer") if isinstance(data.get("issuer"), str) else None
        sub = data.get("sub") if isinstance(data.get("sub"), str) else None
        family = data.get("_family") if isinstance(data.get("_family"), str) else None
        if old_dig:
            if family is None:
                row = db.execute("SELECT family FROM session_families WHERE id=?", (old_dig,)).fetchone()
                if row:
                    family = row[0]
            revoked = db.execute("SELECT 1 FROM revocations WHERE id=? AND expires>?", (old_dig, now)).fetchone()
            if revoked is not None:
                return False
            db.execute("DELETE FROM sessions WHERE id=?", (old_dig,))
            db.execute("DELETE FROM pending_logins WHERE sid_digest=?", (old_dig,))
        if family is None:
            family = "fam:" + secrets.token_urlsafe(18)
        else:
            fam_revoked = db.execute("SELECT 1 FROM revocations WHERE id=? AND expires>?", (family, now)).fetchone()
            if fam_revoked is not None:
                return False
        stored = {**data, "_family": family}
        encoded = json.dumps(stored)
        if not math.isfinite(expires) or len(encoded) > 65536:
            raise ValueError("Browser session exceeds its bounds")
        db.execute("DELETE FROM sessions WHERE expires<=?", (now,))
        db.execute("DELETE FROM session_families WHERE expires<=?", (now,))
        db.execute(
            "DELETE FROM sessions WHERE id IN (SELECT id FROM sessions ORDER BY expires DESC LIMIT -1 OFFSET 4095)"
        )
        db.execute(
            "INSERT OR REPLACE INTO sessions (id, data, expires, issuer, sub) VALUES (?,?,?,?,?)",
            (dig, encoded, expires, issuer, sub),
        )
        fam_exp = max(expires, now + _PENDING_SECONDS)
        db.execute("INSERT OR REPLACE INTO session_families VALUES (?,?,?)", (dig, family, fam_exp))
        if old_dig:
            db.execute("INSERT OR REPLACE INTO session_families VALUES (?,?,?)", (old_dig, family, fam_exp))
        return True

    def save_if_not_revoked(self, sid, data, old_sid=""):
        """Atomically verify ``old_sid`` and its family were not revoked and persist ``sid`` in one transaction."""
        if not _SID.fullmatch(sid):
            raise ValueError("Invalid browser session reference")
        old_dig = self.digest(old_sid) if old_sid and isinstance(old_sid, str) and _SID.fullmatch(old_sid) else ""
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            return self._save_if_not_revoked_in_tx(db, sid, data, old_dig=old_dig)

    def commit_session(self, old, original, data, *, rotate: bool = False) -> tuple[bool, str]:
        """Atomically consume/rotate/save or delete a browser session in a single transaction."""
        sid = secrets.token_urlsafe(32)
        now = self.clock()
        old_valid = isinstance(old, str) and bool(_SID.fullmatch(old))
        old_dig = self.digest(old) if old_valid else ""
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            if old_valid and original and not rotate and data:
                consumed = db.execute(
                    "DELETE FROM sessions WHERE id=? AND expires>? RETURNING id", (old_dig, now)
                ).fetchone()
                if consumed is None:
                    data = {k: v for k, v in data.items() if k in _PENDING_KEYS or k.startswith("_state_")}
            if data:
                saved = self._save_if_not_revoked_in_tx(db, sid, data, old_dig=old_dig, now=now)
                return saved, sid
            if old_valid:
                db.execute("DELETE FROM sessions WHERE id=?", (old_dig,))
                db.execute("DELETE FROM pending_logins WHERE sid_digest=?", (old_dig,))
            return False, sid

    def apply_backchannel_logout(self, jti: str, issuer: str, sub: str, *, ttl: float = _LOGOUT_JTI_TTL) -> bool:
        """Atomically record ``jti`` and revoke all sessions, families, and pending logins for ``(issuer, sub)``."""
        if (
            not isinstance(jti, str)
            or not 1 <= len(jti) <= 255
            or not isinstance(issuer, str)
            or not issuer
            or not isinstance(sub, str)
            or not 1 <= len(sub) <= 255
        ):
            return False
        now = self.clock()
        jti_dig = self.digest(jti)
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM logout_tokens WHERE expires<=?", (now,))
            if db.execute("SELECT 1 FROM logout_tokens WHERE jti_digest=?", (jti_dig,)).fetchone():
                return False
            db.execute(
                "DELETE FROM logout_tokens WHERE rowid IN ("
                "SELECT rowid FROM logout_tokens ORDER BY expires DESC, rowid DESC LIMIT -1 OFFSET 4095)"
            )
            db.execute("INSERT INTO logout_tokens (jti_digest, expires) VALUES (?,?)", (jti_dig, now + ttl))

            matched_ids = {
                r[0] for r in db.execute("SELECT id FROM sessions WHERE issuer=? AND sub=?", (issuer, sub)).fetchall()
            }
            # Also match legacy rows created before the issuer/sub columns existed.
            for row_id, raw in db.execute("SELECT id, data FROM sessions WHERE issuer IS NULL").fetchall():
                try:
                    parsed = json.loads(raw)
                except ValueError:
                    continue
                if isinstance(parsed, dict) and parsed.get("issuer") == issuer and parsed.get("sub") == sub:
                    matched_ids.add(row_id)
            families = set()
            for sid_dig in matched_ids:
                row = db.execute("SELECT family FROM session_families WHERE id=?", (sid_dig,)).fetchone()
                if row:
                    families.add(row[0])
            members = set(matched_ids)
            for fam in families:
                for (member_id,) in db.execute("SELECT id FROM session_families WHERE family=?", (fam,)).fetchall():
                    members.add(member_id)
            db.execute("DELETE FROM revocations WHERE expires<=?", (now,))
            db.execute("DELETE FROM session_families WHERE expires<=?", (now,))
            for member_id in members:
                db.execute("DELETE FROM sessions WHERE id=?", (member_id,))
                db.execute("DELETE FROM pending_logins WHERE sid_digest=?", (member_id,))
                db.execute("INSERT OR REPLACE INTO revocations VALUES (?,?)", (member_id, now + _PENDING_SECONDS))
            for fam in families:
                db.execute("INSERT OR REPLACE INTO revocations VALUES (?,?)", (fam, now + _PENDING_SECONDS))
                db.execute("DELETE FROM session_families WHERE family=?", (fam,))
        return True

    def is_revoked(self, sid):
        if not isinstance(sid, str) or not _SID.fullmatch(sid):
            return False
        with self.db() as db:
            row = db.execute(
                "SELECT 1 FROM revocations WHERE id=? AND expires>?", (self.digest(sid), self.clock())
            ).fetchone()
        return row is not None

    def has_active_sid(self, sid):
        """True when ``sid`` is a valid, unrevoked cookie backing a live session or pending login."""
        if not isinstance(sid, str) or not _SID.fullmatch(sid):
            return False
        now = self.clock()
        dig = self.digest(sid)
        with self.db() as db:
            if db.execute("SELECT 1 FROM revocations WHERE id=? AND expires>?", (dig, now)).fetchone():
                return False
            fam = db.execute("SELECT family FROM session_families WHERE id=?", (dig,)).fetchone()
            if fam and db.execute("SELECT 1 FROM revocations WHERE id=? AND expires>?", (fam[0], now)).fetchone():
                return False
            if db.execute("SELECT 1 FROM sessions WHERE id=? AND expires>?", (dig, now)).fetchone():
                return True
            if db.execute("SELECT 1 FROM pending_logins WHERE sid_digest=? AND expires>?", (dig, now)).fetchone():
                return True
        return False

    def save_pending(self, sid, state, data, *, expires):
        """Store one bounded pending OIDC attempt for ``(sid, state)`` without clobbering siblings."""
        import json

        if not isinstance(sid, str) or not _SID.fullmatch(sid):
            raise ValueError("Invalid browser session reference")
        if not isinstance(state, str) or not 1 <= len(state) <= 512:
            raise ValueError("Invalid OIDC state")
        if not isinstance(expires, int | float) or isinstance(expires, bool) or not math.isfinite(expires):
            raise ValueError("Pending sign-in exceeds its bounds")
        now = self.clock()
        bounded_exp = min(now + _PENDING_SECONDS, float(expires))
        encoded = json.dumps(data)
        if not math.isfinite(bounded_exp) or bounded_exp <= now or len(encoded) > 65536:
            raise ValueError("Pending sign-in exceeds its bounds")
        dig = self.digest(sid)
        state_dig = self.digest(state)
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT 1 FROM revocations WHERE id=? AND expires>?", (dig, now)).fetchone():
                return False
            fam = db.execute("SELECT family FROM session_families WHERE id=?", (dig,)).fetchone()
            if fam and db.execute("SELECT 1 FROM revocations WHERE id=? AND expires>?", (fam[0], now)).fetchone():
                return False
            if fam:
                db.execute("UPDATE session_families SET expires=MAX(expires, ?) WHERE id=?", (bounded_exp, dig))
            db.execute("DELETE FROM pending_logins WHERE expires<=?", (now,))
            db.execute(
                "DELETE FROM pending_logins WHERE sid_digest=? AND state_digest IN ("
                "SELECT state_digest FROM pending_logins WHERE sid_digest=? "
                "ORDER BY expires DESC, rowid DESC LIMIT -1 OFFSET ?)",
                (dig, dig, _MAX_PENDING_PER_SESSION - 1),
            )
            db.execute(
                "DELETE FROM pending_logins WHERE rowid IN ("
                "SELECT rowid FROM pending_logins ORDER BY expires DESC, rowid DESC LIMIT -1 OFFSET 4095)"
            )
            db.execute(
                "INSERT OR REPLACE INTO pending_logins VALUES (?,?,?,?)",
                (dig, state_dig, encoded, bounded_exp),
            )
        return True

    def claim_pending(self, sid, state):
        """Atomically claim one pending OIDC attempt by ``(sid, state)`` across workers."""
        import json

        if not isinstance(sid, str) or not _SID.fullmatch(sid):
            return None
        if not isinstance(state, str) or not 1 <= len(state) <= 512:
            return None
        dig = self.digest(sid)
        state_dig = self.digest(state)
        with self.db() as db:
            row = db.execute(
                "DELETE FROM pending_logins WHERE sid_digest=? AND state_digest=? RETURNING data",
                (dig, state_dig),
            ).fetchone()
        return json.loads(row[0]) if row else None

    def consume(self, sid):
        """Claim a pending callback once, including concurrent requests in other workers."""
        if not isinstance(sid, str) or not _SID.fullmatch(sid):
            return False
        with self.db() as db:
            row = db.execute(
                "DELETE FROM sessions WHERE id=? AND expires>? RETURNING id", (self.digest(sid), self.clock())
            ).fetchone()
        return row is not None


class BrowserAuth:
    """Code + PKCE + nonce login through Authlib, with application-owned authorization.

    ``identity`` optionally identifies the host build on locally rendered pages.
    """

    def __init__(
        self,
        config: OIDCConfig,
        *,
        clock=time.time,
        transport=None,
        on_group_refused=None,
        on_sign_in=None,
        identity: PageIdentity | None = None,
        suite: SuiteDirectory | None = None,
        home: str = "/connections/",
        return_path: Callable[[str], bool] | None = None,
        trust_env: bool = False,
    ):
        if (
            not isinstance(home, str)
            or not re.fullmatch(r"/(?:[A-Za-z0-9_.~-]+/)*[A-Za-z0-9_.~-]*", home)
            or any(segment in (".", "..") for segment in home.split("/"))
            or home.rstrip("/")
            in ("/connections/login", "/connections/callback", "/connections/logout", "/connections/backchannel-logout")
        ):
            raise ValueError("Browser home must be a clean local path starting with /")
        self.config = config
        self.trust_env = trust_env
        self.page_identity = identity
        self._suite_source = SuiteSource(directory=suite) if suite is not None else SuiteSource.from_environment()
        self.on_group_refused = on_group_refused
        self.on_sign_in = on_sign_in
        self.store = BrowserStore(config.state_dir, clock=clock, max_age=config.session_max_age)
        self._last_jwks_refresh = float("-inf")
        self.cookie = (
            config.cookie_name.removeprefix("__Host-") + "-test" if config.allow_loopback_http else config.cookie_name
        )
        self.prefix = urlsplit(config.public_url).path.rstrip("/")
        self._signed_out = self.cookie + "-signed-out"
        self._return_path = return_path
        self._local_home = home
        self.home = self.prefix + home
        self.origin = "{0.scheme}://{0.netloc}".format(urlsplit(config.public_url))
        self.oauth = OAuth()
        scopes = ["openid", "profile", "groups"]
        if any(name in ("email", "email_verified") for name in config.claim_names):
            scopes.append("email")
        kwargs = {
            "scope": " ".join(scopes),
            "code_challenge_method": "S256",
            "token_endpoint_auth_method": "client_secret_basic" if config.client_secret else "none",
            "timeout": 10,
            "follow_redirects": False,
            "trust_env": trust_env,
        }
        if transport is not None:
            kwargs["transport"] = transport
        self.client = self.oauth.register(
            "identity",
            client_id=config.client_id,
            client_secret=config.client_secret,
            server_metadata_url=config.issuer + "/.well-known/openid-configuration",
            client_kwargs=kwargs,
        )

    def identity(self, request: HTTPConnection):
        data = self.store.load(request.cookies.get(self.cookie, ""))
        if (
            data.get("issuer") != self.config.issuer
            or not isinstance(data.get("sub"), str)
            or not data["sub"]
            or not isinstance(data.get("groups"), list)
            or not all(isinstance(group, str) for group in data["groups"])
            or (self.config.required_group and self.config.required_group not in data["groups"])
            or not isinstance(data.get("claims"), dict)
            or float(data.get("expires", 0)) <= self.store.clock()
        ):
            return None
        return {
            "issuer": data["issuer"],
            "sub": data["sub"],
            "name": str(data.get("name") or "Your account")[:100],
            "label": _label(data.get("label")) or _label(data.get("name")),
            "groups": list(data["groups"]),
            "claims": dict(data["claims"]),
            "expires": data["expires"],
            "auth_time": data.get("auth_time"),
            "reauthenticated_at": data.get("reauthenticated_at"),
        }

    @property
    def suite_directory(self) -> SuiteDirectory | None:
        return self._suite_source.current()

    @suite_directory.setter
    def suite_directory(self, value: SuiteDirectory | None) -> None:
        self._suite_source = SuiteSource(directory=value)

    def suite(self, request: HTTPConnection) -> Suite | None:
        """Sibling applications this signed-in visitor may open, for ``page(..., suite=...)``.

        Navigation only: every destination authenticates and authorizes its own visitors.
        """
        person = self.identity(request)
        directory = self._suite_source.current()
        if directory is None or person is None:
            return None
        return directory.suite(groups=person["groups"], current=self.origin, account=person["label"] or person["name"])

    def origin_ok(self, request: HTTPConnection):
        return request.headers.getlist("origin") == [self.origin]

    def fresh(self, request: HTTPConnection, max_age: float = RECENT_AUTHENTICATION_SECONDS) -> bool:
        """Whether the verified identity confirmed its sign-in at the provider at most ``max_age`` seconds ago."""
        identity = self.identity(request)
        when = identity.get("reauthenticated_at") if identity else None
        return (
            isinstance(when, int | float)
            and not isinstance(when, bool)
            and math.isfinite(when)
            and 0 <= self.store.clock() - when <= max_age
        )

    def step_up_url(self, next: str | None = None) -> str:
        """The local link that asks the provider to confirm the person again, then returns to a safe page.

        Start step-up only by navigating to this link. Never redirect a submitted form here: the page policy
        (``form-action``) applies to every redirect after a submission, so a browser cancels the hop to the
        provider.
        """
        destination = self._destination(next or self.home)
        url = self.prefix + "/connections/login?reauth=1"
        return url if destination == self.home else url + "&next=" + quote(destination, safe="/")

    def require_fresh(
        self,
        request: HTTPConnection,
        *,
        max_age: float = RECENT_AUTHENTICATION_SECONDS,
        next: str | None = None,
        action: str = "continue",
    ) -> Response | None:
        """``None`` when the sign-in is fresh enough, else a page whose link starts step-up.

        Call it at the start of a sensitive POST handler and return the page as is. The action did not
        happen; after confirming, the person returns to ``next`` (default: the connections home) and repeats it.
        """
        if self.fresh(request, max_age):
            return None
        return HTMLResponse(
            page(
                "Confirm it's you",
                f"<p>To {html.escape(action)}, confirm your sign-in again. Nothing has changed yet.</p>"
                f'<p><a class="button" href="{html.escape(self.step_up_url(next), quote=True)}">'
                "Confirm and continue</a></p>"
                f'<p><a href="{html.escape(self.home, quote=True)}">Back to Connections</a></p>',
                login_url=self.prefix + "/connections/login",
                identity=self.page_identity,
            ),
            status_code=403,
            headers=PAGE_HEADERS,
        )

    def refused(self, request: HTTPConnection) -> Response:
        """An explained refusal: 401 for a POST without a verified session, else 403 (another origin, or an
        identity the application does not allow to make the change).

        It never redirects: a redirect after a submitted form that reaches the provider is cancelled by the
        page policy, which leaves only an empty error.
        """
        login = self.prefix + "/connections/login"
        status = 403
        if self.identity(request) is None:
            status = 401
            title = "Your sign-in has ended"
            body = (
                "<p>Nothing was changed. Sign in to Connections again, then repeat the action.</p>"
                f'<p><a class="button" href="{html.escape(login, quote=True)}">Sign in to Connections</a></p>'
            )
        else:
            title = "Request refused"
            body = (
                "<p>Nothing was changed. The request did not come from this Connections page, or this sign-in "
                "cannot make this change. Return to Connections and try again.</p>"
                f'<p><a class="button" href="{html.escape(self.home, quote=True)}">Back to Connections</a></p>'
            )
        return HTMLResponse(
            page(title, body, login_url=login, identity=self.page_identity), status_code=status, headers=PAGE_HEADERS
        )

    def _destination(self, value):
        if value == self.home or re.fullmatch(re.escape(self.prefix + "/connect/") + r"[A-Za-z0-9_-]{32,64}", value):
            return value
        if (
            self._return_path is not None
            and len(value) <= 1024
            and value.startswith(self.prefix + "/")
            and re.fullmatch(r"/[A-Za-z0-9_./~-]*(?:[?][A-Za-z0-9_=&~-]+)?", value)
            and "//" not in value
            and not {".", ".."}.intersection(value.partition("?")[0].split("/"))
            and not value.partition("?")[0].startswith(self.prefix + "/connections/")
            and self._return_path(value)
        ):
            return value
        return self.home

    def _login_link(self, destination: str, *, automatic: bool = False) -> str:
        params = ["automatic=1"] if automatic else []
        if destination != self.home:
            params.append("next=" + quote(destination, safe="/"))
        return self.prefix + "/connections/login" + ("?" + "&".join(params) if params else "")

    def _logout_page(self, destination: str) -> HTMLResponse:
        link = self._login_link(destination)
        return HTMLResponse(
            page(
                "You are signed out of this app",
                "<p>Signing out does not disconnect your saved accounts or sign you out of other apps.</p>"
                f'<p><a class="button" href="{html.escape(link, quote=True)}">Sign in again</a></p>',
                identity=self.page_identity,
                login_url=link,
            ),
            headers=PAGE_HEADERS,
        )

    def entry(self, request: Request, *, next: str | None = None) -> Response:
        """Start ordinary authorization for an anonymous HTML page, unless the user signed out."""
        if request.method != "GET":
            return self.refused(request)
        destination = self._destination(next or self.home)
        if self._signed_out in request.cookies:
            return self._logout_page(destination)
        return RedirectResponse(self._login_link(destination, automatic=True), status_code=303, headers=PAGE_HEADERS)

    async def _validated_metadata(self, *, require_auth_endpoints: bool = True) -> dict:
        metadata = await self.client.load_server_metadata()
        if not isinstance(metadata, dict) or metadata.get("issuer") != self.config.issuer:
            raise ValueError("issuer mismatch")
        fields = ("authorization_endpoint", "token_endpoint", "jwks_uri") if require_auth_endpoints else ("jwks_uri",)
        for name in fields:
            raw = metadata.get(name, "")
            if not isinstance(raw, str):
                raise ValueError("identity endpoint must use HTTPS")
            endpoint = urlsplit(raw)
            local = self.config.allow_loopback_http and endpoint.hostname in ("127.0.0.1", "localhost")
            if (
                not endpoint.hostname
                or endpoint.username
                or endpoint.password
                or endpoint.fragment
                or (endpoint.scheme != "https" and not (local and endpoint.scheme == "http"))
            ):
                raise ValueError("identity endpoint must use HTTPS")
        return metadata

    async def login(self, request: Request):
        destination = self._destination(request.query_params.get("next", self.home))
        automatic = request.query_params.get("automatic") == "1"
        if automatic:
            if self._signed_out in request.cookies:
                return self._logout_page(destination)
            if await asyncio.to_thread(self.identity, request) is not None:
                return RedirectResponse(destination, status_code=303, headers=PAGE_HEADERS)
        # Starting a sign-in never ends the current one: an abandoned, cancelled, concurrent or refused attempt
        # leaves the verified session and any sibling in-flight login states usable.
        old = request.cookies.get(self.cookie, "")
        minted = not await asyncio.to_thread(self.store.has_active_sid, old)
        sid = secrets.token_urlsafe(32) if minted else old
        step_up = request.query_params.get("reauth") == "1"
        started_at = self.store.clock()
        pending_expires = started_at + _PENDING_SECONDS
        saved_session = request.scope["session"]
        pending_session: dict = {}
        try:
            await self._validated_metadata()
            request.scope["session"] = pending_session
            try:
                response = await self.client.authorize_redirect(
                    request,
                    self.config.public_url + "/connections/callback",
                    **({"prompt": "login", "max_age": 0} if step_up else {}),
                )
            finally:
                request.scope["session"] = saved_session
            state_keys = [key for key in pending_session if key.startswith("_state_identity_")]
            if len(state_keys) != 1:
                raise ValueError("missing OIDC state")
            state_key = state_keys[0]
            state = state_key.removeprefix("_state_identity_")
            pending_payload = {
                state_key: pending_session[state_key],
                "next": destination,
                "pending_expires": pending_expires,
            }
            if step_up:
                pending_payload["reauth_started"] = started_at
            if not await asyncio.to_thread(
                self.store.save_pending, sid, state, pending_payload, expires=pending_expires
            ):
                raise ValueError("session revoked")
            # Refresh cookie Max-Age with the same sid so step-ups or retries near expiry outlive _PENDING_SECONDS
            # without rotating away sibling in-flight logins.
            cookie_max_age = (
                self.config.session_max_age + _PENDING_SECONDS
                if await asyncio.to_thread(self.identity, request) is not None
                else _PENDING_SECONDS
            )
            request.scope["pending_browser_cookie_max_age"] = cookie_max_age
            request.scope["pending_browser_cookie"] = sid
            if self._signed_out in request.cookies:
                response.delete_cookie(
                    self._signed_out, path="/", secure=not self.config.allow_loopback_http, httponly=True
                )
            _LOGGER.info("oidc_login_started mode=%s", "step_up" if step_up else "automatic" if automatic else "manual")
            return response
        except Exception:
            request.scope.pop("pending_browser_cookie", None)
            request.scope["keep_browser_session"] = True
            return HTMLResponse(
                page(
                    "Sign-in is unavailable",
                    "<p>We could not reach a trusted sign-in service. Try signing in to Connections again.</p>"
                    f'<p><a class="button" href="{html.escape(self.home, quote=True)}">Back to Connections</a></p>',
                    identity=self.page_identity,
                ),
                status_code=503,
                headers=PAGE_HEADERS,
            )

    async def callback(self, request: Request):
        old = request.cookies.get(self.cookie, "")
        state = request.query_params.get("state", "")
        claimed = refused = False
        reason = "callback_error"
        destination = self.home
        status = 403
        title = "We could not confirm your sign-in"
        try:
            if self._signed_out in request.cookies:
                reason = "signed_out"
                raise ValueError("Signed out during authorization")
            if not isinstance(state, str) or not state:
                reason = "missing_state"
                raise ValueError("missing state")
            pending_data = await asyncio.to_thread(self.store.claim_pending, old, state)
            if pending_data is None:
                reason = "already_consumed"
                raise ValueError("callback already consumed")
            # The claimed pending attempt is gone; any verified session must be stored under a rotated reference.
            claimed = True
            destination = self._destination(pending_data.get("next", self.home))
            reauth_started = pending_data.get("reauth_started")
            pending = pending_data.get("pending_expires")
            if (
                not isinstance(pending, int | float)
                or isinstance(pending, bool)
                or not math.isfinite(pending)
                or self.store.clock() > pending
            ):
                reason = "expired"
                raise ValueError("sign-in attempt expired")
            if "error" in request.query_params:
                reason, status, title = {
                    "access_denied": ("declined", 403, "Sign-in cancelled or declined"),
                    "login_required": ("login_required", 401, "Sign in to continue"),
                    "consent_required": ("consent_required", 403, "Permission is required"),
                    "temporarily_unavailable": ("unavailable", 503, "Sign-in is temporarily unavailable"),
                    "server_error": ("unavailable", 503, "Sign-in is temporarily unavailable"),
                }.get(request.query_params["error"], ("provider_error", 403, title))
                raise ValueError("Authorization did not complete")
            reason = "token_exchange"
            await self._validated_metadata()
            saved_session = request.scope["session"]
            request.scope["session"] = dict(pending_data)
            try:
                token = await self.client.authorize_access_token(
                    request, claims_options={"iss": {"essential": True, "value": self.config.issuer}}, leeway=0
                )
            finally:
                request.scope["session"] = saved_session
            # From here the provider has vouched for a person; refusing that identity ends any earlier session.
            refused = True
            reason = "invalid_claims"
            if not isinstance(token, dict) or not isinstance(token.get("id_token"), str) or not token["id_token"]:
                raise ValueError("verified id_token is required")
            info = token.get("userinfo")
            if not isinstance(info, dict) or not info:
                raise ValueError("verified id_token claims are required")
            sub, groups = info.get("sub"), info.get("groups", [])
            if (
                info.get("iss") != self.config.issuer
                or not isinstance(sub, str)
                or not sub
                or not isinstance(groups, list)
                or not all(isinstance(group, str) for group in groups)
            ):
                raise ValueError("identity refused")
            id_exp = float(info["exp"])
            if not math.isfinite(id_exp) or id_exp <= self.store.clock():
                reason = "identity_expired"
                raise ValueError("identity expired")
            expires = self.store.clock() + self.config.session_max_age
            if self.config.required_group and self.config.required_group not in groups:
                reason = "group_refused"
                if self.on_group_refused is not None:
                    self.on_group_refused(
                        {
                            "issuer": self.config.issuer,
                            "sub": sub,
                            "groups": list(groups),
                            "claims": {name: info[name] for name in self.config.claim_names if name in info},
                        }
                    )
                raise ValueError("identity refused")
            refused = False  # An unconfirmed step-up keeps the earlier, still verified session without freshness.
            authenticated = info.get("auth_time")
            if reauth_started is not None and (
                not isinstance(authenticated, int | float)
                or isinstance(authenticated, bool)
                or not math.isfinite(authenticated)
                or authenticated < reauth_started - 5
                or authenticated > self.store.clock() + 5
            ):
                reason = "step_up_unverified"
                raise ValueError("fresh authentication was not verified")
            now = self.store.clock()
            recent = (
                isinstance(authenticated, int | float)
                and not isinstance(authenticated, bool)
                and math.isfinite(authenticated)
                and now - RECENT_AUTHENTICATION_SECONDS <= authenticated <= now + 5
            )
            prev_family = request.session.get("_family")
            request.session.clear()
            if isinstance(prev_family, str) and prev_family:
                request.session["_family"] = prev_family
            request.session.update(
                issuer=self.config.issuer,
                sub=sub,
                groups=groups,
                name=_label(info.get("name")) or "Your account",
                label=_label(info.get(self.config.label_claim)) or _label(info.get("name")),
                expires=expires,
                claims={name: info[name] for name in self.config.claim_names if name in info},
                auth_time=authenticated,
                # Record provider-verified auth_time (clamped to now) so delayed callbacks cannot extend freshness.
                reauthenticated_at=min(authenticated, now) if (reauth_started is not None or recent) else None,
            )
            if self.on_sign_in is not None:
                refused = True  # A host refusal must not save the newly verified identity.
                reason = "host_refused"
                self.on_sign_in({k: v for k, v in request.session.items() if k != "_family"})
                refused = False
            request.scope["rotate_browser_session"] = True
            _LOGGER.info("oidc_callback_accepted")
            return RedirectResponse(destination, status_code=303)
        except Exception:
            _LOGGER.warning("oidc_callback_rejected reason=%s", reason)
            if not claimed or not refused:
                # Either another request owns this pending state, or the attempt failed without a provider refusal:
                # preserve any verified session and any sibling in-flight login states.
                request.scope.pop("rotate_browser_session", None)
                request.scope["keep_browser_session"] = True
            else:
                request.session.clear()
                await asyncio.to_thread(self.store.revoke, old)
                request.scope["rotate_browser_session"] = True
            if reason in {"group_refused", "host_refused"}:
                title = "This account does not have access"
            retry = self._login_link(destination)
            return HTMLResponse(
                page(
                    title,
                    f'<p><a class="button" href="{html.escape(retry, quote=True)}">Try signing in again</a></p>'
                    f'<p><a href="{html.escape(self.home, quote=True)}">Back to Connections</a></p>',
                    identity=self.page_identity,
                    login_url=retry,
                ),
                status_code=status,
                headers=PAGE_HEADERS,
            )

    async def logout(self, request: Request):
        if not self.origin_ok(request):
            return await asyncio.to_thread(self.refused, request)
        old = request.cookies.get(self.cookie, "")
        await asyncio.to_thread(self.store.revoke, old)
        request.session.clear()
        if old:
            request.scope["rotate_browser_session"] = True
        response = self._logout_page(self.home)
        response.set_cookie(
            self._signed_out, "1", path="/", secure=not self.config.allow_loopback_http, httponly=True, samesite="lax"
        )
        return response

    async def backchannel_logout(self, request: Request):
        """OIDC Back-Channel Logout 1.0 receiver: verifies a signed ``logout_token`` and revokes the subject."""
        request.scope["keep_browser_session"] = True
        reason = "invalid_request"
        try:
            content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
            if content_type != "application/x-www-form-urlencoded":
                reason = "invalid_content_type"
                raise ValueError("form encoding required")
            chunks: list[bytes] = []
            total = 0
            async for chunk in request.stream():
                total += len(chunk)
                if total > _LOGOUT_TOKEN_MAX_BYTES:
                    reason = "body_too_large"
                    raise ValueError("logout body exceeds bounds")
                chunks.append(chunk)
            form = parse_qs(b"".join(chunks).decode("utf-8"), keep_blank_values=False)
            tokens = form.get("logout_token")
            if not tokens or len(tokens) != 1 or not tokens[0]:
                reason = "missing_token"
                raise ValueError("logout_token is required")
            logout_token = tokens[0]
            if not _has_allowed_jws_header(logout_token):
                reason = "invalid_signature"
                raise ValueError("malformed or disallowed JWS header")

            reason = "provider_metadata"
            await self._validated_metadata(require_auth_endpoints=False)

            reason = "invalid_signature"
            jwk_set = await self.client.fetch_jwk_set()
            try:
                decoded = _jwt.decode(logout_token, _KeySet.import_key_set(jwk_set), algorithms=_LOGOUT_ALGORITHMS)
            except Exception:
                # Refresh JWKS at most once per cooldown window in case the provider rotated signing keys.
                now_refresh = self.store.clock()
                if now_refresh - self._last_jwks_refresh < _JWKS_REFRESH_COOLDOWN:
                    raise
                self._last_jwks_refresh = now_refresh
                jwk_set = await self.client.fetch_jwk_set(force=True)
                decoded = _jwt.decode(logout_token, _KeySet.import_key_set(jwk_set), algorithms=_LOGOUT_ALGORITHMS)

            reason = "invalid_claims"
            claims = decoded.claims
            if not isinstance(claims, dict):
                raise ValueError("logout claims must be an object")
            now = self.store.clock()
            aud = claims.get("aud")
            audiences = [aud] if isinstance(aud, str) else aud
            iat = claims.get("iat")
            if (
                decoded.header.get("typ") not in ("logout+jwt", "JWT")
                or claims.get("iss") != self.config.issuer
                or not isinstance(audiences, list)
                or not all(isinstance(a, str) for a in audiences)
                or self.config.client_id not in audiences
                or type(iat) not in (int, float)
                or not math.isfinite(iat)
                or not now - 300 <= iat <= now + 30
                or "nonce" in claims
                or claims.get("events") != {_BACKCHANNEL_LOGOUT_EVENT: {}}
            ):
                raise ValueError("invalid logout claims")
            for field_name in ("exp", "nbf"):
                if field_name in claims and (
                    type(claims[field_name]) not in (int, float) or not math.isfinite(claims[field_name])
                ):
                    raise ValueError("invalid logout time")
            if claims.get("exp", now + 1) <= now or claims.get("nbf", now) > now + 30:
                reason = "expired_token"
                raise ValueError("expired or premature logout token")
            jti = claims.get("jti")
            sub = claims.get("sub")
            if (
                not isinstance(jti, str)
                or not 1 <= len(jti) <= 255
                or not isinstance(sub, str)
                or not 1 <= len(sub) <= 255
            ):
                raise ValueError("logout jti and sub are required")

            reason = "store_error"
            if not await asyncio.to_thread(self.store.apply_backchannel_logout, jti, self.config.issuer, sub):
                reason = "replayed_jti"
                raise ValueError("replayed logout token")
            return Response(status_code=200, headers={"Cache-Control": "no-store"})
        except Exception:
            _LOGGER.warning("oidc_backchannel_logout_rejected reason=%s", reason)
            return Response(status_code=400, headers={"Cache-Control": "no-store"})

    def routes(self, prefix="/connections"):
        return [
            Route(prefix + "/login", self.login),
            Route(prefix + "/callback", self.callback),
            Route(prefix + "/logout", self.logout, methods=["POST"]),
            Route(prefix + "/backchannel-logout", self.backchannel_logout, methods=["POST"]),
        ]

    def middleware(self, app):
        auth = self

        async def wrapped(scope, receive, send):
            if scope["type"] != "http":
                return await app(scope, receive, send)
            request = HTTPConnection(scope)
            old = request.cookies.get(auth.cookie, "")
            original = await asyncio.to_thread(auth.store.load, old)
            scope["session"] = dict(original)

            async def respond(message):
                if message["type"] == "http.response.start":
                    data = scope["session"]
                    pending_cookie = scope.get("pending_browser_cookie")
                    if pending_cookie:
                        cookie = Response()
                        cookie.set_cookie(
                            auth.cookie,
                            pending_cookie,
                            max_age=scope.get("pending_browser_cookie_max_age", _PENDING_SECONDS),
                            path="/",
                            httponly=True,
                            samesite="lax",
                            secure=not auth.config.allow_loopback_http,
                        )
                        message.setdefault("headers", []).append((b"set-cookie", cookie.headers["set-cookie"].encode()))
                    elif scope.get("keep_browser_session"):
                        pass  # Leave the stored row and the cookie exactly as they are.
                    elif data != original or scope.get("rotate_browser_session"):
                        saved, sid = await asyncio.to_thread(
                            auth.store.commit_session,
                            old,
                            original,
                            dict(data),
                            rotate=bool(scope.get("rotate_browser_session")),
                        )
                        cookie = Response()
                        cookie.set_cookie(
                            auth.cookie,
                            sid if saved else "",
                            max_age=(auth.config.session_max_age + _PENDING_SECONDS) if saved else 0,
                            path="/",
                            httponly=True,
                            samesite="lax",
                            secure=not auth.config.allow_loopback_http,
                        )
                        message.setdefault("headers", []).append((b"set-cookie", cookie.headers["set-cookie"].encode()))
                    path = scope.get("path", "")
                    if path in (auth.home, auth._local_home) or path.startswith(
                        (auth.prefix + "/connections/", "/connections/")
                    ):
                        headers = message.setdefault("headers", [])
                        present = {name.lower() for name, _ in headers}
                        headers.extend(
                            (name.encode(), value.encode())
                            for name, value in PAGE_HEADERS.items()
                            if name.encode() not in present
                        )
                await send(message)

            await app(scope, receive, respond)

        return wrapped
