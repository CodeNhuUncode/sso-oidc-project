"""OIDC helpers shared by the two single-worker demo applications."""
import asyncio
import base64
import hashlib
import hmac
import os
import secrets
import time
from dataclasses import dataclass
from urllib.parse import urlencode

import httpx
import jwt

LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout"
LOGIN_TTL = 600
SESSION_TTL = 1800


class OIDCUnavailable(Exception):
    """The IdP could not be reached or returned an unusable response."""


class OIDCClient:
    def __init__(self, client_id, redirect_uri):
        self.client_id = client_id
        self.redirect_uri = redirect_uri
        self.client_secret = os.getenv("CLIENT_SECRET", "")
        public = os.getenv("PUBLIC_KEYCLOAK_URL", "http://localhost:8080").rstrip("/")
        internal = os.getenv("INTERNAL_KEYCLOAK_URL", "http://localhost:8080").rstrip("/")
        realm = os.getenv("KEYCLOAK_REALM", "enterprise-sso")
        self.issuer = f"{public}/realms/{realm}"
        self.authorization_url = f"{self.issuer}/protocol/openid-connect/auth"
        self.logout_url = f"{self.issuer}/protocol/openid-connect/logout"
        self.token_url = f"{internal}/realms/{realm}/protocol/openid-connect/token"
        self.jwks_url = f"{internal}/realms/{realm}/protocol/openid-connect/certs"
        self._jwks = []
        self._fetched_at = 0.0
        self._lock = asyncio.Lock()
        self._parsed = {}

    async def _refresh_keys(self):
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                response = await client.get(self.jwks_url)
                response.raise_for_status()
                keys = response.json()["keys"]
                if not isinstance(keys, list) or not keys:
                    raise ValueError("No signing keys")
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
            raise OIDCUnavailable("Không thể tải JWKS từ Keycloak.") from exc
        self._parsed.clear()
        self._jwks = keys
        self._fetched_at = time.monotonic()

    async def _signing_key(self, token):
        header = jwt.get_unverified_header(token)
        if header.get("alg") != "RS256" or not isinstance(header.get("kid"), str):
            raise jwt.InvalidTokenError("Invalid JWT signing algorithm or kid")
        async with self._lock:
            return await self._lookup(header)

    async def _lookup(self, header):
        kid = header["kid"]
        age = time.monotonic() - self._fetched_at

        if not self._jwks or age >= 300:
            await self._refresh_keys()
        elif kid in self._parsed:
            return self._parsed[kid]

        def matches():
            return [k for k in self._jwks if isinstance(k, dict)
                    and k.get("kid") == header["kid"] and k.get("kty") == "RSA"
                    and k.get("use", "sig") == "sig" and k.get("alg", "RS256") == "RS256"]
        keys = matches()
        # Bound refresh attempts for unknown kids; allow signing-key rotation.
        if not keys and time.monotonic() - self._fetched_at > 5:
            await self._refresh_keys()
            keys = matches()
        if len(keys) != 1:
            raise jwt.InvalidTokenError("Unknown or ambiguous signing key")
        try:
            self._parsed[kid] = jwt.PyJWK.from_dict(keys[0], algorithm="RS256").key
            return self._parsed[kid]
        except (jwt.PyJWTError, ValueError) as exc:
            raise jwt.InvalidTokenError("Invalid signing key") from exc

    async def _decode(self, token, required):
        if not isinstance(token, str) or not token:
            raise jwt.InvalidTokenError("Missing token")
        key = await self._signing_key(token)
        try:
            return jwt.decode(token, key, algorithms=["RS256"], audience=self.client_id,
                              issuer=self.issuer, options={"require": required})
        except jwt.InvalidAudienceError as exc:
            raise jwt.InvalidAudienceError("Invalid audience") from exc

    async def access_claims(self, token):
        claims = await self._decode(token, ["iss", "aud", "sub", "iat", "exp"])
        # Keycloak 26 standard access tokens contain payload typ=Bearer.
        # ID Tokens and Logout Tokens are not accepted by Resource Servers.
        if claims.get("typ") != "Bearer" or "events" in claims:
            raise jwt.InvalidTokenError("Expected Keycloak Bearer access token")
        return claims

    async def id_claims(self, token, nonce):
        claims = await self._decode(token, ["iss", "aud", "sub", "iat", "exp", "nonce"])
        audience = claims["aud"]
        if (isinstance(audience, list) and len(audience) > 1 and claims.get("azp") != self.client_id
                or "azp" in claims and claims["azp"] != self.client_id):
            raise jwt.InvalidTokenError("Invalid authorized party")
        if (not isinstance(claims["nonce"], str) or not hmac.compare_digest(claims["nonce"], nonce)
                or claims.get("typ") == "Bearer" or "events" in claims):
            raise jwt.InvalidTokenError("Invalid ID token nonce or type")
        return claims

    async def logout_claims(self, token):
        claims = await self._decode(token, ["iss", "aud", "iat", "jti", "events"])
        events = claims.get("events")
        if not isinstance(events, dict) or events.get(LOGOUT_EVENT) != {} or "nonce" in claims:
            raise jwt.InvalidTokenError("Invalid logout token events or nonce")
        if not isinstance(claims.get("jti"), str) or not claims["jti"]:
            raise jwt.InvalidTokenError("Invalid logout token jti")
        if not any(isinstance(claims.get(k), str) and claims[k] for k in ("sid", "sub")):
            raise jwt.InvalidTokenError("Logout token lacks sid/sub")
        if any(k in claims and (not isinstance(claims[k], str) or not claims[k]) for k in ("sid", "sub")):
            raise jwt.InvalidTokenError("Invalid logout token sid/sub")
        if time.time() - claims["iat"] > LOGIN_TTL:
            raise jwt.InvalidTokenError("Logout token too old")
        return claims

    def authorization_redirect(self, state, challenge, nonce):
        return self.authorization_url + "?" + urlencode({
            "client_id": self.client_id, "response_type": "code", "scope": "openid",
            "redirect_uri": self.redirect_uri, "state": state, "nonce": nonce,
            "code_challenge": challenge, "code_challenge_method": "S256",
        })

    async def exchange(self, code, verifier, nonce):
        if not self.client_secret:
            raise OIDCUnavailable("CLIENT_SECRET chưa được cấu hình.")
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                response = await client.post(self.token_url, data={
                    "grant_type": "authorization_code", "client_id": self.client_id,
                    "client_secret": self.client_secret, "code": code,
                    "redirect_uri": self.redirect_uri, "code_verifier": verifier,
                })
                response.raise_for_status()
                tokens = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise OIDCUnavailable("Đổi authorization code lấy token thất bại.") from exc
        if not isinstance(tokens, dict):
            raise jwt.InvalidTokenError("Invalid token response")
        identity = await self.id_claims(tokens.get("id_token"), nonce)
        access = await self.access_claims(tokens.get("access_token"))
        if identity["sub"] != access["sub"]:
            raise jwt.InvalidTokenError("Token subject mismatch")
        if identity.get("sid") and access.get("sid") and identity["sid"] != access["sid"]:
            raise jwt.InvalidTokenError("Token session mismatch")
        return {"id_token": tokens["id_token"], "access_token": tokens["access_token"],
                "identity": identity, "access": access}

    def end_session_redirect(self, id_token, post_logout_uri):
        params = {"client_id": self.client_id, "post_logout_redirect_uri": post_logout_uri}
        if id_token:
            params["id_token_hint"] = id_token
        return self.logout_url + "?" + urlencode(params)


@dataclass
class PendingLogin:
    state: str
    verifier: str
    nonce: str
    created: float


class SessionStore:
    """In-memory server-side state (one Uvicorn worker per app).

    The signed browser cookie contains only a random browser/session identifier.
    Tokens, PKCE verifier and nonce remain in this process.
    """
    def __init__(self):
        self.secret = os.getenv("STATE_SECRET") or secrets.token_urlsafe(48)
        self.pending = {}
        self.active = {}
        self.logout_seen = {}
        self.revoked_sid = {}

    def cleanup(self):
        now = time.time()
        self.pending = {k: v for k, v in self.pending.items() if now - v.created < LOGIN_TTL}
        self.active = {k: v for k, v in self.active.items() if now < v["expires"]}
        self.logout_seen = {k: v for k, v in self.logout_seen.items() if now < v}
        self.revoked_sid = {k: v for k, v in self.revoked_sid.items() if now < v}

    def _sign_state(self, browser_id, random_state):
        return hmac.new(self.secret.encode(), f"{browser_id}:{random_state}".encode(), hashlib.sha256).hexdigest()

    def begin(self, cookie):
        self.cleanup()
        browser_id = cookie.get("sid") or secrets.token_urlsafe(32)
        cookie["sid"] = browser_id
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        random_state = secrets.token_urlsafe(32)
        state = f"{random_state}.{self._sign_state(browser_id, random_state)}"
        nonce = secrets.token_urlsafe(32)
        self.pending[browser_id] = PendingLogin(state, verifier, nonce, time.time())
        return state, challenge, nonce

    def consume(self, cookie, state):
        self.cleanup()
        browser_id = cookie.get("sid")
        pending = self.pending.get(browser_id)
        if not pending or not state or not state.isascii() or "." not in state:
            return None
        random_state, signature = state.rsplit(".", 1)
        if not hmac.compare_digest(signature, self._sign_state(browser_id, random_state)):
            return None
        if not hmac.compare_digest(pending.state, state):
            return None
        return self.pending.pop(browser_id)

    def establish(self, cookie, tokens):
        self.cleanup()
        identity, access = tokens["identity"], tokens["access"]
        keycloak_sid = identity.get("sid") or access.get("sid")
        if keycloak_sid and keycloak_sid in self.revoked_sid:
            raise jwt.InvalidTokenError("SSO session has already been logged out")
        self.clear(cookie)
        local_sid = secrets.token_urlsafe(32)
        cookie["sid"] = local_sid
        self.active[local_sid] = {**tokens, "sub": identity["sub"], "keycloak_sid": keycloak_sid,
                                  "expires": time.time() + SESSION_TTL}

    def get(self, cookie):
        sid = cookie.get("sid")
        session = self.active.get(sid)

        if session and time.time() < session["expires"]:
            return session

        self.cleanup()

        if sid not in self.pending:
            cookie.clear()

        return None

    def clear(self, cookie):
        sid = cookie.get("sid")
        self.active.pop(sid, None)
        self.pending.pop(sid, None)
        cookie.clear()

    def apply_logout(self, claims):
        self.cleanup()
        jti, sid, sub = claims["jti"], claims.get("sid"), claims.get("sub")
        if jti in self.logout_seen:
            return 0  # idempotent retry
        self.logout_seen[jti] = time.time() + LOGIN_TTL
        if sid:
            self.revoked_sid[sid] = time.time() + SESSION_TTL
        matched = [local for local, session in self.active.items()
                   if ((session["keycloak_sid"] == sid and (not sub or session["sub"] == sub))
                       if sid else session["sub"] == sub)]
        for local in matched:
            del self.active[local]
        return len(matched)
