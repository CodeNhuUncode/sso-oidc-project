"""Isolated ASGI/JWT regression tests. No real Keycloak/login/Docker required.

Run from repository root: python -m unittest discover -s docs-and-tests -p 'test_security.py' -v
"""
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import time
import unittest
from urllib.parse import parse_qs, urlparse
from unittest.mock import patch

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'app2-admin'))
os.environ['CLIENT_SECRET'] = 'isolated-test-only'
os.environ['PUBLIC_KEYCLOAK_URL'] = 'http://localhost:8080'
os.environ['KEYCLOAK_REALM'] = 'enterprise-sso'

from common.oidc import LOGOUT_EVENT


def load_app(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


app1 = load_app('app1_main_test', 'app1-portal/main.py')
app2 = load_app('app2_main_test', 'app2-admin/main.py')
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
JWKS = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(KEY.public_key()))
JWKS.update(kid='test-key', use='sig', alg='RS256')
ISS = 'http://localhost:8080/realms/enterprise-sso'


def sign(claims, key=KEY):
    return jwt.encode(claims, key, algorithm='RS256', headers={'kid': 'test-key'})


def payload(aud, roles=('role_user',), **extra):
    now = int(time.time())
    return {'iss': ISS, 'aud': aud, 'sub': 'user-one', 'sid': 'sso-session-one',
            'iat': now, 'exp': now + 120, 'typ': 'Bearer', 'azp': aud,
            'preferred_username': 'nv01', 'realm_access': {'roles': list(roles)}, **extra}


def logout_token(aud, **extra):
    return sign({'iss': ISS, 'aud': aud, 'sub': 'user-one', 'sid': 'sso-session-one',
                 'iat': int(time.time()), 'jti': 'logout-' + aud,
                 'events': {LOGOUT_EVENT: {}}, **extra})


class SecurityTests(unittest.TestCase):
    def setUp(self):
        for module in (app1, app2):
            for store in (module.sessions.active, module.sessions.pending, module.sessions.logout_seen,
                          module.sessions.revoked_sid):
                store.clear()
            module.oidc._parsed.clear()
            module.oidc._jwks = [JWKS]
            module.oidc._fetched_at = time.monotonic()
        self.portal = TestClient(app1.app, base_url='http://localhost:3001', follow_redirects=False)
        self.admin = TestClient(app2.app, base_url='http://localhost:3002', follow_redirects=False)

    def tearDown(self):
        self.portal.close()
        self.admin.close()

    def api(self, token, endpoint='/api/reports', method='GET'):
        return self.admin.request(method, endpoint, headers={'Authorization': f'Bearer {token}'})

    def test_rbac_user(self):
        token = sign(payload('app2-admin'))
        self.assertEqual(self.api(token).status_code, 200)
        self.assertEqual(self.api(token, '/api/system-config', 'POST').status_code, 403)
        self.assertEqual(self.api(token, '/api/audit-logs').status_code, 403)

    def test_rbac_admin(self):
        token = sign(payload('app2-admin', ('role_admin',), preferred_username='admin01'))
        self.assertEqual(self.api(token).status_code, 200)
        self.assertEqual(self.api(token, '/api/system-config', 'POST').status_code, 200)
        self.assertEqual(self.api(token, '/api/audit-logs').status_code, 200)

    def test_missing_token(self):
        self.assertEqual(self.admin.get('/api/reports').status_code, 401)

    def test_expired_and_wrong_audience(self):
        expired = self.api(sign(payload('app2-admin', exp=int(time.time()) - 100)))
        self.assertEqual(expired.status_code, 401)
        self.assertIn('Signature has expired', expired.json()['detail'])
        wrong = self.api(sign(payload('app1-portal')))
        self.assertEqual(wrong.status_code, 401)
        self.assertIn('Invalid audience', wrong.json()['detail'])

    def test_wrong_issuer_signature_missing_exp_and_id_type(self):
        other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        missing_exp = payload('app2-admin'); del missing_exp['exp']
        for token in (sign(payload('app2-admin', iss='https://wrong.invalid')),
                      sign(payload('app2-admin'), other_key), sign(missing_exp),
                      sign(payload('app2-admin', typ='ID', nonce='x')),
                      logout_token('app2-admin')):
            with self.subTest(token=jwt.get_unverified_header(token)):
                self.assertEqual(self.api(token).status_code, 401)

    def begin(self, client):
        response = client.get('/login')
        self.assertEqual(response.status_code, 302)
        values = {k: v[0] for k, v in parse_qs(urlparse(response.headers['location']).query).items()}
        self.assertEqual(values['code_challenge_method'], 'S256')
        self.assertIn('nonce', values)
        self.assertNotIn('code_verifier', values)
        return values

    def complete(self, client, values, *, wrong_nonce=False, wrong_audience=False, wrong_signature=False):
        audience = values['client_id']
        signer = rsa.generate_private_key(public_exponent=65537, key_size=2048) if wrong_signature else KEY
        def transport(request):
            self.assertEqual(request.method, 'POST')
            data = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
            self.assertEqual(data['grant_type'], 'authorization_code')
            self.assertEqual(data['code'], 'fake-code')
            self.assertEqual(data['client_id'], audience)
            verifier = data['code_verifier']
            challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()
            self.assertEqual(challenge, values['code_challenge'])
            self.assertNotIn(verifier, values['state'])
            id_payload = payload('wrong-client' if wrong_audience else audience, typ='ID',
                                 nonce='not-the-expected-nonce' if wrong_nonce else values['nonce'])
            return httpx.Response(200, json={'access_token': sign(payload(audience)),
                                            'id_token': sign(id_payload, signer), 'refresh_token': 'not-stored'})
        real_client = httpx.AsyncClient
        def create_client(*args, **kwargs):
            return real_client(*args, **kwargs, transport=httpx.MockTransport(transport))
        with patch('common.oidc.httpx.AsyncClient', side_effect=create_client):
            return client.get('/callback', params={'code': 'fake-code', 'state': values['state']})

    def test_signed_state_bound_to_browser_once(self):
        values = self.begin(self.portal)
        another = TestClient(app1.app, base_url='http://localhost:3001', follow_redirects=False)
        try:
            self.assertEqual(another.get('/callback', params={'code':'fake-code','state':values['state']}).status_code,403)
            self.assertEqual(self.portal.get('/callback', params={'code':'fake-code','state':values['state']+'x'}).status_code,403)
            self.assertEqual(self.complete(self.portal, values).status_code,302)
            profile = self.portal.get('/profile')
            self.assertEqual(profile.status_code, 200)
            self.assertIn('app1-portal', profile.text)
            self.assertIn('nv01', profile.text)
            self.assertIn('no-store', profile.headers['cache-control'])
            self.assertEqual(self.portal.get('/callback',params={'code':'fake-code','state':values['state']}).status_code,403)
        finally:
            another.close()

    def test_id_token_validation_before_session(self):
        for problem in ('wrong_nonce', 'wrong_audience', 'wrong_signature'):
            with self.subTest(problem=problem):
                values = self.begin(self.portal)
                self.assertEqual(self.complete(self.portal, values, **{problem: True}).status_code,401)
                self.assertEqual(self.portal.get('/profile').status_code,302)

    def test_backchannel_logout_invalidates_local_sessions(self):
        # Simulated OP: authenticate both RPs with same sid, then send signed
        # logout tokens. This is not a live Keycloak E2E/SSO test.
        self.assertEqual(self.complete(self.portal, self.begin(self.portal)).status_code,302)
        self.assertEqual(self.complete(self.admin, self.begin(self.admin)).status_code,302)
        self.assertEqual(self.portal.get('/profile').status_code,200)
        self.assertIn('Tài khoản SSO', self.admin.get('/').text)
        self.assertIn('120 giây', self.admin.get('/').text)
        # Wrong audience and nonce must not terminate a valid session.
        self.assertEqual(self.portal.post('/backchannel-logout', data={'logout_token':logout_token('app2-admin')}).status_code,400)
        self.assertEqual(self.portal.post('/backchannel-logout', data={'logout_token':logout_token('app1-portal',nonce='bad')}).status_code,400)
        self.assertEqual(self.portal.get('/profile').status_code,200)
        redirect = self.admin.get('/logout')
        self.assertEqual(redirect.status_code,302)
        self.assertIn('/protocol/openid-connect/logout',redirect.headers['location'])
        for client,aud in ((self.portal,'app1-portal'),(self.admin,'app2-admin')):
            # Server-to-server IdP request: a fresh client with no cookie.
            with TestClient(client.app, base_url=f'http://localhost:{3001 if aud=="app1-portal" else 3002}') as backchannel:
                token = logout_token(aud)
                self.assertEqual(backchannel.post('/backchannel-logout',data={'logout_token':token}).status_code,200)
                self.assertEqual(backchannel.post('/backchannel-logout',data={'logout_token':token}).status_code,200)
        self.assertEqual(self.portal.get('/profile').status_code,302)
        self.assertIn('Chưa xác thực cục bộ',self.admin.get('/').text)

    def test_jwks_fetched_and_cached(self):
        calls = []
        app2.oidc._jwks = []
        def transport(request):
            calls.append(str(request.url))
            return httpx.Response(200, json={"keys": [JWKS]})
        real_client = httpx.AsyncClient
        def create_client(*args, **kwargs):
            return real_client(*args, **kwargs, transport=httpx.MockTransport(transport))
        with patch('common.oidc.httpx.AsyncClient', side_effect=create_client):
            token = sign(payload('app2-admin'))
            self.assertEqual(self.api(token).status_code, 200)
            self.assertEqual(self.api(token).status_code, 200)
        self.assertEqual(calls, [app2.oidc.jwks_url])

    def test_jwks_unavailable_is_503(self):
        app2.oidc._jwks = []
        real_client = httpx.AsyncClient
        def transport(request):
            return httpx.Response(503)
        def create_client(*args, **kwargs):
            return real_client(*args, **kwargs, transport=httpx.MockTransport(transport))
        with patch('common.oidc.httpx.AsyncClient', side_effect=create_client):
            self.assertEqual(self.api(sign(payload('app2-admin'))).status_code, 503)

    def test_api_does_not_allow_portal_cors(self):
        result = self.admin.options('/api/reports',headers={'Origin':'http://localhost:3001',
                    'Access-Control-Request-Method':'GET','Access-Control-Request-Headers':'authorization'})
        self.assertEqual(result.status_code,405)
        self.assertNotIn('access-control-allow-origin', result.headers)


    def test_login_pages(self):
        for client, port in [
            (self.portal, 3002),
            (self.admin, 3001)
        ]:
            page = client.get("/")
            self.assertIn(f"localhost:{port}", page.text)
            self.assertIn('href="/login"', page.text)

    def test_dashboard(self):
        for client, path in [
            (self.portal, "/profile"),
            (self.admin, "/")
        ]:
            self.complete(client, self.begin(client))
            html = client.get(path).text

            for marker in ("async function callApi", "/api/reports", "/api/system-config"):
                self.assertEqual(marker in html, client is self.admin, marker)
            self.assertEqual(html.count('id="t"'), 1)

            self.assertEqual(
                '/api/audit-logs' in html,
                client is self.admin
            )

    def test_expired_session(self):
        store = app1.sessions

        store.active["old"] = {
            "expires": time.time() - 1
        }

        self.assertIsNone(store.get({"sid":"old"}))
        self.assertNotIn("old", store.active)

    def test_pending_login(self):
        cookie = {}
        app1.sessions.begin(cookie)

        self.assertIsNone(app1.sessions.get(cookie))
        self.assertIn(cookie["sid"], app1.sessions.pending)

    def test_missing_sub(self):
        data = payload("app2-admin")
        del data["sub"]

        self.assertEqual(
            self.api(sign(data)).status_code,
            401
        )

    def test_wrong_scheme(self):
        r = self.admin.get(
            "/api/reports",
            headers={"Authorization":"Basic abc"}
        )

        self.assertEqual(r.status_code, 401)

    def test_invalid_state(self):
        self.begin(self.portal)

        self.assertEqual(
            self.portal.get(
                "/callback",
                params={"state":"x.đ"}
            ).status_code,
            403
        )

    def test_key_reuse(self):
        token = sign(payload("app2-admin"))

        self.assertEqual(
            self.api(token).status_code,
            200
        )

        key = app2.oidc._parsed["test-key"]

        self.assertEqual(
            self.api(token).status_code,
            200
        )

        self.assertIs(
            key,
            app2.oidc._parsed["test-key"]
        )


if __name__ == '__main__':
    unittest.main()
