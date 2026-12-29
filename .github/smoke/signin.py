"""Live sign-in smoke run of the extension (contract §8.1), on a realm built
from core's flow tree (src/test/resources/smoke-realm.json).

Keycloak (this image, start-dev, authentication debug log) must be up at
KC_URL with the realm imported and /hub-data mounted from HUB_DATA (this
script writes signin-keycloak.json there). The admin password comes from the
environment (KC_BOOTSTRAP_ADMIN_USERNAME / _PASSWORD), never argv; the test
person's password is random and never printed. KC_LOG is the file the
container's log is copied into (`docker logs`), read to check which
authenticators ran.

With password on: the cold sign-in shows the passkey sign-in, "Try another
way" reaches the password form, the person signs in with a password and
registers a passkey (a CDP virtual authenticator) — the LOGIN Keycloak sends
after that required action carries the history details (pc_kind sign_in,
pc_methods password); pc_method=password shows
the password form at once; a fresh sign-in (prompt=login, max_age=0) with the
password on the fresh-auth-like client smoke-fresh gives pc_fresh=password,
and the SSO session reused there gives no pc_fresh. With password off: the cold sign-in shows the
passkey sign-in without any password choice, a real discoverable assertion
signs in through portcullis-passkey (the ID token's amr has the kind's spk),
and the debug log never shows the password form invoked.

`signin.py x509` is the smoke step "x509 kinds" (contract §8 "The mtls amr
invariant", §8.1 "Flows"): run.sh made a test internal CA (SMOKE_PKI: a
YubiKey CA and a browser CA under one root, their CRLs, one leaf of each for
the person) and started Keycloak with core's x509 options. Each leaf is posted
in Traefik's X-Forwarded-Tls-Client-Cert header (base64 DER, the traefik lookup's form):
the YubiKey leaf signs in with amr mtls and never file, the browser leaf with
file and never mtls; with browser_cert off the browser leaf doesn't sign in,
with yubikey_cert off neither does the YubiKey leaf; a leaf of each kind
revoked in its own CA's CRL never signs in (D30) while the other leaf of that
kind still does, as mtls / file; the LOGIN events carry
the history details (pc_kind, pc_methods, pc_session, pc_ua); and Keycloak
logs no error naming portcullis. The CRLs are served on 0.0.0.0:8200 (the
container reaches the host as vault).

`signin.py impersonation` is the smoke step "impersonation" (contract §8.1
"Impersonation"): the admin API creates the group lldap_admin, root (in it)
and alice; root signs in with a password (pc_method=password); the script
writes impersonation.json (allowed, written now, clients with the smoke
client, a pending record bound to root's Keycloak session id and the same
id's sessions record, ended null) and opens
portcullis-impersonate/start?id= with root's cookies: a 302 to
<auth>/oauth2/start?rd=<PORTCULLIS_PORTAL_URL>. An authorize for smoke then
gives a token for alice with act.sub root, pc_imp.id the id and the amr of
root's session plus hwk (the security_key touch); the introspection endpoint
(a confidential client created at runtime with an audience mapper added to
smoke so the token includes the introspection client, the secret in the form body)
confirms the access token is active with act, pc_imp.id, pc_imp.until (int),
exp <= until and exp <= created + 1800, and no reason; root's session is gone; a
second start gets 403; a start bound to root's old session from the
impersonated browser gets 403 with the banner; Keycloak's own impersonation
answers an error (--features-disabled=impersonation); the IMPERSONATE event
has pc_imp and pc_act and no reason, the LOGIN as alice pc_act root. The
guard (D42): in the impersonated browser an authorize for smoke-fresh (not in
the file's clients), with pc_method, prompt=login, max_age=0 or acr_values
gets the refused page (403, banner) and nothing is issued, while smoke still
signs in; with the record gone from the file (as after Stop) the next
authorize logs alice's session out at once and starts again without it: the
normal sign-in page (never the ended page), where root signs in again as
root. The expiry task: a
second and a third impersonation, each left alone while live (one 15 s run),
then the record ended in the file, the record dropped from a readable file
(only the extension's PORTCULLIS_IMPERSONATED still names alice), or
Keycloak restarted while the file is unreadable (nothing in memory) —
alice's session is logged out by the task within 60 s with no browser
involved; each phase's app (smoke) holds tokens whose exp is clamped to
until, its refresh while live stays within until, and its refresh after
the logout gets invalid_grant. The realm's enabled required actions are
exactly the smoke realm's. The
log has no error naming portcullis and never the reason.

`signin.py outage` is the smoke step "directory outage" (contract §8.1 "The
user directory unavailable"), see outage_main.

`signin.py directory` is the smoke step "directory people only" (contract
§8.1 "Directory people only"), see directory_main. Every mode's people come
from LDAP (directory(): glauth and a federation named lldap like core's).

`signin.py totp` is the smoke step "authenticator codes" (contract §8.1
"Authenticator-app codes"), see totp_main: the CONFIGURE_TOTP override, the
code after a password, pc_method=totp, a re-authentication without the code,
the replay refusal; pyotp computes the codes from the manual key, which is
masked in the Actions log and never printed.
"""

import base64
import hashlib
import html as html_lib
import re
import json
import os
import secrets
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
from http.cookiejar import CookieJar, DefaultCookiePolicy
from http.server import BaseHTTPRequestHandler, HTTPServer
import urllib.request


KC = os.environ.get("KC_URL", "http://localhost:18080")
REALM = "portcullis"
CLIENT = "smoke"
# Like the Hub's portcullis-fresh-auth: the portcullis-fresh mapper only.
FRESH_CLIENT = "smoke-fresh"
REDIRECT = "http://localhost:18081/cb"
HUB_DATA = os.environ["HUB_DATA"]
CONTAINER = os.environ.get("KC_CONTAINER", "kc-smoke")

STANDARD = {"op": "any", "items": [
    {"op": "any", "items": ["passkey_synced", "passkey_device", "security_key"]},
    {"op": "any", "items": ["yubikey_cert"]}]}

failures = []
landed = []


class Callback(BaseHTTPRequestHandler):
    """The test client's redirect URI: records where the browser landed."""

    def do_GET(self):
        landed.append("http://localhost:18081" + self.path)
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass


def check(ok, what):
    print(("ok  " if ok else "FAIL ") + what, flush=True)
    if not ok:
        failures.append(what)


def write_config(methods, add_stronger, templates=None):
    doc = {"version": 1, "methods": sorted(methods), "add_stronger": add_stronger,
           "templates": {"standard": STANDARD} if templates is None else templates, "clients": {}, "authenticators": {},
           "mds": {"serial": 1, "next_update": "2026-12-01T00:00:00Z"}, "app_hosts": []}
    path = os.path.join(HUB_DATA, "signin-keycloak.json")
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(doc, f)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def http(method, url, data=None, token=None, form=False):
    headers = {}
    body = None
    if token:
        headers["Authorization"] = "Bearer " + token
    if data is not None:
        if form:
            body = urllib.parse.urlencode(data).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        else:
            body = json.dumps(data).encode()
            headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    with urllib.request.urlopen(req) as r:
        raw = r.read()
        return json.loads(raw) if raw else None, r.headers


def admin_token():
    tok, _ = http("POST", f"{KC}/realms/master/protocol/openid-connect/token", {
        "grant_type": "password", "client_id": "admin-cli",
        "username": os.environ["KC_BOOTSTRAP_ADMIN_USERNAME"],
        "password": os.environ["KC_BOOTSTRAP_ADMIN_PASSWORD"]}, form=True)
    return tok["access_token"]


def introspector(token):
    """Create the introspection client at runtime: (client_id, secret)."""
    secret = secrets.token_urlsafe(32)
    base = f"{KC}/admin/realms/{REALM}/clients"
    _, headers = http("POST", base, {
        "clientId": "smoke-introspect", "publicClient": False,
        "standardFlowEnabled": False, "directAccessGrantsEnabled": False,
        "serviceAccountsEnabled": False, "secret": secret}, token=token)
    return "smoke-introspect", secret


# The realm's directory: {name: (uidNumber, password)}, svc the bind account (directory()).
DIRECTORY = {}


def directory(token, people):
    """The realm's people come from LDAP only (contract §8.1 "Directory
    people only": the extension refuses every account that isn't federated
    to the realm's LDAP provider named lldap). glauth with the bind account
    svc and people {name: password, or None for a random one}, started, and
    the federation like core's. Once per mode, before anyone signs in."""
    DIRECTORY.clear()
    DIRECTORY["svc"] = (5001, secrets.token_urlsafe(18))
    for i, (name, pw) in enumerate(people.items()):
        DIRECTORY[name] = (5002 + i, pw or secrets.token_urlsafe(18))
    glauth_config(DIRECTORY)
    ldap("up")
    ldap_federation(token, DIRECTORY["svc"][1])
    return DIRECTORY


def create_person(token, password, required=("webauthn-register-passwordless",), username="alice"):
    """A directory person's Keycloak id (the lookup imports them), with the
    required actions set; password is their LDAP password (directory())."""
    assert username in DIRECTORY and (password is None or DIRECTORY[username][1] == password), \
        f"{username} isn't in the directory with that password"
    base = f"{KC}/admin/realms/{REALM}/users"
    users, _ = http("GET", f"{base}?" + urllib.parse.urlencode({"username": username, "exact": "true"}), token=token)
    if len(users or []) != 1 or not users[0].get("federationLink"):
        raise AssertionError(f"{username} isn't one federated account in Keycloak: {users}")
    uid = users[0]["id"]
    if required:
        # As enroll does on a READ_ONLY LDAP user: the whole representation back.
        u, _ = http("GET", f"{base}/{uid}", token=token)
        u["requiredActions"] = list(required)
        http("PUT", f"{base}/{uid}", u, token=token)
    return uid


def authorize_url(client=CLIENT, **extra):
    q = {"client_id": client, "response_type": "code", "scope": "openid",
         "redirect_uri": REDIRECT, "state": secrets.token_hex(8)}
    q.update(extra)
    return f"{KC}/realms/{REALM}/protocol/openid-connect/auth?" + urllib.parse.urlencode(q)


def log_lines():
    # One stream, in the container's order: slicing by an earlier count
    # (mark) needs stdout and stderr interleaved, not concatenated.
    out = subprocess.run(["docker", "logs", CONTAINER], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    return out.stdout.splitlines()


def not_an_error_page(page, what):
    text = page.content()
    check("We are sorry" not in text and "Invalid username or password" not in text
          and page.locator("#kc-error-message").count() == 0, what + ": no error page")


def passkey_page(page, what):
    page.wait_for_load_state("domcontentloaded")
    not_an_error_page(page, what)
    check(page.locator("#authenticateWebAuthnButton").count() == 1, what + ": the passkey sign-in (WebAuthn authenticate) page")


def code_of(url):
    return urllib.parse.parse_qs(urllib.parse.urlparse(url).query).get("code", [None])[0]


def id_token_of(code, client=CLIENT):
    tok, _ = http("POST", f"{KC}/realms/{REALM}/protocol/openid-connect/token", {
        "grant_type": "authorization_code", "client_id": client, "code": code, "redirect_uri": REDIRECT}, form=True)
    payload = tok["id_token"].split(".")[1]
    payload += "=" * (-len(payload) % 4)
    return json.loads(base64.urlsafe_b64decode(payload))


def amr_of(code):
    return id_token_of(code).get("amr", [])


def fresh_sign_in_page(page, what):
    """The re-authentication the Hub's popup asks for (prompt=login, max_age=0) on the fresh client."""
    page.goto(authorize_url(FRESH_CLIENT, prompt="login", max_age="0"))
    passkey_page(page, what)


def main():
    from playwright.sync_api import sync_playwright

    password = secrets.token_urlsafe(18)
    token = admin_token()
    directory(token, {"alice": password})
    uid = create_person(token, password)

    server = HTTPServer(("127.0.0.1", 18081), Callback)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    with sync_playwright() as p:
        browser = p.chromium.launch()
        ctx = browser.new_context()
        page = ctx.new_page()
        page.on("dialog", lambda d: d.accept("smoke key"))
        cdp = ctx.new_cdp_session(page)
        cdp.send("WebAuthn.enable", {"enableUI": False})
        auth_id = cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
            "protocol": "ctap2", "transport": "internal", "hasResidentKey": True,
            "hasUserVerification": True, "isUserVerified": True, "automaticPresenceSimulation": True}})["authenticatorId"]
        events = {"added": 0, "asserted": 0}
        cdp.on("WebAuthn.credentialAdded", lambda e: events.__setitem__("added", events["added"] + 1))
        cdp.on("WebAuthn.credentialAsserted", lambda e: events.__setitem__("asserted", events["asserted"] + 1))
        # Contract §8.1 "Let through": the page's form posts to the required action
        # (execution=portcullis-let-through), a navigation of its own.
        navs = []
        page.on("request", lambda r: navs.append(r.url) if r.is_navigation_request() else None)

        def let_through_posts(since):
            return [u for u in navs[since:] if "/login-actions/required-action?" in u and "execution=portcullis-let-through" in u]

        # ── Password on ──
        write_config(["passkey_device", "passkey_synced", "password", "security_key", "yubikey_cert"], True)
        page.goto(authorize_url())
        passkey_page(page, "password on, cold sign-in")
        check(page.locator("#try-another-way").count() == 1, "password on: \"Try another way\" is offered")
        page.locator("#try-another-way").click()
        page.wait_for_load_state("domcontentloaded")
        page.get_by_text("Password", exact=True).first.click()
        page.wait_for_load_state("domcontentloaded")
        check(page.locator("#password").count() == 1, "password on: the password choice reaches the password form")
        page.fill("#username", "alice")
        page.fill("#password", password)
        page.locator("#kc-login").click()
        page.wait_for_load_state("domcontentloaded")
        check(page.locator("#registerWebAuthn").count() == 1, "password on: the passkey registration follows the password sign-in")
        mark_navs = len(navs)
        page.locator("#registerWebAuthn").click()
        page.wait_for_url("http://localhost:18081/**", timeout=30000)
        check(events["added"] == 1, "password on: a passkey was registered (virtual authenticator)")
        check(len(let_through_posts(mark_navs)) == 1,
              f"password on: one Let through page after the passkey registration, continued by its script ({len(let_through_posts(mark_navs))})")
        check(code_of(landed[-1]) is not None, "password on: signed in (authorization code)")
        # That LOGIN is sent after the required action, in the registration's
        # request with its own event builder: portcullis' required action put
        # the sign-in's history details back on it (History.reapply).
        first = [e.get("details", {}) for e in login_events(admin_token(), uid)]
        want = {"pc_kind": "sign_in", "pc_methods": "password", "pc_session": "password"}
        got = {k: first[0].get(k) for k in want} if len(first) == 1 else None
        check(got == want and bool(first[0].get("pc_ua")),
              f"password on: the LOGIN after the passkey registration carries the history details {want} and pc_ua"
              + ("" if got == want else f" (got {first})"))

        fresh = browser.new_context()
        fpage = fresh.new_page()
        fpage.goto(authorize_url(pc_method="password"))
        fpage.wait_for_load_state("domcontentloaded")
        not_an_error_page(fpage, "pc_method=password")
        check(fpage.locator("#password").count() == 1 and fpage.locator("#authenticateWebAuthnButton").count() == 0,
              "pc_method=password: the password form at once")
        fresh.close()

        # The popup's fresh sign-in with a password (contract §8.1 portcullis-fresh):
        # this authentication's password gives pc_fresh=password; the SSO
        # session reused without a sign-in gives none.
        fresh_sign_in_page(page, "fresh sign-in, password on")
        page.locator("#try-another-way").click()
        page.wait_for_load_state("domcontentloaded")
        page.get_by_text("Password", exact=True).first.click()
        page.wait_for_load_state("domcontentloaded")
        check(page.locator("#password").count() == 1, "fresh sign-in: the password form")
        user = page.locator("#username")
        if user.count() == 1 and user.is_editable():
            user.fill("alice")
        page.fill("#password", password)
        before = len(landed)
        page.locator("#kc-login").click()
        page.wait_for_url("http://localhost:18081/**", timeout=30000)
        code = code_of(landed[-1]) if len(landed) > before else None
        check(code is not None, "fresh sign-in: signed in with the password (authorization code)")
        if code:
            claims = id_token_of(code, FRESH_CLIENT)
            check(claims.get("pc_fresh") == "password", f"fresh sign-in with a password: pc_fresh=password (got {claims.get('pc_fresh')!r})")
        before = len(landed)
        mark_navs = len(navs)
        page.goto(authorize_url(FRESH_CLIENT))
        page.wait_for_url("http://localhost:18081/**", timeout=30000)
        code = code_of(landed[-1]) if len(landed) > before else None
        check(code is not None, "SSO reuse on the fresh client: a code without a sign-in")
        check(not let_through_posts(mark_navs) and not any("/login-actions/" in u for u in navs[mark_navs:]),
              "SSO reuse: no Let through page (straight to the client)")
        if code:
            claims = id_token_of(code, FRESH_CLIENT)
            check("pc_fresh" not in claims, f"SSO reuse: no pc_fresh (got {claims.get('pc_fresh')!r})")

        # ── Password off ──
        write_config(["passkey_device", "passkey_synced", "security_key", "yubikey_cert"], False)
        ctx.clear_cookies()
        mark = len(log_lines())
        page.goto(authorize_url())
        passkey_page(page, "password off, cold sign-in")
        check(page.locator("#try-another-way").count() == 0, "password off: no other way offered")
        check(page.locator("#password").count() == 0, "password off: no password field")
        page.locator("#authenticateWebAuthnButton").click()
        page.wait_for_url("http://localhost:18081/**", timeout=30000)
        check(events["asserted"] == 1, "password off: a real discoverable assertion (virtual authenticator)")
        code = code_of(landed[-1])
        check(code is not None, "password off: signed in with the passkey")
        if code:
            amr = amr_of(code)
            check("spk" in amr, f"password off: the ID token's amr has spk (portcullis-passkey + the synced kind's portcullis-method): {amr}")
        ran = [l for l in log_lines()[mark:] if "invoke authenticator.authenticate: portcullis-password-form" in l]
        check(not ran, "password off: the password form was never invoked")
        check(any("invoke authenticator.authenticate: portcullis-passkey" in l for l in log_lines()[mark:]),
              "password off: portcullis-passkey was invoked")
        browser.close()

    cdp_note = "virtual authenticator " + auth_id
    print(f"{len(failures)} failure(s); {cdp_note}")
    sys.exit(1 if failures else 0)


# ── x509 kinds ──

ALL_METHODS = ["browser_cert", "passkey_device", "passkey_synced", "security_key", "yubikey_cert"]
UA = "portcullis-smoke/x509 (kinds)"


class Crl(BaseHTTPRequestHandler):
    """Vault's CRL paths for the two test CAs (the full CRL also as the delta)."""

    files = {}

    def do_GET(self):
        body = self.files.get(self.path)
        if body is None:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/pkix-crl")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def leaf_header(path):
    """Traefik's client-cert-pem form, as Keycloak's traefik lookup reads it: the DER in base64, no PEM lines."""
    with open(path) as f:
        return "".join(l.strip() for l in f if l.strip() and not l.startswith("-----"))


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


LET_THROUGH_FORM = re.compile(r'<form id="portcullis-let-through-form" action="([^"]+)" method="post">')


def let_through_action(html):
    """The "Let through" page's form action (portcullis-let-through.ftl), HTML-unescaped, or None for any other page."""
    m = LET_THROUGH_FORM.search(html)
    return html_lib.unescape(m.group(1)) if m else None


def cert_sign_in(header, let_through=None):
    """A cold sign-in presenting one leaf: the authorization code, or None when it lands on a page.
    The "Let through" page (contract §8.1) is posted as its script would; each one shown is
    appended to let_through (its form action)."""
    # Keycloak's cookies are Secure; browsers send them to http://localhost, urllib only when told
    # (the Let through page's post needs the authentication session cookie).
    jar = CookieJar(DefaultCookiePolicy(secure_protocols=("https", "wss", "http")))
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), NoRedirect)
    url = authorize_url()
    data = None
    for _ in range(10):
        req = urllib.request.Request(url, data=data, headers={"X-Forwarded-Tls-Client-Cert": header, "User-Agent": UA})
        data = None
        try:
            with opener.open(req) as r:
                action = let_through_action(r.read().decode("utf-8", "replace"))
                if action is None:
                    return None  # a page (the passkey sign-in): not signed in
                if let_through is not None:
                    let_through.append(action)
                url = urllib.parse.urljoin(url, action)
                data = b""
                continue
        except urllib.error.HTTPError as e:
            if e.code not in (301, 302, 303, 307):
                return None
            url = urllib.parse.urljoin(url, e.headers["Location"])
        if url.startswith("http://localhost:18081/"):
            return code_of(url)
    return None


def login_events(token, uid):
    events, _ = http("GET", f"{KC}/admin/realms/{REALM}/events?type=LOGIN&user={uid}&max=50", token=token)
    return events or []


def x509_config(methods):
    """signin-keycloak.json with these methods; a pause so a bind mount's cached attributes (Docker Desktop) catch up."""
    write_config(methods, False, {})
    time.sleep(2)


def x509_main():
    pki = os.environ["SMOKE_PKI"]
    for ca in ("int", "file"):
        with open(os.path.join(pki, ca, "crl.der"), "rb") as f:
            der = f.read()
        Crl.files[f"/v1/pki_{ca}/crl"] = der
        Crl.files[f"/v1/pki_{ca}/crl/delta"] = der
    crl = HTTPServer(("0.0.0.0", 8200), Crl)
    threading.Thread(target=crl.serve_forever, daemon=True).start()

    token = admin_token()
    directory(token, {"alice": None})
    uid = create_person(token, None, required=())
    yubikey = leaf_header(os.path.join(pki, "leaves", "yubikey.pem"))
    browser = leaf_header(os.path.join(pki, "leaves", "browser.pem"))

    x509_config(ALL_METHODS)
    shown = []
    code = cert_sign_in(yubikey, shown)
    check(code is not None, "x509 kinds: the YubiKey leaf signs in")
    # Contract §8.1 "Let through": one page after the interactive sign-in, posted to the required action.
    check(len(shown) == 1 and "/login-actions/required-action?" in shown[0] and "execution=portcullis-let-through" in shown[0],
          f"x509 kinds: one Let through page, its form posting to the required action: {[u.split('?')[0] for u in shown]}")
    if code:
        amr = amr_of(code)
        check("mtls" in amr and "file" not in amr, f"x509 kinds: the YubiKey leaf's amr has mtls, never file: {amr}")
    code = cert_sign_in(browser)
    check(code is not None, "x509 kinds: the browser leaf signs in (browser_cert on)")
    if code:
        amr = amr_of(code)
        check("file" in amr and "mtls" not in amr, f"x509 kinds: the browser leaf's amr has file, never mtls: {amr}")

    token = admin_token()
    details = [e.get("details", {}) for e in login_events(token, uid)]
    for m in ("yubikey_cert", "browser_cert"):
        hit = [d for d in details if d.get("pc_methods") == m]
        check(bool(hit), f"x509 kinds: a LOGIN event with pc_methods={m}" + ("" if hit else f" (got {details})"))
        if hit:
            d = hit[0]
            want = {"pc_kind": "sign_in", "pc_session": m, "pc_ua": UA}
            got = {k: d.get(k) for k in want}
            check(got == want, f"x509 kinds: its history details {want}" + ("" if got == want else f" (got {got})"))

    x509_config([m for m in ALL_METHODS if m != "browser_cert"])
    check(cert_sign_in(browser) is None, "x509 kinds: with browser_cert off the browser leaf doesn't sign in")
    check(cert_sign_in(yubikey) is not None, "x509 kinds: with browser_cert off the YubiKey leaf still signs in")
    x509_config([m for m in ALL_METHODS if m != "yubikey_cert"])
    check(cert_sign_in(yubikey) is None, "x509 kinds: with yubikey_cert off the YubiKey leaf doesn't sign in (never as file)")
    code = cert_sign_in(browser)
    check(code is not None and "mtls" not in amr_of(code), "x509 kinds: with yubikey_cert off the browser leaf still signs in, without mtls")

    # D30: each CA's CRL lists one revoked leaf of its kind (Keycloak's own CRL check, abort if not updated).
    x509_config(ALL_METHODS)
    mark = len(log_lines())
    for kind, amr, other in (("yubikey", "mtls", "file"), ("browser", "file", "mtls")):
        gone = leaf_header(os.path.join(pki, "leaves", f"{kind}-revoked.pem"))
        check(cert_sign_in(gone) is None, f"x509 kinds: the revoked {kind} leaf doesn't sign in")
        code = cert_sign_in(yubikey if kind == "yubikey" else browser)
        got = amr_of(code) if code else None
        check(got is not None and amr in got and other not in got,
              f"x509 kinds: the {kind} leaf that isn't revoked still signs in as {amr}: {got}")
    # Refused by the revocation check itself (Keycloak's X.509 code steps aside without a LOGIN_ERROR).
    why = [l for l in log_lines()[mark:] if "Certificate has been revoked" in l]
    check(len(why) == 2, f"x509 kinds: Keycloak refused both revoked leaves as revoked ({len(why)} log lines)")

    bad = [l for l in log_lines() if "portcullis" in l.lower() and re.search(r"\bERROR\b|Exception", l)]
    check(not bad, "x509 kinds: no error naming portcullis in Keycloak's log" + ("".join("\n    " + l for l in bad[:10])))
    print(f"{len(failures)} failure(s)")
    sys.exit(1 if failures else 0)


# ── Impersonation ──

IMP_REASON = "smoke reason 7f3a"  # must never reach a token, an event or Keycloak's log


def rfc3339(t):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def claims_of(jwt):
    payload = jwt.split(".")[1]
    payload += "=" * (-len(payload) % 4)
    return json.loads(base64.urlsafe_b64decode(payload))


def token_response(code, client=CLIENT):
    """The raw token answer (the whole JSON response)."""
    tok, _ = http("POST", f"{KC}/realms/{REALM}/protocol/openid-connect/token", {
        "grant_type": "authorization_code", "client_id": client, "code": code, "redirect_uri": REDIRECT}, form=True)
    return tok


def tokens_of(code, client=CLIENT):
    """ID and access token claims."""
    tok = token_response(code, client)
    return claims_of(tok["id_token"]), claims_of(tok["access_token"])


def write_impersonation(pending, sessions, notices=None):
    doc = {"version": 1, "allowed": True, "written": rfc3339(time.time()),
           "clients": ["portcullis-forward-auth", CLIENT], "pending": pending, "sessions": sessions, "notices": notices or {}}
    path = os.path.join(HUB_DATA, "impersonation.json")
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(doc, f)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)
    time.sleep(2)  # a bind mount's cached attributes (Docker Desktop)


def records(imp_id, sid, created, life=1800):
    p = {"id": imp_id, "admin": "root", "admin_sid": sid, "target": "alice", "reason": IMP_REASON,
         "fresh": "security_key", "fresh_at": rfc3339(created - 5), "created": rfc3339(created), "until": rfc3339(created + life)}
    s = {"id": imp_id, "admin": "root", "target": "alice", "reason": IMP_REASON,
         "started": rfc3339(created), "until": rfc3339(created + life), "ended": None}
    return p, s


def open_start(page, url):
    """The browser opens a start URL: the start's own answer (status, Location, body), redirects not followed into."""
    final = page.goto(url)
    req = final.request
    while req.redirected_from is not None:
        req = req.redirected_from
    first = req.response()
    body = first.text() if first.status != 302 else ""
    return first.status, first.headers.get("location", ""), body


NOTICE_REASON = "<b>notice</b> reason 3c9e"  # escaped on the page; never in Keycloak's log
NOTICE = "portcullis-impersonation-notice"


def notice_record(started, minutes, reason=NOTICE_REASON, apps=None):
    return {"id": secrets.token_hex(16), "admin": "root", "started": rfc3339(started), "ended": rfc3339(started + minutes * 60),
            "reason": reason, "apps": apps if apps is not None else
            [{"name": "Gitea", "own_session": False}, {"name": "Nextcloud", "own_session": True}]}


def notice_line(rec, minutes):
    """ImpersonationNotice.line, contract §8.1 "The notice"."""
    tm = time.strptime(rec["started"], "%Y-%m-%dT%H:%M:%SZ")
    apps = rec["apps"]
    out = (f"{rec['admin']} signed in as you on {tm.tm_mday} {time.strftime('%b %Y %H:%M', tm)} UTC for {minutes} min: "
           f"{rec['reason']}. Apps opened: " + (", ".join(a["name"] for a in apps) + "." if apps else "none."))
    for a in apps:
        if a["own_session"]:
            out += f" {a['name']} keeps its own session and may have stayed signed in longer."
    return out


def require_notice(base, uid):
    u, _ = http("GET", f"{base}/users/{uid}", token=admin_token())
    u["requiredActions"] = [NOTICE]
    http("PUT", f"{base}/users/{uid}", u, token=admin_token())


def required_actions(base, uid):
    u, _ = http("GET", f"{base}/users/{uid}", token=admin_token())
    return u.get("requiredActions") or []


def password_sign_in(pg, username, password):
    pg.goto(authorize_url(pc_method="password"))
    pg.wait_for_load_state("domcontentloaded")
    pg.fill("#username", username)
    pg.fill("#password", password)
    pg.locator("#kc-login").click()


def latest_login(token, uid, since_ms):
    hits = [e for e in login_events(token, uid) if e.get("time", 0) >= since_ms]
    return max(hits, key=lambda e: e["time"]).get("details", {}) if hits else None


def notice_phase(p, base, root, root_password, alice):
    """D45 / F12: the person's notice at their own next sign-in; never in an impersonated session."""
    alice_password = DIRECTORY["alice"][1]  # her LDAP password (directory())
    first = notice_record(int(time.time()) - 3600, 26)
    notices = {"alice": [first]}

    # In an impersonated session the action is ignored: root's browser signs in as alice without the notice, and it stays.
    b = p.chromium.launch()
    pg = b.new_context().new_page()
    password_sign_in(pg, "root", root_password)
    pg.wait_for_url("http://localhost:18081/**", timeout=30000)
    mine, _ = http("GET", f"{base}/users/{root}/sessions", token=admin_token())
    imp_id = secrets.token_hex(16)
    pn, sn = records(imp_id, newest_session(mine), int(time.time()))
    write_impersonation([pn], [sn], notices)
    require_notice(base, alice)
    status, _, _ = open_start(pg, f"{KC}/realms/{REALM}/portcullis-impersonate/start?id={imp_id}")
    check(status == 302, f"notice: an impersonation started (got {status})")
    before = len(landed)
    pg.goto(authorize_url())
    pg.wait_for_load_state("domcontentloaded")
    check(len(landed) > before and pg.locator("#portcullis-impersonation-notice").count() == 0,
          "notice: an impersonated session signs in without the notice")
    check(required_actions(base, alice) == [NOTICE], f"notice: the action is kept for alice ({required_actions(base, alice)})")
    b.close()
    write_impersonation([], [dict(sn, ended=rfc3339(time.time()))], notices)

    def own_sign_in(what):
        b = p.chromium.launch()
        pg = b.new_context().new_page()
        mark = int(time.time() * 1000) - 1000
        before = len(landed)
        password_sign_in(pg, "alice", alice_password)
        try:
            pg.wait_for_selector("#portcullis-impersonation-notice", timeout=15000)
        except Exception:
            pass
        return b, pg, mark, before

    def after_login(what, mark):
        d = latest_login(admin_token(), alice, mark)
        got = {k: (d or {}).get(k) for k in ("pc_kind", "pc_methods")}
        check(got == {"pc_kind": "sign_in", "pc_methods": "password"},
              f"notice: {what}: the LOGIN keeps its history details (F12) (got {d})")

    # alice's own sign-in: the line, escaped; Continue reaches the client.
    b, pg, mark, before = own_sign_in("first")
    lines = pg.locator(".portcullis-notice-line").all_inner_texts()
    want = notice_line(first, 26)
    check([l.strip() for l in lines] == [want], f"notice: alice's sign-in shows the line {want!r} (got {lines})")
    html = pg.content()
    check("&lt;b&gt;notice&lt;/b&gt;" in html and "<b>notice</b>" not in html, "notice: the reason is escaped")
    pg.locator("#portcullis-notice-continue").click()
    pg.wait_for_url("http://localhost:18081/**", timeout=30000)
    check(len(landed) > before and code_of(landed[-1]) is not None, "notice: Continue reaches the client")
    check(required_actions(base, alice) == [], f"notice: Continue completes the action ({required_actions(base, alice)})")
    after_login("Continue", mark)
    b.close()

    # Seen: the action added again → it completes silently, no page.
    require_notice(base, alice)
    b, pg, mark, before = own_sign_in("seen")
    pg.wait_for_url("http://localhost:18081/**", timeout=30000)
    check(len(landed) > before and pg.locator("#portcullis-impersonation-notice").count() == 0,
          "notice: a second sign-in shows no notice")
    check(required_actions(base, alice) == [], "notice: the silent completion removes the action")
    after_login("silent", mark)
    b.close()

    # An unreadable file: the generic text, Continue completes (the seen time unchanged).
    require_notice(base, alice)
    path = os.path.join(HUB_DATA, "impersonation.json")
    with open(path + ".tmp", "w") as f:
        f.write("{")
    os.chmod(path + ".tmp", 0o644)
    os.replace(path + ".tmp", path)
    time.sleep(2)
    b, pg, mark, before = own_sign_in("generic")
    text = pg.locator("#portcullis-impersonation-notice").inner_text() if pg.locator("#portcullis-impersonation-notice").count() else ""
    check("An administrator signed in as you. Your Sign-in page's history has the details." in text,
          f"notice: an unreadable file shows the generic text (got {text!r})")
    pg.locator("#portcullis-notice-continue").click()
    pg.wait_for_url("http://localhost:18081/**", timeout=30000)
    check(len(landed) > before, "notice: Continue past the generic text reaches the client")
    after_login("generic", mark)
    b.close()

    # A later notice: only the new line (the first stays seen).
    second = notice_record(int(time.time()) - 600, 5, reason="checking the backup", apps=[])
    write_impersonation([], [], {"alice": [first, second]})
    require_notice(base, alice)
    b, pg, mark, before = own_sign_in("later")
    lines = [l.strip() for l in pg.locator(".portcullis-notice-line").all_inner_texts()]
    check(lines == [notice_line(second, 5)], f"notice: only the unseen notice is shown (got {lines})")
    pg.locator("#portcullis-notice-continue").click()
    pg.wait_for_url("http://localhost:18081/**", timeout=30000)
    check(len(landed) > before, "notice: Continue reaches the client")
    b.close()


def newest_session(sessions):
    """The id of the user's newest session ("none" without one): root keeps the earlier browsers' sessions,
    and Keycloak lists a user's sessions in no fixed order."""
    if not sessions:
        return "none"
    return max(sessions, key=lambda x: (x.get("start", 0), x.get("lastAccess", 0)))["id"]


def impersonation_main():
    from playwright.sync_api import sync_playwright

    token = admin_token()
    base = f"{KC}/admin/realms/{REALM}"
    _, headers = http("POST", f"{base}/groups", {"name": "lldap_admin"}, token=token)
    gid = headers["Location"].rsplit("/", 1)[1]
    password = secrets.token_urlsafe(18)
    directory(token, {"root": password, "alice": None})
    root = create_person(token, password, required=(), username="root")
    http("PUT", f"{base}/users/{root}/groups/{gid}", token=token)
    alice = create_person(token, None, required=())
    write_config(["passkey_device", "passkey_synced", "password", "security_key", "yubikey_cert"], False)
    time.sleep(2)

    server = HTTPServer(("127.0.0.1", 18081), Callback)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    imp_id = secrets.token_hex(16)
    start = f"{KC}/realms/{REALM}/portcullis-impersonate/start?id={imp_id}"

    with sync_playwright() as p:
        browser = p.chromium.launch()
        ctx = browser.new_context()
        page = ctx.new_page()

        # root signs in with the password.
        page.goto(authorize_url(pc_method="password"))
        page.wait_for_load_state("domcontentloaded")
        check(page.locator("#password").count() == 1, "impersonation: root gets the password form")
        page.fill("#username", "root")
        page.fill("#password", password)
        page.locator("#kc-login").click()
        page.wait_for_url("http://localhost:18081/**", timeout=30000)
        code = code_of(landed[-1])
        check(code is not None, "impersonation: root signed in")
        root_amr = tokens_of(code)[0].get("amr", []) if code else []
        sessions, _ = http("GET", f"{base}/users/{root}/sessions", token=admin_token())
        check(len(sessions or []) == 1, f"impersonation: root has one session ({len(sessions or [])})")
        sid = newest_session(sessions)

        now = int(time.time())
        p1, s1 = records(imp_id, sid, now)
        write_impersonation([p1], [s1])

        # Create the introspection client and add audience mapper before impersonation
        # so the token will include smoke-introspect in its audience
        client_id, client_secret = introspector(admin_token())
        smoke_clients, _ = http("GET", f"{KC}/admin/realms/{REALM}/clients?clientId={CLIENT}", token=admin_token())
        smoke_client_uuid = smoke_clients[0]["id"]
        http("POST", f"{KC}/admin/realms/{REALM}/clients/{smoke_client_uuid}/protocol-mappers/models", {
            "name": "introspect-audience", "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper",
            "config": {"included.client.audience": client_id, "access.token.claim": "true", "id.token.claim": "false"}}, token=admin_token())

        status, location, _ = open_start(page, start)
        want = f"{KC}/oauth2/start?rd=" + urllib.parse.quote(os.environ.get("PORTCULLIS_PORTAL_URL", "http://localhost:18081/portal/"), safe="")
        check(status == 302 and location == want, f"impersonation: start answers 302 to oauth2/start (got {status} {location!r})")

        before = len(landed)
        page.goto(authorize_url())
        page.wait_for_url("http://localhost:18081/**", timeout=30000)
        code = code_of(landed[-1]) if len(landed) > before else None
        check(code is not None, "impersonation: the authorize after the start signs in without a form")
        if code:
            tok_resp = token_response(code)
            idt, access = claims_of(tok_resp["id_token"]), claims_of(tok_resp["access_token"])
            access_token = tok_resp["access_token"]
            for name, c in (("ID token", idt), ("access token", access)):
                check(c.get("preferred_username") == "alice", f"impersonation: {name} preferred_username alice (got {c.get('preferred_username')!r})")
                check(c.get("act") == {"sub": "root"}, f"impersonation: {name} act.sub root (got {c.get('act')!r})")
                check((c.get("pc_imp") or {}).get("id") == imp_id and isinstance((c.get("pc_imp") or {}).get("until"), int),
                      f"impersonation: {name} pc_imp {{id, until}} (got {c.get('pc_imp')!r})")
                check(IMP_REASON not in json.dumps(c), f"impersonation: {name} has no reason")
            amr = idt.get("amr", [])
            check(set(amr) == set(root_amr) | {"hwk"}, f"impersonation: amr = root's {root_amr} + hwk (got {amr})")

            # Introspection of the impersonated access token (client and mapper created before the start)
            intro_resp, _ = http("POST", f"{KC}/realms/{REALM}/protocol/openid-connect/token/introspect", {
                "token": access_token, "client_id": client_id, "client_secret": client_secret}, form=True)
            check(intro_resp.get("active") is True, f"introspection: active is True (got {intro_resp.get('active')!r})")
            check(intro_resp.get("act") == {"sub": "root"}, f"introspection: act == {{'sub': 'root'}} (got {intro_resp.get('act')!r})")
            check(intro_resp.get("pc_imp", {}).get("id") == imp_id, f"introspection: pc_imp.id == imp_id (got {intro_resp.get('pc_imp', {}).get('id')!r})")
            check(isinstance(intro_resp.get("pc_imp", {}).get("until"), int), f"introspection: pc_imp.until is int (got {intro_resp.get('pc_imp', {}).get('until')!r})")
            exp = intro_resp.get("exp")
            pc_imp_until = intro_resp.get("pc_imp", {}).get("until")
            check(exp is not None and pc_imp_until is not None and exp <= pc_imp_until,
                  f"introspection: exp <= pc_imp.until (exp {exp}, until {pc_imp_until})")
            check(exp is not None and exp <= now + 1800, f"introspection: exp <= created + 1800 (exp {exp}, created {now})")
            check(IMP_REASON not in json.dumps(intro_resp), "introspection: IMP_REASON not in the JSON")
        sessions, _ = http("GET", f"{base}/users/{root}/sessions", token=admin_token())
        check(not sessions, f"impersonation: root's session is gone ({sessions})")

        status, _, text = open_start(page, start)
        check(status == 403, f"impersonation: a second start is refused (got {status})")
        check("sign-in-as link can" in text, "impersonation: the refusal page (portcullis-impersonating.ftl)")

        # A start bound to root's old session, opened in the impersonated browser: refused, with the banner.
        id2 = secrets.token_hex(16)
        p2, s2 = records(id2, sid, int(time.time()))
        write_impersonation([p1, p2], [s1, s2])
        status, _, text = open_start(page, f"{KC}/realms/{REALM}/portcullis-impersonate/start?id={id2}")
        check(status == 403 and "You are signed in as alice (by root)" in text and "impersonation/stop" in text,
              f"impersonation: a start from the impersonated browser is refused with the banner and Stop (got {status})")

        # The guard (D42): in the impersonated browser, only the file's clients and the SSO cookie alone.
        for url, what in ((authorize_url(FRESH_CLIENT), "a client not in the file's clients"),
                          (authorize_url(pc_method="security_key"), "pc_method"),
                          (authorize_url(prompt="login"), "prompt=login"),
                          (authorize_url(max_age="0"), "max_age=0"),
                          (authorize_url(acr_values="2"), "acr_values")):
            before = len(landed)
            resp = page.goto(url)
            page.wait_for_load_state("domcontentloaded")
            text = page.content()
            check(len(landed) == before and "Not while you are signed in as alice" in text
                  and "You are signed in as alice (by root)" in text and resp is not None and resp.status == 403,
                  f"impersonation guard: {what} refused with the banner, nothing issued (got {resp.status if resp else None})")
        before = len(landed)
        page.goto(authorize_url())
        page.wait_for_url("http://localhost:18081/**", timeout=30000)
        check(len(landed) > before and code_of(landed[-1]) is not None, "impersonation guard: the listed client still signs in")

        # Ended (the record gone from the file, as after Stop): the next authorize logs the session out at once and
        # starts again without it — the normal sign-in page, never the ended page, nothing issued as alice.
        write_impersonation([], [])
        before = len(landed)
        page.goto(authorize_url())
        page.wait_for_load_state("domcontentloaded")
        text = page.content()
        check(len(landed) == before and "has ended" not in text
              and (page.locator("#username").count() == 1 or page.locator("#authenticateWebAuthnButton").count() == 1),
              "impersonation guard: after the end the next authorize shows the sign-in page (not the ended page), nothing issued")
        alive, _ = http("GET", f"{base}/users/{alice}/sessions", token=admin_token())
        check(not alive, f"impersonation guard: the ended session is logged out ({alive})")
        # The administrator signs in again in that browser: as root, never as alice.
        page.goto(authorize_url(pc_method="password"))
        page.wait_for_load_state("domcontentloaded")
        before = len(landed)
        if page.locator("#password").count() == 1:
            page.fill("#username", "root")
            page.fill("#password", password)
            page.locator("#kc-login").click()
            page.wait_for_url("http://localhost:18081/**", timeout=30000)
        again = tokens_of(code_of(landed[-1]))[0] if len(landed) > before and code_of(landed[-1]) else {}
        check(again.get("preferred_username") == "root" and "act" not in again and "pc_imp" not in again,
              f"impersonation guard: signing in again after the end gives root's own session (got {again.get('preferred_username')!r})")
        browser.close()

        # The expiry task (every 15 s): ended in the file, then an unreadable file (fail closed).
        for how in ("ended", "dropped", "restart"):
            known, _ = http("GET", f"{base}/users/{root}/sessions", token=admin_token())
            known = {x["id"] for x in known or []}
            b = p.chromium.launch()
            c = b.new_context()
            pg = c.new_page()
            pg.goto(authorize_url(pc_method="password"))
            pg.wait_for_load_state("domcontentloaded")
            pg.fill("#username", "root")
            pg.fill("#password", password)
            pg.locator("#kc-login").click()
            pg.wait_for_url("http://localhost:18081/**", timeout=30000)
            mine, _ = http("GET", f"{base}/users/{root}/sessions", token=admin_token())
            # This browser's session: the one that wasn't there before (Keycloak's start times are whole
            # seconds, so the previous browser's may tie with it).
            sid_n = newest_session([x for x in mine or [] if x["id"] not in known])
            id_n = secrets.token_hex(16)
            created_n = int(time.time())
            # 150 s: shorter than the 300 s access-token lifespan, so the clamp to until shows.
            pn, sn = records(id_n, sid_n, created_n, life=150)
            write_impersonation([pn], [sn])
            status, _, _ = open_start(pg, f"{KC}/realms/{REALM}/portcullis-impersonate/start?id={id_n}")
            why = [l for l in log_lines() if f"impersonation {id_n} refused" in l][-1:] if status != 302 else []
            check(status == 302, f"impersonation expiry ({how}): started (got {status}{' ' + why[0] if why else ''})")
            # M6 / M3: an app holding alice's tokens (with a refresh token).
            before = len(landed)
            pg.goto(authorize_url())
            pg.wait_for_url("http://localhost:18081/**", timeout=30000)
            refresh = None
            if len(landed) > before and code_of(landed[-1]):
                tok, _ = http("POST", f"{KC}/realms/{REALM}/protocol/openid-connect/token", {
                    "grant_type": "authorization_code", "client_id": CLIENT, "code": code_of(landed[-1]),
                    "redirect_uri": REDIRECT}, form=True)
                refresh = tok.get("refresh_token")
                idt, access = claims_of(tok["id_token"]), claims_of(tok["access_token"])
                check(access.get("exp") == created_n + 150 and idt.get("exp") == created_n + 150,
                      f"impersonation expiry ({how}): access and ID tokens' exp clamped to until "
                      f"({access.get('exp')}, {idt.get('exp')}, until {created_n + 150})")
            check(refresh is not None, f"impersonation expiry ({how}): the app holds a refresh token")
            if refresh:
                tok, _ = http("POST", f"{KC}/realms/{REALM}/protocol/openid-connect/token", {
                    "grant_type": "refresh_token", "client_id": CLIENT, "refresh_token": refresh}, form=True)
                check(claims_of(tok["access_token"]).get("exp", 0) <= created_n + 150,
                      f"impersonation expiry ({how}): a refresh while live never outlives until")
            alive, _ = http("GET", f"{base}/users/{alice}/sessions", token=admin_token())
            check(len(alive or []) == 1, f"impersonation expiry ({how}): alice's impersonated session exists ({alive})")
            time.sleep(16)  # at least one run of the task with the good file: it stays
            alive, _ = http("GET", f"{base}/users/{alice}/sessions", token=admin_token())
            check(len(alive or []) == 1, f"impersonation expiry ({how}): a live session is left alone ({alive})")
            if how == "ended":
                sn = dict(sn, ended=rfc3339(time.time()))
                write_impersonation([], [sn])
            elif how == "dropped":
                # The record gone from a readable file: only PORTCULLIS_IMPERSONATED still names alice.
                write_impersonation([], [])
            else:
                # Keycloak restarted while the file is unreadable: nothing in memory, the table still names alice.
                subprocess.run(["docker", "stop", CONTAINER], check=True, stdout=subprocess.DEVNULL)
                path = os.path.join(HUB_DATA, "impersonation.json")
                with open(path + ".tmp", "w") as f:
                    f.write("{")
                os.chmod(path + ".tmp", 0o644)
                os.replace(path + ".tmp", path)
                subprocess.run(["docker", "start", CONTAINER], check=True, stdout=subprocess.DEVNULL)
                for _ in range(90):
                    try:
                        http("GET", f"{KC}/realms/{REALM}/.well-known/openid-configuration")
                        break
                    except Exception:
                        time.sleep(2)
            gone_after = None
            t0 = time.time()
            while time.time() - t0 < 60:
                alive, _ = http("GET", f"{base}/users/{alice}/sessions", token=admin_token())
                if not alive:
                    gone_after = time.time() - t0
                    break
                time.sleep(2)
            check(gone_after is not None, f"impersonation expiry ({how}): alice's session logged out by the task"
                  + (f" after {gone_after:.0f} s" if gone_after is not None else " (still there after 60 s)"))
            if refresh:
                try:
                    http("POST", f"{KC}/realms/{REALM}/protocol/openid-connect/token", {
                        "grant_type": "refresh_token", "client_id": CLIENT, "refresh_token": refresh}, form=True)
                    check(False, f"impersonation expiry ({how}): the refresh after the logout is refused (it succeeded)")
                except urllib.error.HTTPError as e:
                    err = json.loads(e.read() or b"{}").get("error")
                    check(e.code == 400 and err == "invalid_grant",
                          f"impersonation expiry ({how}): the refresh after the logout gets invalid_grant (got {e.code} {err})")
            b.close()

        notice_phase(p, base, root, password, alice)

    # Keycloak's own impersonation is off (core's --features-disabled=impersonation).
    try:
        http("POST", f"{base}/users/{alice}/impersonation", {}, token=admin_token())
        check(False, "impersonation: the stock impersonation endpoint is refused (it answered 2xx)")
    except urllib.error.HTTPError as e:
        check(e.code >= 400, f"impersonation: the stock impersonation endpoint is refused ({e.code})")

    # M4: the realm's enabled required actions are exactly the smoke realm's (nothing a trigger could add after the flow).
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "src", "test", "resources", "smoke-realm.json")) as f:
        want = sorted(a["alias"] for a in json.load(f).get("requiredActions", []) if a.get("enabled"))
    actions, _ = http("GET", f"{base}/authentication/required-actions", token=admin_token())
    got = sorted(a["alias"] for a in actions or [] if a.get("enabled"))
    check(got == want, f"impersonation: the enabled required actions are exactly {want} (got {got})")

    token = admin_token()
    events, _ = http("GET", f"{base}/events?type=IMPERSONATE&user={alice}&max=10", token=token)
    events = events or []
    hit = [e for e in events if (e.get("details") or {}).get("pc_imp") == imp_id]
    check(len(hit) == 1 and hit[0]["details"].get("pc_act") == "root",
          f"impersonation: one IMPERSONATE event with pc_imp and pc_act root (got {events})")
    check(IMP_REASON not in json.dumps(events), "impersonation: no reason in the events")
    logins = [e.get("details", {}) for e in login_events(token, alice)]
    check(any(d.get("pc_act") == "root" for d in logins), f"impersonation: the LOGIN as alice has pc_act root (got {logins})")

    lines = log_lines()
    # The expiry phase writes an unreadable file on purpose: its one ERROR (no file values) is expected.
    bad = [l for l in lines if "portcullis" in l.lower() and re.search(r"\bERROR\b|Exception", l)
           and "/hub-data/impersonation.json refused (" not in l]
    check(any("/hub-data/impersonation.json refused (" in l for l in lines), "impersonation: the unreadable file is logged")
    check(not [l for l in lines if "backchannel logout of an impersonated session failed" in l],
          "impersonation: the expiry's backchannel logout worked (no fallback removal)")
    check(not bad, "impersonation: no error naming portcullis in Keycloak's log" + "".join("\n    " + l for l in bad[:10]))
    check(not [l for l in lines if IMP_REASON in l], "impersonation: the reason is never in Keycloak's log")
    check(not [l for l in lines if NOTICE_REASON in l or "notice</b>" in l], "notice: the notice's reason is never in Keycloak's log")
    print(f"{len(failures)} failure(s)")
    sys.exit(1 if failures else 0)


# ── Authenticator codes ──

TOTP_METHODS = ["passkey_device", "passkey_synced", "password", "security_key", "totp", "yubikey_cert"]
PASSWORD_AND_CODE = {"op": "all", "items": ["password", "totp"]}


def totp_config(add_stronger, smoke_template=None):
    """signin-keycloak.json with password and totp on; smoke on smoke_template (None: unlisted)."""
    doc = {"version": 1, "methods": sorted(TOTP_METHODS), "add_stronger": add_stronger,
           "templates": {} if smoke_template is None else {"code": smoke_template},
           "clients": {} if smoke_template is None else {CLIENT: {"template": "code", "name": "Smoke"}},
           "authenticators": {}, "mds": {"serial": 1, "next_update": "2026-12-01T00:00:00Z"}, "app_hosts": []}
    path = os.path.join(HUB_DATA, "signin-keycloak.json")
    with open(path + ".tmp", "w") as f:
        json.dump(doc, f)
    os.chmod(path + ".tmp", 0o644)
    os.replace(path + ".tmp", path)
    time.sleep(2)


def fresh_code(otp, used):
    """A code of a 30 s step no earlier code used, with at least 3 s of it left."""
    while True:
        now = time.time()
        step = int(now // 30)
        if step not in used and now - step * 30 < 27:
            used.add(step)
            return otp.at(now)
        time.sleep(1)


def landed_since(before):
    return landed[-1] if len(landed) > before else None


def events_of(token, uid, kind, since_ms):
    got, _ = http("GET", f"{KC}/admin/realms/{REALM}/events?type={kind}&user={uid}&max=50", token=token)
    return [e for e in got or [] if e.get("time", 0) >= since_ms]


def manual_key(page, what):
    """The setup page's manual key (masked in the Actions log at once, never printed); "" when not shown."""
    page.locator("#mode-manual").click()
    page.wait_for_load_state("domcontentloaded")
    shown = page.locator("#kc-totp-secret-key")
    key = shown.inner_text().replace(" ", "").strip() if shown.count() == 1 else ""
    if key and os.environ.get("GITHUB_ACTIONS") == "true":
        print(f"::add-mask::{key}", flush=True)
    check(len(key) >= 32, what + ": the manual key is shown (its length only)")
    return key


def try_another_way(page):
    """Keycloak's "Try another way" page: the link when shown, else the same POST (tryAnotherWay=on) by hand."""
    link = page.locator("#try-another-way")
    with page.expect_navigation(timeout=30000):
        if link.count() == 1:
            link.click()
        else:
            page.evaluate("""() => { const src = document.querySelector('form[action*="login-actions"]');
                const f = document.createElement('form'); f.method = 'post'; f.action = src.action;
                const i = document.createElement('input'); i.type = 'hidden'; i.name = 'tryAnotherWay'; i.value = 'on';
                f.appendChild(i); document.body.appendChild(f); f.submit(); }""")
    page.wait_for_load_state("domcontentloaded")
    return page.locator("body").inner_text()


def credentials_of(token, uid):
    creds, _ = http("GET", f"{KC}/admin/realms/{REALM}/users/{uid}/credentials", token=token)
    return [c for c in creds or [] if c.get("type") == "otp"]


def totp_main():
    """`signin.py totp`: the smoke step "authenticator codes" (contract §8.1 "Authenticator-app codes").

    The CONFIGURE_TOTP override refuses a password-only session (add_stronger
    off) before any secret exists; with add_stronger on, kc_action=CONFIGURE_TOTP
    on the smoke person shows Keycloak's page, the manual key (masked in the
    Actions log, never printed, no screenshot) gives pyotp's code, the
    credential is stored and UPDATE_CREDENTIAL carries credential_user_label /
    credential_id; pc_method=totp on the SSO session shows only the code form
    and signs in with amr pwd + otp; a forced re-authentication
    (delete_credential, prompt=login) never offers the code (a code is never
    the only proof); a template all[password, totp] asks for the code after
    the password (LOGIN pc_methods password,totp); the same code again is
    refused (Keycloak's single-use store); the key is never in Keycloak's log.
    """
    import pyotp
    from playwright.sync_api import sync_playwright

    password = secrets.token_urlsafe(18)
    token = admin_token()
    directory(token, {"carol": password})
    uid = create_person(token, password, required=(), username="carol")
    server = HTTPServer(("127.0.0.1", 18081), Callback)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    used = set()
    keys = []

    with sync_playwright() as p:
        browser = p.chromium.launch()
        ctx = browser.new_context()
        page = ctx.new_page()

        # A password-only session can't add a code while add_stronger is off: refused before the QR.
        totp_config(False)
        before = len(landed)
        password_sign_in(page, "carol", password)
        page.wait_for_url("http://localhost:18081/**", timeout=30000)
        check(landed_since(before) is not None, "totp: carol signs in with a password")
        page.goto(authorize_url(kc_action="CONFIGURE_TOTP"))
        page.wait_for_load_state("domcontentloaded")
        check(page.locator("#portcullis-totp-refused").count() == 1, "totp_cap_refused: the override's refusal page")
        check(page.locator("#totpSecret").count() == 0 and page.locator("#kc-totp-secret-qr-code").count() == 0,
              "totp_cap_refused: no QR code, no secret on the page")
        check(not credentials_of(admin_token(), uid), "totp_cap_refused: nothing stored")

        # add_stronger on: the stock page, the manual key, the first code.
        totp_config(True)
        page.goto(authorize_url(kc_action="CONFIGURE_TOTP"))
        page.wait_for_load_state("domcontentloaded")
        check(page.locator("#kc-totp-secret-qr-code").count() == 1, "totp_signin: Keycloak's QR code page")
        key = manual_key(page, "totp_signin")
        keys.append(key)
        otp = pyotp.TOTP(key)
        enrolled = int(time.time() * 1000) - 1000
        page.fill("#totp", fresh_code(otp, used))
        page.fill("#userLabel", "Smoke phone")
        before = len(landed)
        page.locator("#saveTOTPBtn").click()
        page.wait_for_url("http://localhost:18081/**", timeout=30000)
        back = landed_since(before) or ""
        check("kc_action_status=success" in back, "totp_signin: the action succeeded (kc_action_status=success)")
        creds = credentials_of(admin_token(), uid)
        check(len(creds) == 1 and creds[0].get("userLabel") == "Smoke phone", "totp_signin: one otp credential, labelled")
        cred_id = creds[0]["id"] if creds else ""
        updates, _ = http("GET", f"{KC}/admin/realms/{REALM}/events?type=UPDATE_CREDENTIAL&user={uid}&max=10", token=admin_token())
        details = [e.get("details", {}) for e in updates or []]
        want = {"credential_type": "otp", "credential_user_label": "Smoke phone", "credential_id": cred_id}
        login = latest_login(admin_token(), uid, enrolled) or {}
        # L3 / contract: Keycloak sends the LOGIN after the action from the same builder: it carries them too.
        check(login.get("credential_user_label") == "Smoke phone",
              "totp_signin: the LOGIN after the action carries the credential's details too (documented; readers use UPDATE_CREDENTIAL)")
        check(any(all(d.get(k) == v for k, v in want.items()) for d in details),
              f"totp_signin: UPDATE_CREDENTIAL carries {want}" + ("" if any(all(d.get(k) == v for k, v in want.items()) for d in details)
                                                                    else f" (got {details})"))

        # totp_cold_choices: a cold sign-in (nobody known yet) never lists the code under "Try another way",
        # with or without pc_method=totp (group-gate's step-up): it would only step aside.
        for extra in ({}, {"pc_method": "totp"}):
            cold = browser.new_context()
            cpg = cold.new_page()
            cpg.goto(authorize_url(**extra))
            cpg.wait_for_load_state("domcontentloaded")
            listed = try_another_way(cpg)
            check("Password" in listed and "Authenticator" not in listed,
                  f"totp_cold_choices: a cold \"Try another way\" lists the password, never the code {extra or ''}"
                  + ("" if "Password" in listed and "Authenticator" not in listed
                     else " (listed: " + " | ".join(l.strip() for l in listed.splitlines() if l.strip())[:400] + ")"))
            cold.close()

        # totp_replace: kc_action=CONFIGURE_TOTP:<id> replaces that app (Keycloak keeps the part after the first colon).
        since = int(time.time() * 1000) - 1000
        page.goto(authorize_url(kc_action=f"CONFIGURE_TOTP:{cred_id}"))
        page.wait_for_load_state("domcontentloaded")
        check(page.locator("#kc-totp-secret-qr-code").count() == 1, "totp_replace: Keycloak's QR code page")
        key = manual_key(page, "totp_replace")
        keys.append(key)
        otp = pyotp.TOTP(key)
        page.fill("#totp", fresh_code(otp, used))
        page.fill("#userLabel", "Smoke phone 2")
        before = len(landed)
        page.locator("#saveTOTPBtn").click()
        page.wait_for_url("http://localhost:18081/**", timeout=30000)
        check("kc_action_status=success" in (landed_since(before) or ""), "totp_replace: the action succeeded")
        creds = credentials_of(admin_token(), uid)
        new_id = creds[0]["id"] if len(creds) == 1 else ""
        check(len(creds) == 1 and new_id != cred_id and creds[0].get("userLabel") == "Smoke phone 2",
              f"totp_replace: exactly one otp credential, the new one ({len(creds)})")
        details = [e.get("details", {}) for e in events_of(admin_token(), uid, "UPDATE_CREDENTIAL", since)]
        check(any(d.get("pc_replaced") == "Smoke phone" and d.get("credential_id") == new_id
                  and d.get("credential_user_label") == "Smoke phone 2" for d in details),
              "totp_replace: UPDATE_CREDENTIAL with pc_replaced = the old label and the new credential_id")
        cred_id = new_id
        page.goto(authorize_url(kc_action=f"CONFIGURE_TOTP:{secrets.token_hex(4)}-0000-4000-8000-{secrets.token_hex(6)}"))
        page.wait_for_load_state("domcontentloaded")
        check(page.locator("#portcullis-totp-refused").count() == 1 and page.locator("#totpSecret").count() == 0,
              "totp_replace: an id that isn't theirs is refused before any QR code")
        check([c["id"] for c in credentials_of(admin_token(), uid)] == [cred_id], "totp_replace: the unknown id changed nothing")

        # pc_method=totp on the SSO session: only the code form, then amr pwd + otp.
        page.goto(authorize_url(pc_method="totp"))
        page.wait_for_load_state("domcontentloaded")
        not_an_error_page(page, "totp_pc_method_only_code")
        check(page.locator("#otp").count() == 1 and page.locator("#password").count() == 0
              and page.locator("#authenticateWebAuthnButton").count() == 0 and page.locator("#try-another-way").count() == 0,
              "totp_pc_method_only_code: only the code form")
        page.fill("#otp", fresh_code(otp, used))
        before = len(landed)
        page.locator("#kc-login").click()
        page.wait_for_url("http://localhost:18081/**", timeout=30000)
        code = code_of(landed_since(before) or "")
        amr = amr_of(code) if code else []
        check("pwd" in amr and "otp" in amr, f"totp_pc_method_only_code: the step-up's amr has pwd and otp: {amr}")

        # totp_fresh_code_alone: the fresh client opened with pc_method=totp but without prompt=login on the
        # live SSO session: either a forced primary, or no pc_fresh (a code alone never mints a fresh proof).
        before = len(landed)
        page.goto(authorize_url(FRESH_CLIENT, pc_method="totp"))
        page.wait_for_load_state("domcontentloaded")
        forced = page.locator("#password").count() == 1
        if forced:
            # A forced primary: complete it too, so the flow ends either way.
            user = page.locator("#username")
            if user.count() == 1 and user.is_editable():
                user.fill("carol")
            page.fill("#password", password)
            page.locator("#kc-login").click()
            page.wait_for_load_state("domcontentloaded")
        # The SSO session already holds a code from the step-up above, so the cookie may sign in without
        # asking again; when the code form shows, type it. Either way the flow must complete without pc_fresh.
        if page.locator("#otp").count() == 1:
            page.fill("#otp", fresh_code(otp, used))
            with page.expect_navigation(url="http://localhost:18081/**", timeout=30000):
                page.locator("#kc-login").click()
        code = code_of(landed_since(before) or "")
        check(code is not None, "totp_fresh_code_alone: the sign-in completes (an authorization code from smoke-fresh)")
        claims = id_token_of(code, FRESH_CLIENT) if code else None
        check(claims is not None and claims.get("sub") is not None, "totp_fresh_code_alone: smoke-fresh returns an ID token")
        if forced:
            check(claims is not None and claims.get("pc_fresh") == "totp",
                  f"totp_fresh_code_alone: a forced primary then the code gives pc_fresh=totp (got {(claims or {}).get('pc_fresh')!r})")
        else:
            check(claims is not None and "pc_fresh" not in claims,
                  f"totp_fresh_code_alone: a code alone gives no pc_fresh (got {(claims or {}).get('pc_fresh')!r})")

        # The fresh auth the Hub's popup asks for under a {totp} fresh set (prompt=login, max_age=0,
        # pc_method=totp): the password first, then the code; pc_fresh=totp, amr pwd + otp.
        page.goto(authorize_url(FRESH_CLIENT, prompt="login", max_age="0", pc_method="totp"))
        page.wait_for_load_state("domcontentloaded")
        not_an_error_page(page, "totp_fresh")
        first = page.locator("#password").count() == 1 and page.locator("#otp").count() == 0
        check(first, "totp_fresh: the password first (a code is never the only proof)")
        if first:
            user = page.locator("#username")
            if user.count() == 1 and user.is_editable():
                user.fill("carol")
            page.fill("#password", password)
            page.locator("#kc-login").click()
            page.wait_for_load_state("domcontentloaded")
        check(page.locator("#otp").count() == 1, "totp_fresh: then the code")
        before = len(landed)
        if page.locator("#otp").count() == 1:
            page.fill("#otp", fresh_code(otp, used))
            page.locator("#kc-login").click()
            # Through the "Let through" page (contract §8.1), which continues on its own.
            page.wait_for_url("http://localhost:18081/**", timeout=30000)
        code = code_of(landed_since(before) or "")
        claims = id_token_of(code, FRESH_CLIENT) if code else {}
        check(first and claims.get("pc_fresh") == "totp", f"totp_fresh: pc_fresh=totp (got {claims.get('pc_fresh')!r})")
        # smoke-fresh has no amr mapper (like the Hub's client): the session's amr through smoke.
        before = len(landed)
        page.goto(authorize_url())
        page.wait_for_url("http://localhost:18081/**", timeout=30000)
        code = code_of(landed_since(before) or "")
        amr = amr_of(code) if code else []
        check("pwd" in amr and "otp" in amr, f"totp_fresh: the session's amr has pwd and otp: {amr}")

        # totp_reauth: a forced re-authentication (delete_credential's, prompt=login) never takes a code alone,
        # even when it asks for the code (pc_method=totp): the password first. Without the
        # "never the only proof" check this shows the code form at once (checked with it patched out).
        time.sleep(2)  # the LOGIN above is older than since
        since = int(time.time() * 1000)
        before = len(landed)
        page.goto(authorize_url(prompt="login", pc_method="totp", kc_action=f"delete_credential:{cred_id}"))
        page.wait_for_load_state("domcontentloaded")
        check(page.locator("#otp").count() == 0 and page.locator("#password").count() == 1,
              "totp_reauth: the password first, never the code form (pc_method=totp asked)")
        other = page.get_by_text("Try Another Way", exact=False)
        if other.count() >= 1:
            other.first.click()
            page.wait_for_load_state("domcontentloaded")
        check("Authenticator" not in page.locator("body").inner_text(), "totp_reauth: \"Try another way\" never offers the code")
        check(landed_since(before) is None, "totp_reauth: nothing completed without the password")
        tok = admin_token()
        sent = [e["type"] for k in ("LOGIN", "UPDATE_CREDENTIAL", "REMOVE_CREDENTIAL") for e in events_of(tok, uid, k, since)]
        check(not sent, f"totp_reauth: no LOGIN / credential event since ({sent})")
        check([c["id"] for c in credentials_of(tok, uid)] == [cred_id], "totp_reauth: nothing removed")
        ctx.close()

        # all[password, totp]: the password, then the code (portcullis-template's step).
        totp_config(False, PASSWORD_AND_CODE)
        two = browser.new_context()
        pg = two.new_page()
        password_sign_in(pg, "carol", password)
        pg.wait_for_load_state("domcontentloaded")
        check(pg.locator("#otp").count() == 1, "totp_signin: the template asks for the code after the password")
        # After the password, "Try another way" may list the code (the only way left).
        listed = try_another_way(pg)
        check("Authenticator app" in listed, "totp_choices_after_password: \"Try another way\" lists the code after the password")
        if pg.locator("#otp").count() == 0:
            with pg.expect_navigation(timeout=30000):
                pg.get_by_text("Authenticator app", exact=False).first.click()
            pg.wait_for_load_state("domcontentloaded")
        check(pg.locator("#otp").count() == 1, "totp_choices_after_password: choosing it shows the code form")
        last = fresh_code(otp, used)
        pg.fill("#otp", last)
        before = len(landed)
        since = int(time.time() * 1000) - 1000
        pg.locator("#kc-login").click()
        pg.wait_for_url("http://localhost:18081/**", timeout=30000)
        code = code_of(landed_since(before) or "")
        amr = amr_of(code) if code else []
        check("pwd" in amr and "otp" in amr, f"totp_signin: password then code, amr has pwd and otp: {amr}")
        d = latest_login(admin_token(), uid, since) or {}
        check(d.get("pc_methods") == "password,totp", f"totp_signin: the LOGIN's pc_methods is password,totp (got {d.get('pc_methods')!r})")
        two.close()

        # The same code again, still within its window: refused.
        three = browser.new_context()
        pg = three.new_page()
        password_sign_in(pg, "carol", password)
        pg.wait_for_load_state("domcontentloaded")
        pg.fill("#otp", last)
        before = len(landed)
        since = int(time.time() * 1000) - 1000
        pg.locator("#kc-login").click()
        pg.wait_for_load_state("domcontentloaded")
        time.sleep(1)
        check(landed_since(before) is None and pg.locator("#otp").count() == 1, "totp_replay_refused: the same code is refused")
        errors = [e for e in events_of(admin_token(), uid, "LOGIN_ERROR", since)
                  if e.get("error") == "invalid_user_credentials" and e.get("details", {}).get("pc_method") == "totp"]
        check(bool(errors), "totp_replay_refused: a LOGIN_ERROR invalid_user_credentials with pc_method=totp")
        # The positive control: the next code in the same form signs in (the refusal was the single-use store).
        pg.fill("#otp", fresh_code(otp, used))
        pg.locator("#kc-login").click()
        pg.wait_for_url("http://localhost:18081/**", timeout=30000)
        check(landed_since(before) is not None, "totp_replay_refused: a new code then signs in")
        three.close()
        browser.close()

    lines = log_lines()
    check(len(keys) == 2 and all(keys) and not [l for l in lines for k in keys if k in l or k.lower() in l],
          "totp: the keys are never in Keycloak's log")
    check(not [l for l in lines if "otpauth:" in l], "totp: no otpauth: URI in Keycloak's log")
    bad = [l for l in lines if "portcullis" in l.lower() and re.search(r"\bERROR\b|Exception", l)]
    check(not bad, "totp: no error naming portcullis in Keycloak's log" + "".join("\n    " + l for l in bad[:10]))
    print(f"{len(failures)} failure(s)")
    sys.exit(1 if failures else 0)


# ── the user directory unavailable (contract §8.1) ──

LDAP_BASE = "dc=smoke,dc=test"


def glauth_config(people):
    """glauth's config: the bind account svc and people {name: (uidnumber, password)}; passwords as sha256 only."""
    def entry(name, uid, pw, group, search):
        h = hashlib.sha256(pw.encode()).hexdigest()
        caps = '\n  [[users.capabilities]]\n    action = "search"\n    object = "*"' if search else ""
        return (f'[[users]]\n  name = "{name}"\n  uidnumber = {uid}\n  primarygroup = {group}\n'
                f'  mail = "{name}@smoke.test"\n  givenname = "{name.title()}"\n  sn = "Smoke"\n  passsha256 = "{h}"{caps}\n')
    out = ('[ldap]\n  enabled = true\n  listen = "0.0.0.0:3890"\n[ldaps]\n  enabled = false\n'
           f'[backend]\n  datastore = "config"\n  baseDN = "{LDAP_BASE}"\n  nameformat = "cn"\n  groupformat = "ou"\n')
    out += entry("svc", 5001, people["svc"][1], 5501, True)
    for name, (uid, pw) in people.items():
        if name != "svc":
            out += entry(name, uid, pw, 5502, False)
    out += '[[groups]]\n  name = "svcaccts"\n  gidnumber = 5501\n[[groups]]\n  name = "people"\n  gidnumber = 5502\n'
    path = os.path.join(os.environ["SMOKE_LDAP_DIR"], "config.cfg")
    with open(path + ".tmp", "w") as f:
        f.write(out)
    os.chmod(path + ".tmp", 0o644)
    os.replace(path + ".tmp", path)


def ldap(action):
    """The LDAP server up (a fresh container on the config) or down (removed: connections reset, the name gone)."""
    name = os.environ["SMOKE_LDAP_CONTAINER"]
    subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    if action == "up":
        # Reached as core reaches LLDAP: ldap://lldap:3890 (the network alias;
        # the LDAP reply watch makes plain sockets to that endpoint only).
        subprocess.run(["docker", "run", "-d", "--name", name, "--network", os.environ["SMOKE_NET"], "--network-alias", "lldap",
                        "-v", os.environ["SMOKE_LDAP_DIR"] + ":/config:ro", "--entrypoint", "/app/glauth",
                        os.environ["GLAUTH_IMAGE"], "-c", "/config/config.cfg"], check=True, capture_output=True)
        for _ in range(60):
            logs = subprocess.run(["docker", "logs", name], capture_output=True, text=True)
            if "LDAP server listening" in logs.stdout + logs.stderr:
                return
            time.sleep(1)
        raise AssertionError("glauth didn't start: " + (logs.stdout + logs.stderr)[-800:])


def ldap_federation(token, bind_pw):
    """The realm's federation lldap (smoke-realm.json: like core's — NO_CACHE,
    READ_ONLY, removeInvalidUsers, 5 s timeouts — imported switched off, so
    the realm has its directory from the start and nobody is looked up in
    it before glauth runs): svc's password and switched on."""
    comps, _ = http("GET", f"{KC}/admin/realms/{REALM}/components?" + urllib.parse.urlencode(
        {"type": "org.keycloak.storage.UserStorageProvider", "name": "lldap"}), token=token)
    assert len(comps or []) == 1, f"the smoke realm has no single federation lldap: {comps}"
    comp = comps[0]
    comp["config"]["bindCredential"] = [bind_pw]
    comp["config"]["enabled"] = ["true"]
    http("PUT", f"{KC}/admin/realms/{REALM}/components/{comp['id']}", comp, token=token)


def raw(method, url, data):
    """A form request whose error answers are read too: (status, headers, JSON or None)."""
    req = urllib.request.Request(url, data=urllib.parse.urlencode(data).encode(), method=method,
                                 headers={"Content-Type": "application/x-www-form-urlencoded"})
    try:
        with urllib.request.urlopen(req) as r:
            b = r.read()
            return r.status, r.headers, (json.loads(b) if b else None)
    except urllib.error.HTTPError as e:
        b = e.read()
        try:
            j = json.loads(b) if b else None
        except ValueError:
            j = None
        return e.code, e.headers, j


def refresh(rt):
    return raw("POST", f"{KC}/realms/{REALM}/protocol/openid-connect/token",
               {"grant_type": "refresh_token", "client_id": CLIENT, "refresh_token": rt})


def outage_main():
    """`signin.py outage`: the smoke step "the user directory unavailable"
    (contract §8.1). An LDAP federation like core's (glauth), people alice
    and bob signed in with their LDAP passwords in four browser contexts,
    then the LDAP server removed:
      - a token refresh answers 503 temporarily_unavailable (Retry-After),
        never invalid_grant; nothing is issued;
      - an SSO authorize answers the 503 page and keeps KEYCLOAK_IDENTITY;
      - Keycloak's own revocation still works during it (the revocation
        endpoint on one session's refresh token: 200, the token refused
        afterwards) and so does a logout (id_token_hint: that session's SSO
        gone afterwards);
      - bob is deleted from the directory meanwhile.
    With LDAP back: alice's kept SSO cookie signs in without a password,
    her other refresh token works, bob is refused (invalid_grant, the sign-in
    page) and his Keycloak copy is gone. The log has the two portcullis
    WARN lines and no error naming portcullis.
    """
    from playwright.sync_api import sync_playwright

    write_config(["password", "passkey_synced", "passkey_device", "security_key"], False, templates={})
    time.sleep(2)
    token = admin_token()
    people = directory(token, {"alice": None, "bob": None})
    server = HTTPServer(("127.0.0.1", 18081), Callback)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def sign_in(ctx, who):
        pg = ctx.new_page()
        before = len(landed)
        password_sign_in(pg, who, people[who][1])
        pg.wait_for_url("http://localhost:18081/**", timeout=30000)
        url = landed_since(before)
        check(url is not None, f"outage: {who} signs in with the LDAP password")
        return pg, token_response(code_of(url))

    def sso(pg):
        """An authorize with the browser's cookies: (landed on the client, the response status)."""
        before = len(landed)
        resp = pg.goto(authorize_url())
        try:
            pg.wait_for_url("http://localhost:18081/**", timeout=10000)
        except Exception:  # noqa: BLE001 — stayed on a Keycloak page
            pass
        sso.retry_after = resp.headers.get("retry-after") if resp else None
        return landed_since(before) is not None, (resp.status if resp else None)

    with sync_playwright() as p:
        browser = p.chromium.launch()
        ctx_a, ctx_r, ctx_l, ctx_b = (browser.new_context() for _ in range(4))
        page_a, _ = sign_in(ctx_a, "alice")
        _, tok_r = sign_in(ctx_r, "alice")
        page_l, tok_l = sign_in(ctx_l, "alice")
        page_b, tok_b = sign_in(ctx_b, "bob")
        before = len(landed)
        page_a.goto(authorize_url())
        page_a.wait_for_url("http://localhost:18081/**", timeout=30000)
        check(landed_since(before) is not None, "outage: before it, SSO signs in")
        tok_a2 = token_response(code_of(landed_since(before)))

        mark = len(log_lines())
        ldap("down")
        st, hdr, body = refresh(tok_a2["refresh_token"])
        check(st == 503 and (body or {}).get("error") == "temporarily_unavailable" and hdr.get("Retry-After"),
              f"outage: a refresh answers 503 temporarily_unavailable with Retry-After (got {st} {body})")
        check("invalid_grant" not in json.dumps(body or {}), "outage: the refresh answer never says invalid_grant")
        landed_ok, status = sso(page_a)
        page_text = page_a.content()
        check(not landed_ok and status == 503 and "temporarily unavailable" in page_text,
              f"outage: an SSO authorize answers the 503 page (status {status})")
        # Task 33b final review M3: the page carries Retry-After (the value
        # CookieAuthenticator sets: DirectoryOutage.RETRY_AFTER).
        check(sso.retry_after == "30", f"outage: the 503 page carries Retry-After: 30 (got {sso.retry_after!r})")
        check(any(c["name"] == "KEYCLOAK_IDENTITY" for c in ctx_a.cookies()), "outage: the SSO cookie is kept")
        st, _, body = refresh(tok_b["refresh_token"])
        check(st == 503, f"outage: bob's refresh is 503 too (got {st})")
        # Keycloak's own revocation and logout work during it, while this
        # provider takes those sessions' refreshes (its supports is true).
        for name, t in (("the revoked session", tok_r), ("the logged-out session", tok_l)):
            st, _, _ = refresh(t["refresh_token"])
            check(st == 503, f"outage: {name}'s refresh is taken by portcullis-directory-outage (got {st})")
        st, _, _ = raw("POST", f"{KC}/realms/{REALM}/protocol/openid-connect/revoke",
                       {"client_id": CLIENT, "token": tok_r["refresh_token"], "token_type_hint": "refresh_token"})
        check(st == 200, f"outage: the revocation endpoint revokes a refresh token (got {st})")
        resp = page_l.goto(f"{KC}/realms/{REALM}/protocol/openid-connect/logout?"
                           + urllib.parse.urlencode({"client_id": CLIENT, "id_token_hint": tok_l["id_token"]}))
        check(resp is not None and resp.status < 400, f"outage: a logout answers (got {resp.status if resp else None})")
        # The logout's SSO cookie is expired, not kept (its session is being
        # logged out: DirectoryOutage.session; HA final review).
        check(not any(c["name"] == "KEYCLOAK_IDENTITY" and c["value"] for c in ctx_l.cookies()),
              "outage: the logout expires its SSO cookie")
        # bob is deleted from the directory while it is down; every person's
        # password, his included, is checked against the log below.
        passwords = [v[1] for v in people.values()]
        del people["bob"]
        glauth_config(people)
        ldap("up")
        # Keycloak answers again once it reaches the new server (the JVM
        # caches the name's failed lookup for a few seconds): alice's
        # refresh, retried until then, is the first thing that works.
        for _ in range(60):
            st, _, body = refresh(tok_a2["refresh_token"])
            if st != 503:
                break
            time.sleep(1)
        check(st == 200 and (body or {}).get("access_token"), f"outage: after it, alice's refresh works (got {st})")
        landed_ok, status = sso(page_a)
        check(landed_ok, f"outage: after it, the kept SSO cookie signs in without a password (status {status})")
        st, _, body = refresh(tok_r["refresh_token"])
        check(st == 400 and (body or {}).get("error") == "invalid_grant", f"outage: the token revoked during it stays revoked (got {st} {body})")
        landed_ok, status = sso(page_l)
        check(not landed_ok, "outage: the session logged out during it stays logged out (the sign-in page)")
        st, _, body = refresh(tok_b["refresh_token"])
        check(st == 400 and (body or {}).get("error") == "invalid_grant", f"outage: bob, deleted meanwhile, is refused at refresh (got {st} {body})")
        landed_ok, status = sso(page_b)
        check(not landed_ok, "outage: bob's SSO is refused (the sign-in page)")
        check(not any(c["name"] == "KEYCLOAK_IDENTITY" and c["value"] for c in ctx_b.cookies()),
              "outage: bob's SSO cookie expired, as stock")
        users, _ = http("GET", f"{KC}/admin/realms/{REALM}/users?username=bob&exact=true", token=admin_token())
        check(users == [], f"outage: bob's Keycloak copy is removed ({len(users or [])} left)")
        browser.close()

    lines = log_lines()[mark:]
    check(any("portcullis: SSO answered 503" in l for l in lines), "outage: the log names the SSO 503")
    check(any("portcullis: token refresh answered 503" in l for l in lines), "outage: the log names the refresh 503")
    pw_leak = [l for l in lines for pw in passwords if pw in l]
    check(len(passwords) == 3 and not pw_leak, "outage: no password (svc's, alice's, bob's) in Keycloak's log")
    bad = [l for l in lines if "portcullis" in l.lower() and re.search(r"\bERROR\b|Exception", l)]
    check(not bad, "outage: no error naming portcullis in Keycloak's log" + "".join("\n    " + l for l in bad[:10]))
    print(f"{len(failures)} failure(s)")
    sys.exit(1 if failures else 0)


NOT_IN_DIRECTORY = "This account isn't in the directory; ask your administrator"


def directory_main():
    """`signin.py directory`: the smoke step "directory people only"
    (contract §8.1). Before the federation the admin API makes two
    Keycloak-local accounts with passwords: mallory (the directory has a
    mallory too: Keycloak finds the local one first) and stray (not in the
    directory). Then:
      - each one's password sign-in gets the error page (403, the text),
        nothing lands, and a LOGIN_ERROR not_in_directory with the username;
      - mallory's direct grant (admin-cli) answers 400 invalid_grant with the
        text, nothing issued;
      - alice (the directory's) signs in and refreshes; a confidential
        client's service account gets client-credentials tokens;
      - reset credentials (the realm allowing it for this check only) is
        refused before any account is asked for: the deny page, no username
        field;
      - the directory's accounts unlinked (Keycloak-local now): alice's
        refresh answers 400 invalid_grant with the text, her sessions end
        within 70 s (the sweep, no browser), her SSO cookie signs nobody in;
      - the log names the refusals, no password, no error naming portcullis.
    """
    from playwright.sync_api import sync_playwright

    token = admin_token()
    base = f"{KC}/admin/realms/{REALM}"
    local_pw = {"mallory": secrets.token_urlsafe(18), "stray": secrets.token_urlsafe(18)}
    local_ids = {}
    for name, pw in local_pw.items():
        _, headers = http("POST", f"{base}/users", {"username": name, "email": f"{name}@example.com", "enabled": True,
                                                    "emailVerified": True, "firstName": name.title(), "lastName": "Local"},
                          token=token)
        local_ids[name] = headers["Location"].rsplit("/", 1)[1]
        http("PUT", f"{base}/users/{local_ids[name]}/reset-password", {"type": "password", "value": pw, "temporary": False},
             token=token)
    alice_pw = secrets.token_urlsafe(18)
    people = directory(token, {"alice": alice_pw, "mallory": None})
    write_config(["password", "passkey_synced", "passkey_device", "security_key"], False, templates={})
    time.sleep(2)
    users, _ = http("GET", f"{base}/users?username=mallory&exact=true", token=token)
    check(len(users or []) == 1 and users[0]["id"] == local_ids["mallory"] and not users[0].get("federationLink"),
          "directory: Keycloak finds the local mallory first (the shadow the check is for)")
    alice = create_person(token, alice_pw, required=())
    server = HTTPServer(("127.0.0.1", 18081), Callback)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def refused_events(name, since_ms):
        evs, _ = http("GET", f"{base}/events?type=LOGIN_ERROR&max=100", token=admin_token())
        return [e for e in evs or [] if e.get("time", 0) >= since_ms and e.get("error") == "not_in_directory"
                and (e.get("details") or {}).get("username") == name]

    started = int(time.time() * 1000) - 1000
    mark = len(log_lines())
    with sync_playwright() as p:
        browser = p.chromium.launch()
        for name, pw in local_pw.items():
            pg = browser.new_context().new_page()
            before = len(landed)
            resp = []
            pg.on("response", lambda r, resp=resp: resp.append(r.status) if "login-actions/authenticate" in r.url else None)
            password_sign_in(pg, name, pw)
            pg.wait_for_load_state("domcontentloaded")
            pg.wait_for_timeout(1500)
            text = pg.inner_text("body")
            check(NOT_IN_DIRECTORY in text and landed_since(before) is None,
                  f"directory: the Keycloak-local {name} gets the error page, nothing lands")
            check(403 in resp, f"directory: the page is a 403 (got {resp})")
            check(len(refused_events(name, started)) >= 1, f"directory: a LOGIN_ERROR not_in_directory for {name}")
            pg.context.close()

        st, hdr, body = raw("POST", f"{KC}/realms/{REALM}/protocol/openid-connect/token",
                            {"grant_type": "password", "client_id": "admin-cli", "username": "mallory",
                             "password": local_pw["mallory"], "scope": "openid"})
        check(st == 400 and (body or {}).get("error") == "invalid_grant" and "access_token" not in (body or {})
              and (body or {}).get("error_description") == NOT_IN_DIRECTORY,
              f"directory: mallory's direct grant answers 400 invalid_grant with the text (got {st} {body})")
        check("no-store" in (hdr.get("Cache-Control") or ""), "directory: the direct grant answer is no-store")
        # Security review: without the password the answer never tells a
        # Keycloak-local account from a directory person or from nobody (the
        # check runs after the credential steps).
        seen = len(refused_events("mallory", started))
        answers = {}
        for who in ("mallory", "alice", "nobody-here"):
            st, _, body = raw("POST", f"{KC}/realms/{REALM}/protocol/openid-connect/token",
                              {"grant_type": "password", "client_id": "admin-cli", "username": who,
                               "password": secrets.token_urlsafe(18), "scope": "openid"})
            answers[who] = (st, body)
        check(len(set(json.dumps(a, sort_keys=True) for a in answers.values())) == 1
              and (answers["mallory"][1] or {}).get("error") == "invalid_grant"
              and (answers["mallory"][1] or {}).get("error_description") != NOT_IN_DIRECTORY,
              f"directory: a wrong password answers the same for a local account, a directory person and nobody ({answers})")
        check(len(refused_events("mallory", started)) == seen, "directory: a wrong password never reaches the check (no not_in_directory)")
        texts = {}
        for who in ("mallory", "nobody-here"):
            pg = browser.new_context().new_page()
            password_sign_in(pg, who, secrets.token_urlsafe(18))
            pg.wait_for_load_state("domcontentloaded")
            pg.wait_for_timeout(1000)
            texts[who] = "Invalid username or password" in pg.content() and NOT_IN_DIRECTORY not in pg.inner_text("body")
            pg.context.close()
        check(all(texts.values()), f"directory: a wrong password's sign-in page is Keycloak's generic one for both ({texts})")

        ctx = browser.new_context()
        pg = ctx.new_page()
        before = len(landed)
        password_sign_in(pg, "alice", alice_pw)
        pg.wait_for_url("http://localhost:18081/**", timeout=30000)
        url = landed_since(before)
        check(url is not None, "directory: alice, from the directory, signs in with her LDAP password")
        tok = token_response(code_of(url))
        st, _, body = refresh(tok["refresh_token"])
        check(st == 200 and (body or {}).get("access_token"), f"directory: alice's refresh works (got {st})")
        tok = body if st == 200 else tok

        secret = secrets.token_urlsafe(32)
        http("POST", f"{base}/clients", {"clientId": "smoke-sa", "publicClient": False, "serviceAccountsEnabled": True,
                                         "standardFlowEnabled": False, "directAccessGrantsEnabled": False, "secret": secret},
             token=admin_token())
        st, _, body = raw("POST", f"{KC}/realms/{REALM}/protocol/openid-connect/token",
                          {"grant_type": "client_credentials", "client_id": "smoke-sa", "client_secret": secret})
        check(st == 200 and (body or {}).get("access_token"),
              f"directory: a service account still gets client-credentials tokens (got {st} {(body or {}).get('error')})")

        # Reset credentials: Keycloak refuses it while the realm doesn't allow
        # it (core's realm too); allowed here, the flow's first step denies
        # everyone before any account is known.
        http("PUT", base, {"resetPasswordAllowed": True}, token=admin_token())
        rpg = browser.new_context().new_page()
        rpg.goto(f"{KC}/realms/{REALM}/login-actions/reset-credentials?client_id={CLIENT}")
        rpg.wait_for_load_state("domcontentloaded")
        check("Passwords are not reset here" in rpg.inner_text("body") and rpg.locator("input[name=username]").count() == 0,
              "directory: reset credentials denies before any account is asked for (the deny page, no username field)")
        rpg.context.close()
        http("PUT", base, {"resetPasswordAllowed": False}, token=admin_token())

        comps, _ = http("GET", f"{base}/components?type=org.keycloak.storage.UserStorageProvider&name=lldap", token=admin_token())
        http("POST", f"{base}/user-storage/{comps[0]['id']}/unlink-users", token=admin_token())
        users, _ = http("GET", f"{base}/users/{alice}", token=admin_token())
        check(not users.get("federationLink"), "directory: the directory's accounts are unlinked (Keycloak-local now)")
        st, hdr, body = refresh(tok["refresh_token"])
        check(st == 400 and (body or {}).get("error") == "invalid_grant" and (body or {}).get("error_description") == NOT_IN_DIRECTORY
              and "access_token" not in (body or {}),
              f"directory: alice's refresh answers 400 invalid_grant with the text (got {st} {body})")
        gone = False
        for _ in range(70):
            sessions, _ = http("GET", f"{base}/users/{alice}/sessions", token=admin_token())
            if not sessions:
                gone = True
                break
            time.sleep(1)
        check(gone, "directory: the sweep ends alice's sessions within 70 s (no browser involved)")
        before = len(landed)
        pg.goto(authorize_url())
        pg.wait_for_timeout(2000)
        check(landed_since(before) is None, "directory: alice's SSO cookie signs nobody in")
        browser.close()

    lines = log_lines()[mark:]
    for name in local_pw:
        check(any(f"portcullis: sign-in of {name} refused at" in l for l in lines), f"directory: the log names {name}'s refusal")
    passwords = list(local_pw.values()) + [v[1] for v in people.values()]
    check(not [l for l in lines for pw in passwords if pw in l], "directory: no password in Keycloak's log")
    bad = [l for l in lines if "portcullis" in l.lower() and re.search(r"\bERROR\b|Exception", l)]
    check(not bad, "directory: no error naming portcullis in Keycloak's log" + "".join("\n    " + l for l in bad[:10]))
    print(f"{len(failures)} failure(s)")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    if sys.argv[1:] == ["x509"]:
        x509_main()
    elif sys.argv[1:] == ["impersonation"]:
        impersonation_main()
    elif sys.argv[1:] == ["totp"]:
        totp_main()
    elif sys.argv[1:] == ["outage"]:
        outage_main()
    elif sys.argv[1:] == ["directory"]:
        directory_main()
    else:
        main()
