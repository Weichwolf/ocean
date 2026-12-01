#!/usr/bin/env python3
"""Exercise the two published applications from Chromium with native MFA."""

import base64
import hashlib
import http.server
import json
import os
import re
import secrets
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from urllib import error, parse, request

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def unpack(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def web_request(opener, url, form=None, payload=None, headers=None, method=None):
    fields = dict(headers or {})
    data = None
    if form is not None:
        fields["Content-Type"] = "application/x-www-form-urlencoded"
        data = parse.urlencode(form).encode()
    if payload is not None:
        fields["Content-Type"] = "application/json"
        data = json.dumps(payload).encode()
    req = request.Request(url, data, fields, method=method or ("PUT" if payload is not None else None))
    try:
        with opener.open(req, timeout=10) as response:
            if response.status == 204:
                return None
            return json.load(response)
    except error.HTTPError as failure:
        raise RuntimeError(f"workplace web request failed with HTTP {failure.code} at {parse.urlsplit(url).path}") from None


def otp_for(opener, config, account):
    admin, realm = config["admin"], config["tenantId"]
    token = web_request(opener, admin + "/realms/master/protocol/openid-connect/token",
                        form={"grant_type": "client_credentials", "client_id": "ocean-bootstrap",
                              "client_secret": config["bootstrapPassword"]})
    headers = {"Authorization": "Bearer " + token["access_token"]}
    users = f"{admin}/admin/realms/{realm}/users"
    query = parse.urlencode({"username": account["userPrincipalName"], "exact": "true"})
    federated, = web_request(opener, f"{users}?{query}", headers=headers)
    configured = {value.lower() for value in federated["attributes"].get("oceanDirectoryObjectId", [])}
    if federated["federationLink"] != config["directoryId"] or account["userId"] not in configured:
        raise RuntimeError("the Keycloak browser principal did not resolve to the managed Samba workforce identity")
    user = users + "/" + federated["id"]
    label = "Disposable workplace browser"
    credentials = web_request(opener, user + "/credentials", headers=headers)
    for credential in credentials:
        if credential.get("type") == "otp" and credential.get("userLabel") == label:
            web_request(opener, user + "/credentials/" + credential["id"], headers=headers, method="DELETE")
    seed = secrets.token_bytes(20)
    otp = {"type": "otp", "userLabel": label,
           "secretData": json.dumps({"value": base64.b32encode(seed).decode()}),
           "credentialData": json.dumps({"subType": "totp", "digits": 6, "period": 30,
                                         "algorithm": "HmacSHA1", "counter": 0, "secretEncoding": "BASE32"})}
    web_request(opener, user, payload={"credentials": [otp]}, headers=headers)
    return base64.b64encode(seed).decode(), federated["id"]


def authorize(application):
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    parameters = {"client_id": application["clientId"], "redirect_uri": application["callback"],
                  "scope": "openid", "response_type": "code", "nonce": secrets.token_urlsafe(24),
                  "state": secrets.token_urlsafe(24), "code_challenge_method": "S256", "code_challenge": challenge}
    endpoint = application["issuer"] + "/protocol/openid-connect/auth?" + parse.urlencode(parameters)
    return endpoint, parameters, verifier


def finish(opener, certificates, application, authorization, callback, subject):
    _, original, verifier = authorization
    if not callback.startswith(application["callback"] + "?"):
        raise RuntimeError("the browser returned an unauthorized or missing callback")
    result = parse.parse_qs(parse.urlsplit(callback).query, strict_parsing=True)
    if result.get("state") != [original["state"]] or len(result.get("code", [])) != 1:
        raise RuntimeError("the callback did not contain the expected OAuth state and one authorization code")
    protocol = application["issuer"] + "/protocol/openid-connect"
    token = web_request(opener, protocol + "/token", form={"grant_type": "authorization_code",
                        "client_id": application["clientId"], "redirect_uri": application["callback"],
                        "code": result["code"][0], "code_verifier": verifier})
    encoded_header, encoded_payload, encoded_signature = token["id_token"].split(".")
    header, claims = json.loads(unpack(encoded_header)), json.loads(unpack(encoded_payload))
    key, = [candidate for candidate in certificates if candidate["kid"] == header["kid"] and candidate["kty"] == "RSA"]
    if header["alg"] != "RS256":
        raise RuntimeError("the native browser token used an unexpected signing algorithm")
    number = lambda field: int.from_bytes(unpack(key[field]), "big")
    rsa.RSAPublicNumbers(number("e"), number("n")).public_key().verify(
        unpack(encoded_signature), f"{encoded_header}.{encoded_payload}".encode(), padding.PKCS1v15(), hashes.SHA256())
    audience = claims["aud"] if isinstance(claims["aud"], list) else [claims["aud"]]
    if (audience != [application["clientId"]] or claims["sub"] != subject or claims["iss"] != application["issuer"] or
            claims["nonce"] != original["nonce"] or claims["exp"] <= time.time() or claims["acr"] != "ocean-web" or not claims["sid"]):
        raise RuntimeError("the browser ID token does not match the exact client, tenant, MFA and directory subject")
    return claims["sid"], original["state"]


def serve(config):
    seen = {}

    class Callback(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            target = parse.urlsplit(self.path)
            arguments = parse.parse_qs(target.query)
            if target.path not in paths or len(arguments.get("state", [])) != 1 or len(arguments.get("code", [])) != 1:
                self.send_error(404)
                return
            seen[arguments["state"][0]] = "https://" + self.headers["Host"] + self.path
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(b"Workplace application callback recorded.\n")

    paths = {parse.urlsplit(app["callback"]).path for app in config["apps"]}
    port = parse.urlsplit(config["apps"][0]["callback"]).port
    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Callback)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(config["callbackCertificate"], config["callbackKey"])
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, seen


def active_session(config, browsers, application):
    allowed = {"KEYCLOAK_IDENTITY", "KEYCLOAK_IDENTITY_LEGACY", "KEYCLOAK_SESSION", "KEYCLOAK_SESSION_LEGACY"}
    cookies = [item for item in browsers["cookies"] if item["name"] in allowed and item["secure"] and
               not any(separator in item["value"] for separator in (";", "\r", "\n"))]
    if not cookies:
        raise RuntimeError("the browser did not present a reusable secure OIDC session")
    path = Path(config["sessionPath"])
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as target:
        json.dump({"application": application, "cookies": {item["name"]: item["value"] for item in cookies},
                   "ca": config["ca"]}, target)
        temporary = Path(target.name)
    os.replace(temporary, path)


def reauthorize(path):
    class NoRedirect(request.HTTPRedirectHandler):
        def redirect_request(self, *_args):
            return None

    fixture = json.loads(path.read_text())
    application = fixture["application"]
    location, query, _ = authorize(application)
    tls = request.HTTPSHandler(context=ssl.create_default_context(cafile=fixture["ca"]))
    opener = request.build_opener(request.ProxyHandler({}), tls, NoRedirect())
    cookies = "; ".join(f"{name}={value}" for name, value in fixture["cookies"].items())
    try:
        with opener.open(request.Request(location, headers={"Cookie": cookies}), timeout=8) as response:
            status, target = response.status, response.headers.get("Location", "")
    except error.HTTPError as response:
        status, target = response.code, response.headers.get("Location", "")
    if status == 302 and target.startswith(application["callback"] + "?"):
        parameters = parse.parse_qs(parse.urlsplit(target).query)
        if parameters.get("state") != [query["state"]] or not parameters.get("code"):
            raise RuntimeError("the live browser session returned a different OAuth callback")
        return {"allowed": True, "httpStatus": status}
    if status not in (200, 302, 401, 403):
        raise RuntimeError(f"the live browser check returned HTTP {status}")
    return {"allowed": False, "httpStatus": status}


def kerberos_browser(config, opener, certificates, delivered, subject):
    account = next(item for item in config["accounts"] if item["role"] == "finance")
    app = config["apps"][1]
    pending = authorize(app)
    state = pending[1]["state"]
    realm = account["userPrincipalName"].split("@", 1)[1].upper()
    principal = "finance@" + realm
    origin = parse.urlsplit(app["issuer"])
    service = f"HTTP/{origin.hostname}@{realm}"
    issuer = f"{origin.scheme}://{origin.netloc}"
    with tempfile.TemporaryDirectory(prefix="ocean-workplace-kerberos-") as name:
        profile = Path(name)
        trace = profile / "browser-kerberos.trace"
        environment = os.environ | {"HOME": name, "KRB5CCNAME": "FILE:" + str(profile / "ticket"), "LC_ALL": "C"}
        subprocess.run(["kinit", principal], input=account["password"]+"\n", text=True,
                       capture_output=True, env=environment, check=True, timeout=12)

        def tickets():
            return subprocess.check_output(["klist", "-e"], text=True, env=environment, timeout=5)

        prior = tickets()
        if f"Default principal: {principal}" not in prior or service in prior:
            raise RuntimeError("the new employee cache did not start with a clean Kerberos login")
        database = "sql:" + name
        subprocess.run(["certutil", "-N", "--empty-password", "-d", database], check=True, capture_output=True)
        subprocess.run(["certutil", "-A", "-n", "Ocean browser CA", "-i", config["browserCA"], "-t", "C,,", "-d", database],
                       check=True, capture_output=True)
        (profile / "user.js").write_text("user_pref(\"network.negotiate-auth.trusted-uris\", " + json.dumps(issuer) +
                                        ");\nuser_pref(\"network.negotiate-auth.delegation-uris\", \"\");\n"
                                        "user_pref(\"network.proxy.type\", 0);\n")
        command = ["nice", "-n", "15", "firefox-esr", "--headless", "--no-remote", "--profile", name, pending[0]]
        started = time.monotonic()
        browser_environment = environment | {"KRB5_TRACE": str(trace)}
        with subprocess.Popen(command, env=browser_environment, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as browser:
            try:
                while state not in delivered:
                    if browser.poll() is not None or time.monotonic()-started > config["kerberosLimitMilliseconds"]/1000:
                        raise RuntimeError("native Firefox did not finish the integrated Kerberos sign-in")
                    time.sleep(0.2)
            finally:
                if browser.poll() is None:
                    browser.terminate()
                    browser.wait(5)
        finish(opener, certificates, app, pending, delivered[state], subject)
        listing = tickets()
        evidence = trace.read_text(errors="replace") if trace.exists() else ""
        ticket = re.search(re.escape(service) + r"[ \t]*\r?\n[^\n]*Etype \(skey, tkt\): [^,\n]+,\s+aes(?:128|256)", listing)
        native_exchange = re.search(r"(TGS reply is for|Creating authenticator for)[^\n]*" + re.escape(service) +
                                    r"[^\n]*aes(?:128|256)", evidence)
        if not ticket and not native_exchange:
            raise RuntimeError("the native browser did not obtain an AES service ticket for the exact HTTPS issuer")
        elapsed = round((time.monotonic()-started)*1000)
        if elapsed > config["kerberosLimitMilliseconds"]:
            raise RuntimeError("the Kerberos browser flow exceeded its declared limit")
    return {"role": "finance", "mechanism": "Kerberos", "servicePrincipal": service, "tokenSignatureVerified": True,
            "elapsedMilliseconds": elapsed, "limitMilliseconds": config["kerberosLimitMilliseconds"]}


def probe(config):
    context = ssl.create_default_context(cafile=config["ca"])
    opener = request.build_opener(request.ProxyHandler({}), request.HTTPSHandler(context=context))
    apps = config["apps"]
    issuer = apps[0]["issuer"]
    certificates = web_request(opener, issuer + "/protocol/openid-connect/certs")["keys"]
    server, delivered = serve(config)
    observations = []
    finance_subject = None
    try:
        for account in config["accounts"]:
            denied = account["role"] == "support"
            seed, subject = otp_for(opener, config, account)
            if not denied:
                finance_subject = subject
            requests = [authorize(app) for app in apps]
            with tempfile.TemporaryDirectory(prefix="ocean-workplace-browser-") as home:
                fixture = {"home": home, "issuer": issuer, "issuerOrigin": issuer.split("/realms/", 1)[0],
                           "user": account["userPrincipalName"], "password": account["password"], "otpSeed": seed,
                           "addresses": [item[0] for item in requests], "redirects": [app["callback"] for app in apps],
                           "denySecond": denied, "certificates": {"Ocean browser CA": config["browserCA"]}}
                started = time.monotonic()
                execution = subprocess.run(["node", config["browser"]], input=json.dumps(fixture), text=True,
                                           capture_output=True, timeout=55)
                if execution.returncode:
                    detail = re.search(r"(?m)^Error: (Chromium [a-zA-Z -]+)$", execution.stderr)
                    message = detail[1] if detail else "Chromium did not return browser evidence"
                    raise RuntimeError(f"{account['role']} workplace MFA session failed. {message}.")
                browser = json.loads(execution.stdout)
            targets = browser["redirects"]
            if len(targets) != 2 or (targets[1] is None) != denied:
                raise RuntimeError("the native browser did not enforce the second application's group")
            sessions = set()
            for app, authorization, callback in zip(apps, requests, targets, strict=True):
                if callback is None:
                    continue
                identity, state = finish(opener, certificates, app, authorization, callback, subject)
                if state not in delivered:
                    raise RuntimeError("the native browser did not deliver the callback to the application")
                sessions.add(identity)
            elapsed = round((time.monotonic()-started)*1000)
            if len(sessions) != 1 or elapsed > config["browserLimitMilliseconds"]:
                raise RuntimeError("the application callbacks did not complete in one bounded browser SSO session")
            if config.get("activeSession"):
                component = config["activeSession"]
                if denied:
                    component = str(Path(component).with_suffix(".support.secret"))
                active_session(config | {"sessionPath": component}, browser, apps[0] if denied else apps[1])
            observations.append({"role": account["role"], "applications": 1 if denied else 2, "secondAppDenied": denied,
                                 "browser": browser["product"], "mfa": True, "roleMatchedDirectory": True,
                                 "elapsedMilliseconds": elapsed, "limitMilliseconds": config["browserLimitMilliseconds"]})
        if finance_subject is None:
            raise RuntimeError("the Kerberos browser needs the previously verified Finance identity")
        kerberos = kerberos_browser(config, opener, certificates, delivered, finance_subject)
        return {"mfa": observations, "kerberos": kerberos}
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--reauthorize":
        print(json.dumps(reauthorize(Path(sys.argv[2]))))
    else:
        print(json.dumps(probe(json.load(sys.stdin))))
