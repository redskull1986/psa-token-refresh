#!/usr/bin/env python3
"""Self-test for the automatic reauth of the HA integration "Stellantis Vehicles".

The add-on drives the integration's reconfigure flow over the Home Assistant REST
API. Only allowed when the integration is installed, enabled and loaded. The flow
calls our login service (/oauth-code), the integration exchanges the code itself.

Covered here:
  1. status: not configured / 401 / not installed / disabled / not loaded / loaded
  2. happy path: flow steps, login service URL, credentials, remote_commands=True
  3. remote_commands=False is preserved
  4. diagnostics without remote_commands -> no flow at all
  5. flow start error -> failure notification, state recorded
  6. log detection: baseline, new line triggers once, same count does not, window roll
  7. not installed / disabled -> skipped without starting a flow
  8. dry_run -> no flow
  9. POST /ha-reauth: token required, 202 accepted, 409 while running
 10. ha_reauth: false disables the automatic detection

Usage: python3 tests/test_ha_reauth.py
"""

import json
import os
import stat
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
ADDON = os.path.join(HERE, "..", "psa-token-refresh")
sys.path.insert(0, ADDON)

TMP = tempfile.mkdtemp(prefix="ha-reauth-")
os.environ["DATA_DIR"] = TMP

import orchestrator  # noqa: E402

FAILS = []


def check(name, condition, detail=""):
    if condition:
        print(f"  ok   {name}")
    else:
        print(f"  FAIL {name} {detail}")
        FAILS.append(name)


STUB = os.path.join(TMP, "stub-helper.py")
with open(STUB, "w", encoding="utf-8") as fh:
    fh.write(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "print('THE-CODE-123')\n"
    )
os.chmod(STUB, os.stat(STUB).st_mode | stat.S_IEXEC)

AUTHORIZE = ("https://idpcvs.peugeot.com/am/oauth2/authorize?client_id=abc"
             "&response_type=code&redirect_uri=mymap%3A%2F%2Foauth2redirect%2Fde")


class StubState:
    def __init__(self):
        self.reset()

    def reset(self):
        self.entries = [{
            "entry_id": "entry-1", "domain": "stellantis_vehicles",
            "title": "Peugeot", "state": "loaded", "disabled_by": None,
            "reason": None,
        }]
        self.diagnostics = {"data": {"config": {"remote_commands": True}}}
        self.log_text = ""
        self.flow_enabled = True
        self.flow_start_abort = False
        self.steps = []
        self.login_requests = []
        self.flow_creates = []


STUB_HA = StubState()


class StubHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _json(self, code, payload):
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        length = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(length) or b"{}") if length else {}

    def _auth_ok(self):
        return self.headers.get("Authorization") == "Bearer ha-token"

    def do_GET(self):  # noqa: N802
        if not self._auth_ok():
            self._json(401, {"message": "Unauthorized"})
            return
        if self.path.startswith("/api/config/config_entries/entry"):
            # include a foreign entry to prove the domain filter
            self._json(200, STUB_HA.entries + [{
                "entry_id": "other", "domain": "evcc", "title": "evcc",
                "state": "loaded", "disabled_by": None, "reason": None,
            }])
        elif self.path.startswith("/api/diagnostics/config_entry/"):
            if STUB_HA.diagnostics is None:
                self._json(404, {"message": "not found"})
            else:
                self._json(200, STUB_HA.diagnostics)
        elif self.path.startswith("/api/hassio/core/logs"):
            self._json(200, {"result": "ok", "data": STUB_HA.log_text})
        else:
            self._json(404, {"message": "unknown"})

    def do_POST(self):  # noqa: N802
        if not self._auth_ok():
            self._json(401, {"message": "Unauthorized"})
            return
        body = self._body()
        if self.path == "/api/config/config_entries/flow":
            STUB_HA.flow_creates.append(body)
            if not STUB_HA.flow_enabled:
                self._json(400, {"message": "handler failed"})
                return
            if STUB_HA.flow_start_abort:
                self._json(200, {"type": "abort", "reason": "single_instance_allowed"})
                return
            self._json(200, {"type": "form", "flow_id": "flow-1",
                             "step_id": "reconfigure"})
            return
        if self.path == "/api/config/config_entries/flow/flow-1":
            STUB_HA.steps.append(body)
            if "reconfigure" in body:
                if body["reconfigure"] != "oauth":
                    self._json(200, {"type": "form", "flow_id": "flow-1",
                                     "step_id": "options"})
                else:
                    self._json(200, {"type": "form", "flow_id": "flow-1",
                                     "step_id": "oauth_mode"})
            elif "oauth_manual_mode" in body:
                self._json(200, {"type": "form", "flow_id": "flow-1",
                                 "step_id": "oauth_remote"})
            elif "email" in body:
                # simulate the integration calling the configured login service
                request = {"url": AUTHORIZE, "email": body.get("email"),
                           "password": body.get("password")}
                STUB_HA.login_requests.append({"url": body.get("oauth_code_url"),
                                               "body": request})
                try:
                    req = urllib.request.Request(
                        body["oauth_code_url"], data=json.dumps(request).encode(),
                        method="POST", headers={"Content-Type": "application/json"})
                    with urllib.request.urlopen(req, timeout=30) as resp:
                        code = json.loads(resp.read()).get("code")
                except Exception as exc:  # noqa: BLE001
                    code = None
                    STUB_HA.login_requests[-1]["error"] = str(exc)
                if code:
                    self._json(200, {"type": "form", "flow_id": "flow-1",
                                     "step_id": "get_access_token"})
                else:
                    self._json(200, {"type": "form", "flow_id": "flow-1",
                                     "step_id": "oauth_remote",
                                     "errors": {"base": "login failed"}})
            elif "remote_commands" in body:
                self._json(200, {"type": "abort", "reason": "reconfigure_successful"})
            else:
                self._json(200, {"type": "abort", "reason": "unexpected"})
            return
        self._json(404, {"message": "unknown"})


HA_SERVER = ThreadingHTTPServer(("127.0.0.1", 0), StubHandler)
threading.Thread(target=HA_SERVER.serve_forever, daemon=True).start()
HA_URL = f"http://127.0.0.1:{HA_SERVER.server_address[1]}"


class FakeSupervisor:
    available = False

    def __init__(self):
        self.notifications = []
        self.hostname = "192.168.10.10"

    def self_info(self):
        return {"hostname": self.hostname}

    def notify(self, title, message, notification_id="psa_token_refresh"):
        self.notifications.append((title, message))


def make_opts(**kw):
    opts = {
        "mode": "api",
        "brand": "peugeot",
        "account_user": "konto@example.org",
        "account_password": "geheim",
        "helper_cmd": f"{sys.executable} {STUB}",
        "helper_deadline": 30,
        "browser_backend": "playwright",
        "trigger_port": 0,
        "trigger_token": "trig",
        "oauth_service": True,
        "ha_url": HA_URL,
        "ha_token": "ha-token",
        "ha_reauth": True,
        "notify": True,
        "dry_run": False,
        "retry_backoff_minutes": 30,
    }
    opts.update(kw)
    return opts


def start_addon(opts):
    """Start the add-on trigger server and a Refresher using the same opts dict."""
    sup = FakeSupervisor()
    refresher = orchestrator.Refresher(opts, sup)
    server = orchestrator.start_trigger_server(refresher, opts)
    port = server.server_address[1]
    opts["trigger_port"] = port
    return refresher, sup, server, port


def reset_state():
    path = os.path.join(TMP, "state.json")
    if os.path.exists(path):
        os.unlink(path)


def post(base, path, payload=None, token=None):
    data = json.dumps(payload or {}).encode()
    headers = {"Content-Type": "application/json"}
    if token:
        headers["X-Trigger-Token"] = token
    req = urllib.request.Request(base + path, data=data, method="POST",
                                 headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


print("== 1 status detection")
STUB_HA.reset()
reset_state()
opts = make_opts(ha_token="")
ha = orchestrator.HaIntegration(opts, FakeSupervisor())
check("no ha_token -> not configured", not ha.configured())
check("status says not configured", ha.status()["installed"] is False
      and "ha_token" in ha.status()["detail"], str(ha.status()))

opts = make_opts(ha_token="wrong")
ha = orchestrator.HaIntegration(opts, FakeSupervisor())
st = ha.status()
check("wrong token -> error, not installed=None",
      st.get("installed") is None and "401" in str(st.get("error")), str(st))

opts = make_opts()
ha = orchestrator.HaIntegration(opts, FakeSupervisor())
st = ha.status()
check("loaded entry -> installed+enabled+entry_id",
      st.get("installed") and st.get("enabled") and st.get("entry_id") == "entry-1",
      str(st))
check("foreign domain filtered out", len(st.get("entries", [])) == 1, str(st))

STUB_HA.entries = []
st = ha.status()
check("not installed detected", st.get("installed") is False
      and "not installed" in str(st.get("detail")), str(st))

STUB_HA.entries = [{"entry_id": "e1", "domain": "stellantis_vehicles", "title": "P",
                    "state": "loaded", "disabled_by": "user", "reason": None}]
st = ha.status()
check("disabled detected", st.get("installed") is True and st.get("enabled") is False
      and "disabled" in str(st.get("detail")), str(st))

STUB_HA.entries = [{"entry_id": "e1", "domain": "stellantis_vehicles", "title": "P",
                    "state": "setup_retry", "disabled_by": None, "reason": None}]
st = ha.status()
check("not loaded -> no entry_id", st.get("entry_id") is None
      and "not_loaded" in str(st.get("detail")), str(st))

print("== 2 happy path")
STUB_HA.reset()
reset_state()
opts = make_opts()
refresher, sup, server, port = start_addon(opts)
result = refresher.ha_reauth("test")
check("flow ok", result.get("ok") is True, str(result))
check("flow steps in order",
      STUB_HA.steps == [
          {"reconfigure": "oauth"},
          {"oauth_manual_mode": False},
          {"email": "konto@example.org", "password": "geheim",
           "oauth_code_url": f"http://192.168.10.10:{port}/oauth-code"},
          {"remote_commands": True},
      ], str(STUB_HA.steps))
check("flow created with handler+entry_id",
      STUB_HA.flow_creates == [{"handler": "stellantis_vehicles",
                                "entry_id": "entry-1"}], str(STUB_HA.flow_creates))
check("login service was called and returned the code",
      len(STUB_HA.login_requests) == 1
      and not STUB_HA.login_requests[0].get("error")
      and STUB_HA.login_requests[0]["body"]["email"] == "konto@example.org",
      str(STUB_HA.login_requests))
check("notification sent", any("tokens renewed" in t for t, _ in sup.notifications),
      str(sup.notifications))
state = orchestrator.load_state()
check("state recorded", state.get("ha_reauth_result") == "ok", str(state))

print("== 3 remote_commands False preserved")
STUB_HA.reset()
reset_state()
STUB_HA.diagnostics = {"data": {"config": {"remote_commands": False}}}
opts = make_opts()
refresher, sup, server, port = start_addon(opts)
result = refresher.ha_reauth("test")
check("ok with False", result.get("ok") is True, str(result))
check("False sent back", STUB_HA.steps[-1] == {"remote_commands": False},
      str(STUB_HA.steps))

print("== 4 missing remote_commands -> no flow")
STUB_HA.reset()
reset_state()
STUB_HA.diagnostics = {"data": {"config": {"other": 1}}}
opts = make_opts()
refresher, sup, server, port = start_addon(opts)
result = refresher.ha_reauth("test")
check("fails", result.get("ok") is False, str(result))
check("error names remote_commands", "remote_commands" in str(result.get("error")),
      str(result))
check("no flow started", STUB_HA.flow_creates == [] and STUB_HA.steps == [],
      f"{STUB_HA.flow_creates} {STUB_HA.steps}")
check("failure notification", any("reauth failed" in t for t, _ in sup.notifications),
      str(sup.notifications))
check("failure in state", orchestrator.load_state().get("ha_reauth_result") == "failed")
server.shutdown()

print("== 5 flow start error")
STUB_HA.reset()
reset_state()
STUB_HA.flow_enabled = False
opts = make_opts()
refresher, sup, server, port = start_addon(opts)
result = refresher.ha_reauth("test")
check("400 surfaces as error", result.get("ok") is False
      and "handler failed" in str(result.get("error")), str(result))
STUB_HA.flow_start_abort = True
STUB_HA.flow_enabled = True
result = refresher.ha_reauth("test")
check("abort at start surfaces", result.get("ok") is False
      and "single_instance_allowed" in str(result.get("error")), str(result))
server.shutdown()

print("== 6 log detection")
STUB_HA.reset()
reset_state()
STUB_HA.log_text = ("ERROR OAuth refresh token rejected, starting the reauth flow: invalid_grant\n"
                    "ERROR OAuth refresh token rejected, starting the reauth flow: invalid_grant\n")
opts = make_opts()
refresher, sup, server, port = start_addon(opts)
check("first look only sets the baseline", refresher.maybe_reauth_ha() is False)
check("baseline stored", orchestrator.load_state().get("ha_reauth_log_count") == 2,
      str(orchestrator.load_state()))
check("no flow on baseline", STUB_HA.flow_creates == [])
check("same count -> no run", refresher.maybe_reauth_ha() is False)
STUB_HA.log_text += "ERROR OAuth refresh token rejected, starting the reauth flow: invalid_grant\n"
check("new line triggers reauth", refresher.maybe_reauth_ha() is True)
check("flow ran once", len(STUB_HA.flow_creates) == 1, str(STUB_HA.flow_creates))
check("stored count updated", orchestrator.load_state().get("ha_reauth_log_count") == 3)
check("same count again -> no second run", refresher.maybe_reauth_ha() is False)
check("still one flow", len(STUB_HA.flow_creates) == 1)
STUB_HA.log_text = "only one old line OAuth refresh token rejected\n"
check("window rolled -> no run", refresher.maybe_reauth_ha() is False)
check("count lowered", orchestrator.load_state().get("ha_reauth_log_count") == 1)

print("== 7 not installed / disabled skipped")
STUB_HA.reset()
reset_state()
STUB_HA.entries = []
opts = make_opts()
refresher, sup, server, port = start_addon(opts)
result = refresher.ha_reauth("test")
check("not installed -> skipped", result.get("ok") is False and result.get("skipped") is True,
      str(result))
check("no flow", STUB_HA.flow_creates == [])
STUB_HA.entries = [{"entry_id": "e1", "domain": "stellantis_vehicles", "title": "P",
                    "state": "loaded", "disabled_by": "user", "reason": None}]
result = refresher.ha_reauth("test")
check("disabled -> skipped", result.get("skipped") is True
      and "disabled" in str(result.get("detail")), str(result))
check("still no flow", STUB_HA.flow_creates == [])

print("== 8 dry run")
STUB_HA.reset()
reset_state()
opts = make_opts(dry_run=True)
refresher, sup, server, port = start_addon(opts)
result = refresher.ha_reauth("test")
check("dry run ok", result.get("ok") is True and result.get("dry_run") is True, str(result))
check("dry run starts no flow", STUB_HA.flow_creates == [])

print("== 9 POST /ha-reauth")
STUB_HA.reset()
reset_state()
opts = make_opts()
refresher, sup, server, port = start_addon(opts)
base = f"http://127.0.0.1:{port}"
status, body = post(base, "/ha-reauth")
check("no trigger token -> 401", status == 401, f"{status} {body}")
refresher.ha_lock.acquire()
status, body = post(base, "/ha-reauth", token="trig")
refresher.ha_lock.release()
check("busy -> 409", status == 409, f"{status} {body}")
status, body = post(base, "/ha-reauth", token="trig")
check("manual trigger accepted (202)", status == 202, f"{status} {body}")
for _ in range(100):
    if STUB_HA.flow_creates and any("tokens renewed" in t for t, _ in sup.notifications):
        break
    time.sleep(0.1)
check("manual trigger ran the flow", len(STUB_HA.flow_creates) == 1,
      str(STUB_HA.flow_creates))
check("manual trigger notified", any("tokens renewed" in t for t, _ in sup.notifications))
server.shutdown()

print("== 10 ha_reauth: false disables detection")
STUB_HA.reset()
reset_state()
STUB_HA.log_text = "OAuth refresh token rejected\n"
opts = make_opts(ha_reauth=False)
refresher, sup, server, port = start_addon(opts)
# baseline already stored -> a new line would trigger if the option were on
orchestrator.save_state({"ha_reauth_log_count": 0, "ha_integration": "loaded"})
STUB_HA.log_text += "OAuth refresh token rejected\n"
check("disabled -> no run", refresher.maybe_reauth_ha() is False)
check("disabled -> no flow", STUB_HA.flow_creates == [])
server.shutdown()

print("== 11 NOK:MAXNBTOOLS notification")
STUB_HA.reset()
reset_state()
STUB_HA.log_text = "Error during activation: NOK:MAXNBTOOLS\n"
opts = make_opts()
refresher, sup, server, port = start_addon(opts)
check("first look sets baseline, no notification",
      refresher.maybe_notify_maxnbtools() is False and sup.notifications == [],
      str(sup.notifications))
STUB_HA.log_text += "Error during activation: NOK:MAXNBTOOLS\n"
check("new line notifies", refresher.maybe_notify_maxnbtools() is True)
check("one notification", len(sup.notifications) == 1, str(sup.notifications))
title, message = sup.notifications[0]
check("title names the limit", "NOK:MAXNBTOOLS" in title, title)
check("instructions include app steps",
      "Registrierte Smartphones" in message and "Konto zuruecksetzen" in message
      and "abgemeldet" in message, message)
check("confirmation call documented",
      f"http://192.168.10.10:{port}/ha-reauth" in message
      and '{"evcc": true}' in message, message)
check("no repeat on same count", refresher.maybe_notify_maxnbtools() is False
      and len(sup.notifications) == 1)
STUB_HA.log_text += "Error during activation: NOK:MAXNBTOOLS\n"
check("second line within 6h is suppressed", refresher.maybe_notify_maxnbtools() is False
      and len(sup.notifications) == 1)

print("== 12 confirm POST /ha-reauth {\"evcc\": true}")
STUB_HA.reset()
reset_state()
opts = make_opts()
refresher, sup, server, port = start_addon(opts)
calls = []
def fake_run(reason, force_stop=True):
    calls.append(reason)
    return True
refresher.run = fake_run
base = f"http://127.0.0.1:{port}"
status, body = post(base, "/ha-reauth", {"evcc": True}, token="trig")
check("accepted 202 with evcc", status == 202 and body.get("evcc") is True,
      f"{status} {body}")
for _ in range(100):
    if any("Reauth nach NOK:MAXNBTOOLS" in t for t, _ in sup.notifications):
        break
    time.sleep(0.1)
check("evcc refresh was run first", len(calls) == 1, str(calls))
check("integration flow ran too", len(STUB_HA.flow_creates) == 1,
      str(STUB_HA.flow_creates))
check("result notification reports both", any(
    "Reauth nach NOK:MAXNBTOOLS" in t and "evcc: OK" in m
    and "Integration Stellantis Vehicles: OK" in m
    for t, m in sup.notifications), str(sup.notifications))
check("result notification mentions manual OTP",
      any("Fernbefehle (OTP)" in m for _, m in sup.notifications))
state = orchestrator.load_state()
check("result stored", state.get("maxnbtools_result") == {"evcc": True, "ha_integration": True},
      str(state))
server.shutdown()

print()
if FAILS:
    print(f"{len(FAILS)} check(s) failed: {', '.join(FAILS)}")
    sys.exit(1)
print("All checks passed.")
