"""REST endpoints that keep the credentials of the app inside splunkd.

Splunk gives a user access to the secret store (`storage/passwords`) only with
the `list_storage_passwords` and `edit_storage_passwords` capabilities, which
open the secrets of every app on the server. This module lets users without
those capabilities configure the app and run its alert actions, with no change
to the Splunk server. splunkd runs it with a token of splunk-system-user
(`passSystemAuth` in restmap.conf). The module reads and writes only the
entries of this app, and no secret leaves splunkd.

splunkd loads a persistent handler module that holds one handler class, so
each endpoint has its own module: `adversarial_settings_handler.py` and
`adversarial_send_handler.py`.

    /services/adversarial/settings
        The setup page and bin/configure_credentials.py. The caller needs
        write permission on the app, as the app permissions in Splunk give it.
        GET shows the settings without a secret. POST with `operation`:
        save, add_client, remove_client, clear_tokens or verify.

    /services/adversarial/send
        The alert actions. The caller needs read permission on the alert
        action, the same permission that lets a user add the action to an
        alert. POST with `action` and `operation`: check, create or comment.
        The handler sends the request to the Adversarial API with the stored
        credentials, and returns the answer.

A stored client secret goes only to the API URL that was stored with it. A
change of the client ID, the API URL or the proxy therefore needs the secret
again, so a caller cannot send a stored secret to a host of their choice.
"""

import json
import os
import re
import sys
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from adversarial_api import (  # noqa: E402
    AdversarialClient,
    ApiError,
    ProxyError,
    TokenError,
    TransportError,
    check_proxy_url,
)
from splunk_rest import SecretStoreTokenCache, SplunkRest, SplunkRestError  # noqa: E402

APP = "adversarial"
ACTIONS = {"adversarial_incident": "incident", "adversarial_risk": "risk"}
CLIENT_ID = re.compile(r"^[A-Za-z0-9_]+$")


class BrokerError(Exception):
    """A request that the handler refuses. `status` is the HTTP status."""

    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


class SettingsProblem(Exception):
    """The stored settings cannot serve the request."""


# -- requests -----------------------------------------------------------------


def request_fields(request):
    """Return the query and the form fields of a request as one dictionary."""
    fields = dict(request.get("query") or [])
    form = request.get("form")
    if form:
        fields.update(dict(form))
    elif isinstance(request.get("payload"), str) and request["payload"]:
        fields.update(urllib.parse.parse_qsl(request["payload"], keep_blank_values=True))
    fields.pop("output_mode", None)
    return fields


def caller_may_write_app(caller):
    """Whether the caller holds write permission on this app."""
    try:
        result = caller._call("GET", "/services/apps/local/%s" % APP)  # noqa: SLF001
    except SplunkRestError:
        return False
    entries = result.get("entry") or [{}]
    return bool((entries[0].get("acl") or {}).get("can_write"))


def caller_may_use_action(caller, action):
    """Whether the caller holds read permission on the alert action.

    splunkd answers 404 for an alert action that the caller may not read, the
    same answer that stops a `sendalert` search of that user.
    """
    try:
        caller._call("GET", "/services/alerts/alert_actions/%s" % action)  # noqa: SLF001
    except SplunkRestError:
        return False
    return True


# -- settings -----------------------------------------------------------------


def client_url(config, client_id):
    """Return the API URL that the secret of `client_id` belongs to."""
    if client_id == config.get("client_id"):
        return config.get("base_url", "")
    return (config.get("clients") or {}).get(client_id) or config.get("base_url", "")


def check_base_url(url):
    if not url.startswith(("http://", "https://")):
        raise BrokerError(400, "The API URL must start with http:// or https://.")


def check_client_id(client_id):
    if not CLIENT_ID.match(client_id or ""):
        raise BrokerError(400, "The client ID holds only letters, digits and underscores.")


def settings_view(store):
    """The settings without a secret, for the setup page and `--show`."""
    config = store.read_config()
    names = store.list_usernames()
    proxy_user = config.get("proxy_user", "") if config.get("proxy_url") else ""
    return {
        "configured": bool(config),
        "base_url": config.get("base_url", ""),
        "client_id": config.get("client_id", ""),
        "proxy_url": config.get("proxy_url", ""),
        "proxy_user": proxy_user,
        "proxy_password_stored": bool(proxy_user) and "proxy_password" in names,
        "clients": [
            {
                "client_id": client_id,
                "base_url": client_url(config, client_id),
                "default": client_id == config.get("client_id"),
            }
            for client_id in store.stored_client_ids()
        ],
        "token_caches": len([name for name in names if name.startswith("token_")]),
    }


def save_settings(store, fields):
    """Store the API URL, the default client and the proxy.

    A field that the request does not hold keeps its stored value. An empty
    secret keeps the stored secret, and an empty proxy password keeps the
    stored password, but only while the values that they belong to stay the
    same.
    """
    config = store.read_config()
    base_url = fields.get("base_url", config.get("base_url", "")).strip()
    client_id = fields.get("client_id", config.get("client_id", "")).strip()
    secret = fields.get("client_secret", "").strip()
    if not base_url or not client_id:
        raise BrokerError(400, "Enter the API URL and the client ID.")
    check_base_url(base_url)
    check_client_id(client_id)

    if fields.get("no_proxy") in ("1", "true"):
        proxy_url, proxy_user = "", ""
    else:
        proxy_url = fields.get("proxy_url", config.get("proxy_url", "")).strip()
        proxy_user = fields.get("proxy_user", config.get("proxy_user", "")).strip()
    if not proxy_url:
        proxy_user = ""
    problem = check_proxy_url(proxy_url) if proxy_url else None
    if problem:
        raise BrokerError(400, problem)
    proxy_password = fields.get("proxy_password", "")

    same_proxy = proxy_url == config.get("proxy_url", "") and proxy_user == config.get(
        "proxy_user", ""
    )
    same_client = (
        client_id == config.get("client_id")
        and base_url == config.get("base_url")
        and store.read_client_secret(client_id)
    )
    # Over http:// the proxy sees the secret, so a new proxy needs it again.
    if base_url.startswith("http://") and not same_proxy:
        same_client = False
    if not secret and not same_client:
        raise BrokerError(
            400,
            "Enter the client secret of %s. A new client ID, API URL or proxy needs "
            "the secret again." % client_id,
        )
    if proxy_user and not proxy_password and not (same_proxy and store.read_proxy_password()):
        raise BrokerError(
            400,
            "Enter the password of the proxy user %s. A new proxy URL or user needs "
            "the password again." % proxy_user,
        )

    # Write the secret before the config, so the config never names a client
    # ID without a secret.
    if secret:
        store.write_client_secret(client_id, secret)
    if proxy_user and proxy_password:
        store.write_proxy_password(proxy_password)
    clients = dict(config.get("clients") or {})
    clients.pop(client_id, None)
    store.write_config(base_url, client_id, proxy_url, proxy_user, clients)
    store.mark_configured()
    return settings_view(store)


def add_client(store, fields):
    """Store the secret and the API URL of one more service account."""
    config = store.read_config()
    if not config:
        raise BrokerError(400, "Store the default settings first.")
    client_id = fields.get("client_id", "").strip()
    secret = fields.get("client_secret", "").strip()
    base_url = fields.get("base_url", "").strip() or config["base_url"]
    check_client_id(client_id)
    check_base_url(base_url)
    if not secret:
        raise BrokerError(400, "Enter the client secret of %s." % client_id)
    if client_id == config.get("client_id"):
        raise BrokerError(400, "%s is the default client. Save the settings instead." % client_id)
    store.write_client_secret(client_id, secret)
    clients = dict(config.get("clients") or {})
    clients[client_id] = base_url
    store.write_config(
        config["base_url"], config["client_id"], config.get("proxy_url", ""),
        config.get("proxy_user", ""), clients,
    )
    return settings_view(store)


def remove_client(store, fields):
    """Remove the secret, the API URL and the token of one service account."""
    config = store.read_config()
    client_id = fields.get("client_id", "").strip()
    check_client_id(client_id)
    if client_id == config.get("client_id"):
        raise BrokerError(400, "%s is the default client. It stays." % client_id)
    store.delete_client(client_id)
    clients = dict(config.get("clients") or {})
    if clients.pop(client_id, None) is not None:
        store.write_config(
            config["base_url"], config["client_id"], config.get("proxy_url", ""),
            config.get("proxy_user", ""), clients,
        )
    return settings_view(store)


# -- the API ------------------------------------------------------------------


def resolve(store, client_id="", base_url=""):
    """Return (base_url, client_id, secret, proxy_url, proxy) for a request.

    `client_id` and `base_url` are the overrides of an alert. A stored secret
    goes only to the URL stored with it, so an override of the URL must be
    that same URL.
    """
    config = store.read_config()
    if not config:
        raise SettingsProblem(
            "The app is not set up. Open the app and use the setup page, or run "
            "bin/configure_credentials.py."
        )
    client_id = client_id or config.get("client_id", "")
    url = client_url(config, client_id)
    if base_url and base_url.rstrip("/") != url.rstrip("/"):
        raise SettingsProblem(
            "param.base_url (%s) is not the API URL stored for %s (%s). The app sends a "
            "client secret only to the URL stored with it. Store the client with "
            "bin/configure_credentials.py --add-client --base-url." % (base_url, client_id, url)
        )
    secret = store.read_client_secret(client_id) if client_id else None
    if not secret:
        raise SettingsProblem(
            "The secret store holds no client secret for %s. Store it with "
            "bin/configure_credentials.py --add-client, or use the setup page if it is "
            "the default service account." % client_id
        )
    proxy_url = config.get("proxy_url", "")
    problem = check_proxy_url(proxy_url) if proxy_url else None
    if problem:
        raise SettingsProblem("The stored proxy URL is not valid: %s" % problem)
    return url, client_id, secret, proxy_url, store.proxy(config)


def api_client(store, fields, log):
    url, client_id, secret, proxy_url, proxy = resolve(
        store, fields.get("client_id", "").strip(), fields.get("base_url", "").strip()
    )
    client = AdversarialClient(
        url, client_id, secret,
        cache=SecretStoreTokenCache(store, client_id, log),
        log=log,
        proxy=proxy or None,
    )
    return client, proxy_url


def error_answer(error):
    """Describe an exception of the API client, so the caller can raise it again."""
    if isinstance(error, SettingsProblem):
        return {"kind": "settings", "message": str(error)}
    if isinstance(error, TokenError):
        kind = "token"
    elif isinstance(error, ApiError):
        kind = "api"
    elif isinstance(error, ProxyError):
        return {"kind": "proxy", "message": str(error)}
    else:
        return {"kind": "transport", "message": str(error)}
    return {"kind": kind, "status": error.status, "body": error.body, "url": error.url}


def send(store, fields, log):
    """Run one alert request against the API."""
    action = fields.get("action", "")
    kind = ACTIONS[action]
    operation = fields.get("operation", "")
    try:
        client, proxy_url = api_client(store, fields, log)
        if operation == "check":
            return {"ok": True, "client_id": client.client_id, "proxy_url": proxy_url}
        if operation == "create":
            try:
                record = json.loads(fields.get("record") or "")
            except ValueError:
                raise BrokerError(400, "The record is not valid JSON.")
            create = client.create_incident if kind == "incident" else client.create_risk
            result = create(record)
        elif operation == "comment":
            add = client.add_incident_comment if kind == "incident" else client.add_risk_comment
            result = add(fields.get("identifier", ""), fields.get("text", ""))
        else:
            raise BrokerError(400, "Use the operation check, create or comment.")
    except (SettingsProblem, ApiError, TransportError) as error:
        return {"ok": False, "error": error_answer(error)}
    return {"ok": True, "result": result, "token_source": client.token_source}


def verify(store, fields, log):
    """Request a new token and report what the service account may do."""
    try:
        client, proxy_url = api_client(store, fields, log)
        token = client.access_token(force_new=True)

        def get(path):
            return client._request(  # noqa: SLF001 - a check needs one plain GET
                "GET", client.base_url + path, headers={"Authorization": "Bearer " + token}
            )

        identity = get("/v1/users/me")
        granted = get("/v1/users/me/permissions")
    except (SettingsProblem, ApiError, TransportError) as error:
        return {"ok": False, "error": error_answer(error)}
    return {
        "ok": True,
        "client_id": client.client_id,
        "base_url": client.base_url,
        "proxy_url": proxy_url,
        "identity": {"first_name": identity.get("first_name"), "email": identity.get("email")},
        "roles": granted.get("roles") or [],
        "permissions": granted.get("permissions") or [],
    }


# -- dispatch -----------------------------------------------------------------


SETTINGS_OPERATIONS = {
    "save": save_settings,
    "add_client": add_client,
    "remove_client": remove_client,
}


def handle_settings(request, store, caller):
    if not caller_may_write_app(caller):
        raise BrokerError(
            403, "Your Splunk user needs write permission on the %s app to change its "
            "settings." % APP
        )
    method = (request.get("method") or "GET").upper()
    if method == "GET":
        return settings_view(store)
    if method != "POST":
        raise BrokerError(405, "Use GET or POST.")
    fields = request_fields(request)
    operation = fields.get("operation", "save")
    if operation == "clear_tokens":
        return {"removed": store.clear_token_caches()}
    if operation == "verify":
        lines = []
        answer = verify(store, fields, lambda level, message: lines.append([level, message]))
        answer["log"] = lines
        return answer
    if operation not in SETTINGS_OPERATIONS:
        raise BrokerError(400, "Unknown operation: %s" % operation)
    return SETTINGS_OPERATIONS[operation](store, fields)


def handle_send(request, store, caller):
    if (request.get("method") or "").upper() != "POST":
        raise BrokerError(405, "Use POST.")
    fields = request_fields(request)
    action = fields.get("action", "")
    if action not in ACTIONS:
        raise BrokerError(400, "Unknown alert action: %s" % action)
    if not caller_may_use_action(caller, action):
        raise BrokerError(
            403, "Your Splunk user may not use the alert action %s. Check its "
            "permissions in the %s app." % (action, APP)
        )
    lines = []
    answer = send(store, fields, lambda level, message: lines.append([level, message]))
    answer["log"] = lines
    return answer


def respond(request, handler, rest_factory=SplunkRest):
    """Answer one request of splunkd. `handler` is handle_settings or handle_send.

    `request` is the request as splunkd gives it to a persistent handler, as
    text or as a dictionary.
    """
    if isinstance(request, bytes):
        request = request.decode("utf-8")
    if isinstance(request, str):
        request = json.loads(request)
    server_uri = (request.get("server") or {}).get("rest_uri")
    system_token = request.get("system_authtoken")
    caller_token = (request.get("session") or {}).get("authtoken")
    if not server_uri or not system_token or not caller_token:
        return {"status": 500, "payload": {"error": "splunkd gave no token. Check restmap.conf."}}
    store = rest_factory(server_uri, system_token)
    caller = rest_factory(server_uri, caller_token)
    try:
        return {"status": 200, "payload": handler(request, store, caller)}
    except BrokerError as error:
        return {"status": error.status, "payload": {"error": str(error)}}
    except SplunkRestError as error:
        return {"status": 502, "payload": {"error": str(error)}}
