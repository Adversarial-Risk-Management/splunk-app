"""Access to the Splunk management API from an alert action.

Splunk keeps the settings and the credentials of the app encrypted in its
secret store (`storage/passwords`). Only the handlers of
`adversarial_broker.py` read and write them, with the system token that splunkd
gives them. The setup page, the command-line setup and the alert actions call
those handlers with the session key of their user. See `BrokerClient`.

The module uses only the Python standard library.
"""

import json
import ssl
import urllib.error
import urllib.parse
import urllib.request

from adversarial_api import (
    ApiError,
    ProxyError,
    TokenError,
    TransportError,
    proxy_with_credentials,
)

# The app owns one realm in the secret store. These entries live in it:
#
#   config               the API URL, the default client ID, the proxy URL and
#                        proxy user, and the API URL of each other client, as
#                        JSON
#   secret_<client ID>   the client secret of one service account
#   token_<client ID>    the cached OAuth token pair of one service account
#   proxy_password       the password of the proxy user
#
# The setup page reads only `config`, so no secret reaches the browser. Each service account has its own secret and its own token cache, so
# an alert that overrides the client ID uses the right secret and the right
# token.
#
# Keep colons out of realm and user names. Splunk builds the entry name as
# "<realm>:<user>:" and a colon inside either part needs an escape. A client ID
# holds only letters, digits and underscores.
SECRET_REALM = "adversarial"
CONFIG_USERNAME = "config"
SECRET_PREFIX = "secret_"
TOKEN_PREFIX = "token_"
PROXY_PASSWORD_USERNAME = "proxy_password"


def secret_username(client_id):
    return SECRET_PREFIX + client_id


def token_username(client_id):
    return TOKEN_PREFIX + client_id

HTTP_TIMEOUT_SECONDS = 30

# A broker request can wait for the token request and the API request, each up
# to the timeout of `adversarial_api`.
BROKER_TIMEOUT_SECONDS = 120

SETTINGS_PATH = "/services/adversarial/settings"
SEND_PATH = "/services/adversarial/send"


class SplunkRestError(Exception):
    """A request to the Splunk management API failed.

    `status` is the HTTP status, or None when no answer came.
    """

    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


class SplunkRest:
    """Small client for the endpoints that this app needs."""

    def __init__(self, server_uri, session_key=None, app="adversarial"):
        self.server_uri = server_uri.rstrip("/")
        self.session_key = session_key
        self.app = app
        # splunkd presents a self-signed certificate on the management port.
        # Verification is off for this local connection only. Requests to the
        # Adversarial API keep full certificate verification. The empty
        # ProxyHandler keeps this local connection away from any proxy that the
        # environment sets.
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=ssl._create_unverified_context()),
        )

    # -- HTTP ------------------------------------------------------------

    def _call(self, method, path, fields=None, timeout=HTTP_TIMEOUT_SECONDS):
        url = "%s/%s" % (self.server_uri, path.lstrip("/"))
        separator = "&" if "?" in url else "?"
        url += separator + "output_mode=json"
        body = urllib.parse.urlencode(fields).encode("utf-8") if fields else None
        request = urllib.request.Request(url, data=body, method=method)
        if self.session_key:
            request.add_header("Authorization", "Splunk " + self.session_key)
        try:
            with self._opener.open(request, timeout=timeout) as response:
                text = response.read().decode("utf-8")
                return json.loads(text) if text else {}
        except urllib.error.HTTPError as error:
            detail = error.read().decode("utf-8", "replace")
            raise SplunkRestError(
                "%s %s returned HTTP %s: %s" % (method, url, error.code, detail[:300]),
                error.code,
            ) from error
        except (urllib.error.URLError, OSError) as error:
            raise SplunkRestError("%s %s failed: %s" % (method, url, error)) from error

    def login(self, username, password):
        """Exchange a user name and a password for a session key.

        Only the command-line setup script uses this method. An alert action
        receives its session key from Splunk.
        """
        result = self._call(
            "POST", "/services/auth/login", {"username": username, "password": password}
        )
        self.session_key = result["sessionKey"]
        return self.session_key

    # -- App state -------------------------------------------------------

    def mark_configured(self):
        """Tell Splunk that the setup is complete.

        Splunk writes `is_configured = 1` to local/app.conf, and stops opening
        the setup page when a user opens the app.
        """
        self._call(
            "POST",
            "/services/apps/local/%s" % urllib.parse.quote(self.app),
            {"configured": "1"},
        )

    # -- Secret store ----------------------------------------------------

    def _passwords_path(self, username=None):
        # Entries live in the app namespace and belong to no single user.
        # metadata/default.meta limits them to the admin and sc_admin roles,
        # and the handlers of adversarial_broker.py use the system token.
        base = "/servicesNS/nobody/%s/storage/passwords" % urllib.parse.quote(self.app)
        if username is None:
            return base
        name = "%s:%s:" % (SECRET_REALM, username)
        return "%s/%s" % (base, urllib.parse.quote(name, safe=""))

    def read_secret(self, username):
        """Return the stored text for one entry, or None if it is absent."""
        try:
            result = self._call("GET", self._passwords_path(username))
        except SplunkRestError as error:
            if "HTTP 404" in str(error):
                return None
            raise
        entries = result.get("entry") or []
        if not entries:
            return None
        return entries[0].get("content", {}).get("clear_password")

    def write_secret(self, username, value):
        """Create or replace one entry."""
        # An update posts only the password. A create also needs the name and
        # the realm, so try the update first and fall back to the create.
        try:
            self._call("POST", self._passwords_path(username), {"password": value})
            return
        except SplunkRestError as error:
            if "HTTP 404" not in str(error):
                raise
        self._call(
            "POST",
            self._passwords_path(),
            {"name": username, "realm": SECRET_REALM, "password": value},
        )

    def delete_secret(self, username):
        """Remove one entry. A missing entry is not an error."""
        try:
            self._call("DELETE", self._passwords_path(username))
        except SplunkRestError as error:
            if "HTTP 404" not in str(error):
                raise

    def list_usernames(self):
        """Return the user names of every entry in the app realm."""
        result = self._call("GET", self._passwords_path() + "?count=0")
        names = []
        for entry in result.get("entry") or []:
            content = entry.get("content") or {}
            if content.get("realm") == SECRET_REALM and content.get("username"):
                names.append(content["username"])
        return sorted(names)

    # -- App configuration ------------------------------------------------

    def read_config(self):
        """Return the stored settings as a dictionary.

        The keys are `base_url`, `client_id`, `proxy_url`, `proxy_user` and
        `clients`, the API URL of each other client. The proxy keys are absent
        when no proxy is set.
        """
        raw = self.read_secret(CONFIG_USERNAME)
        if not raw:
            return {}
        try:
            return json.loads(raw)
        except ValueError:
            raise SplunkRestError("The stored configuration is not valid JSON.")

    def write_config(self, base_url, client_id, proxy_url="", proxy_user="", clients=None):
        """Store the settings, without a secret.

        An empty proxy URL removes the proxy, and the proxy password with it.
        `clients` maps each other client ID to its API URL.
        """
        config = {"base_url": base_url, "client_id": client_id}
        if clients:
            config["clients"] = clients
        if proxy_url:
            config["proxy_url"] = proxy_url
            if proxy_user:
                config["proxy_user"] = proxy_user
        self.write_secret(CONFIG_USERNAME, json.dumps(config))
        if not proxy_url or not proxy_user:
            self.delete_secret(PROXY_PASSWORD_USERNAME)

    def read_proxy_password(self):
        """Return the stored proxy password, or an empty string."""
        return self.read_secret(PROXY_PASSWORD_USERNAME) or ""

    def write_proxy_password(self, password):
        """Store the password of the proxy user."""
        self.write_secret(PROXY_PASSWORD_USERNAME, password)

    def proxy(self, config=None):
        """Return the stored proxy URL with its credentials, or an empty string.

        `config` is the result of `read_config`, when the caller has it.
        """
        config = self.read_config() if config is None else config
        url = config.get("proxy_url") or ""
        user = config.get("proxy_user") or ""
        password = self.read_proxy_password() if url and user else ""
        return proxy_with_credentials(url, user, password)

    def read_client_secret(self, client_id):
        """Return the stored secret of one service account, or None."""
        return self.read_secret(secret_username(client_id)) or None

    def write_client_secret(self, client_id, client_secret):
        """Store the secret of one service account and drop its cached token.

        A new secret can belong to a reset service account, so the old token
        pair must not stay in use.
        """
        self.write_secret(secret_username(client_id), client_secret)
        self.delete_secret(token_username(client_id))

    def delete_client(self, client_id):
        """Remove the secret and the cached token of one service account."""
        self.delete_secret(secret_username(client_id))
        self.delete_secret(token_username(client_id))

    def stored_client_ids(self):
        """Return the client IDs that have a stored secret."""
        return [
            name[len(SECRET_PREFIX):]
            for name in self.list_usernames()
            if name.startswith(SECRET_PREFIX)
        ]

    def clear_token_caches(self):
        """Remove every cached token pair. Returns the number removed."""
        names = [
            name
            for name in self.list_usernames()
            if name.startswith(TOKEN_PREFIX)
        ]
        for name in names:
            self.delete_secret(name)
        return len(names)


class SecretStoreTokenCache:
    """Token cache that keeps the OAuth pair in the Splunk secret store.

    Alert actions run as separate short-lived processes. A shared cache lets
    them re-use one access token for its full 15-minute life, and lets them
    use the refresh-token grant instead of the client secret. Each service
    account has its own entry.
    """

    def __init__(self, rest, client_id, log=None):
        self.rest = rest
        self.username = token_username(client_id)
        self.log = log or (lambda level, message: None)

    def load(self):
        raw = self.rest.read_secret(self.username)
        if not raw:
            return None
        try:
            return json.loads(raw)
        except ValueError:
            self.log("WARN", "The token cache is not valid JSON. Ignoring it.")
            return None

    def save(self, state):
        self.rest.write_secret(self.username, json.dumps(state))


class BrokerClient:
    """The client of `/services/adversarial/send` for one alert action.

    It has the methods of `AdversarialClient` that the alert actions use, and
    raises the same exceptions. The handler sends the requests to the API with
    the stored credentials, so the alert owner needs no access to the secret
    store. `client_id` and `base_url` are the overrides of the alert.
    """

    def __init__(self, rest, action, client_id="", base_url="", log=None):
        self.rest = rest
        self.action = action
        self.client_id = client_id
        self.base_url = base_url
        self.log = log or (lambda level, message: None)
        self.token_source = None

    def _send(self, operation, **fields):
        fields.update(
            action=self.action,
            operation=operation,
            client_id=self.client_id,
            base_url=self.base_url,
        )
        answer = self.rest._call(  # noqa: SLF001
            "POST", SEND_PATH, fields, timeout=BROKER_TIMEOUT_SECONDS
        )
        for level, message in answer.get("log") or []:
            self.log(level, message)
        if answer.get("ok"):
            return answer
        error = answer.get("error") or {}
        kind = error.get("kind")
        if kind == "token":
            raise TokenError(error.get("status"), error.get("body", ""), error.get("url", ""))
        if kind == "api":
            raise ApiError(error.get("status"), error.get("body", ""), error.get("url", ""))
        if kind == "proxy":
            raise ProxyError(error.get("message", ""))
        if kind == "transport":
            raise TransportError(error.get("message", ""))
        raise BrokerSettingsError(error.get("message", "The broker refused the request."))

    def check(self):
        """Check the stored settings. Returns the answer, with `proxy_url`."""
        return self._send("check")

    def _create(self, record):
        answer = self._send("create", record=json.dumps(record))
        self.token_source = answer.get("token_source")
        return answer.get("result")

    def _comment(self, identifier, text):
        return self._send("comment", identifier=str(identifier), text=text).get("result")

    def create_incident(self, incident):
        return self._create(incident)

    def create_risk(self, risk):
        return self._create(risk)

    def add_incident_comment(self, incident_id, text):
        return self._comment(incident_id, text)

    def add_risk_comment(self, risk_id, text):
        return self._comment(risk_id, text)


class BrokerSettingsError(Exception):
    """The stored settings cannot serve the alert, for example no secret."""
