"""Tests for the secret store layout, the broker endpoints and the alert setup.

`FakeSplunkd` stands in for splunkd: the `storage/passwords` endpoint, the two
permission checks of the broker, and the broker endpoints, which run the real
handlers of `adversarial_broker.py`.
"""

import json
import urllib.parse

import adversarial_alert as alert
import adversarial_broker as broker
import configure_credentials
import pytest
from conftest import FakeClient
from splunk_rest import SecretStoreTokenCache, SplunkRest, SplunkRestError

BASE_URL = "https://api.example.test/api"


class FakeSplunkd:
    """An in-memory `storage/passwords` collection for the `adversarial` app."""

    PATH = "/servicesNS/nobody/adversarial/storage/passwords"
    APP_PATH = "/services/apps/local/adversarial"
    ACTION_PATH = "/services/alerts/alert_actions/"
    SYSTEM_TOKEN = "system-token"
    BROKER = {
        "/services/adversarial/settings": broker.handle_settings,
        "/services/adversarial/send": broker.handle_send,
    }

    def __init__(self):
        # Map of "<realm>:<user>:" to the stored text.
        self.entries = {}
        # The `configured` value of the last POST to the app endpoint.
        self.configured = None
        # The session keys that splunkd lets use the secret store, the keys
        # with write permission on the app, and the keys with read permission
        # on the alert actions. None means every key.
        self.store_keys = None
        self.writer_keys = None
        self.action_keys = None

    def install(self, rest):
        # The test replaces the transport, and keeps the session key.
        def call(method, path, fields=None, timeout=None):
            return self.call(method, path, fields, rest.session_key)

        rest._call = call  # noqa: SLF001
        return rest

    @staticmethod
    def allows(keys, key):
        return keys is None or key in keys

    def call(self, method, path, fields=None, session_key=None):
        base, _, query = path.partition("?")
        if base in self.BROKER:
            return self.broker(self.BROKER[base], method, query, fields, session_key)
        if base == self.APP_PATH:
            if method == "GET":
                return {"entry": [{"acl": {
                    "can_write": self.allows(self.writer_keys, session_key)}}]}
            if not self.allows(self.writer_keys, session_key) and session_key != self.SYSTEM_TOKEN:
                raise SplunkRestError("POST %s returned HTTP 403: no" % path, 403)
            self.configured = fields["configured"]
            return {}
        if base.startswith(self.ACTION_PATH):
            if not self.allows(self.action_keys, session_key):
                raise SplunkRestError("GET %s returned HTTP 404: not found" % path, 404)
            return {"entry": [{}]}
        if not self.allows(self.store_keys, session_key) and session_key != self.SYSTEM_TOKEN:
            raise SplunkRestError("%s %s returned HTTP 403: no" % (method, path), 403)
        if base == self.PATH:
            if method == "GET":
                return {"entry": [self._entry(name) for name in sorted(self.entries)]}
            name = "%s:%s:" % (fields["realm"], fields["name"])
            if name in self.entries:
                raise SplunkRestError("POST %s returned HTTP 409: exists" % path)
            self.entries[name] = fields["password"]
            return {}
        name = urllib.parse.unquote(base[len(self.PATH) + 1:])
        if name not in self.entries:
            raise SplunkRestError("%s %s returned HTTP 404: not found" % (method, path), 404)
        if method == "GET":
            return {"entry": [self._entry(name)]}
        if method == "DELETE":
            del self.entries[name]
            return {}
        self.entries[name] = fields["password"]
        return {}

    def broker(self, handler, method, query, fields, session_key):
        """Run a broker handler, as splunkd does with `passSystemAuth`."""
        request = {
            "method": method,
            "query": urllib.parse.parse_qsl(query),
            "form": sorted((fields or {}).items()),
            "session": {"authtoken": session_key},
            "system_authtoken": self.SYSTEM_TOKEN,
            "server": {"rest_uri": "https://127.0.0.1:8089"},
        }
        answer = broker.respond(
            request, handler, lambda uri, key: self.install(SplunkRest(uri, key))
        )
        if answer["status"] != 200:
            raise SplunkRestError(
                "%s returned HTTP %s: %s" % (method, answer["status"], json.dumps(answer["payload"])),
                answer["status"],
            )
        return answer["payload"]

    def _entry(self, name):
        realm, username, _ = name.split(":")
        return {"content": {"realm": realm, "username": username,
                            "clear_password": self.entries[name]}}


@pytest.fixture
def splunkd(monkeypatch):
    """Make every SplunkRest that the action builds talk to one FakeSplunkd."""
    fake = FakeSplunkd()

    def factory(server_uri, session_key=None, app="adversarial"):
        return fake.install(SplunkRest(server_uri, session_key, app))

    monkeypatch.setattr(alert, "SplunkRest", factory)
    return fake


def rest_for(fake):
    return fake.install(SplunkRest("https://127.0.0.1:8089", "key"))


def payload(**configuration):
    """A payload from Splunk, with a session key and no credentials."""
    config = {"title": "Splunk alert: test", "add_comment": "0", "info_trigger_time": "1"}
    config.update(configuration)
    return {
        "server_uri": "https://127.0.0.1:8089",
        "session_key": "key",
        "result": {},
        "configuration": config,
    }


# -- the layout ---------------------------------------------------------------


def test_the_config_entry_holds_no_secret():
    fake = FakeSplunkd()
    rest = rest_for(fake)
    rest.write_client_secret("arm_sa_a", "arm_sk_a")
    rest.write_config(BASE_URL, "arm_sa_a")

    assert json.loads(fake.entries["adversarial:config:"]) == {
        "base_url": BASE_URL,
        "client_id": "arm_sa_a",
    }
    assert fake.entries["adversarial:secret_arm_sa_a:"] == "arm_sk_a"
    assert rest.read_client_secret("arm_sa_a") == "arm_sk_a"


def test_a_new_secret_drops_the_cached_token_of_that_client():
    fake = FakeSplunkd()
    rest = rest_for(fake)
    SecretStoreTokenCache(rest, "arm_sa_a").save({"access_token": "a"})
    SecretStoreTokenCache(rest, "arm_sa_b").save({"access_token": "b"})

    rest.write_client_secret("arm_sa_a", "arm_sk_new")

    assert SecretStoreTokenCache(rest, "arm_sa_a").load() is None
    assert SecretStoreTokenCache(rest, "arm_sa_b").load() == {"access_token": "b"}


def test_clear_token_caches_removes_every_pair():
    fake = FakeSplunkd()
    rest = rest_for(fake)
    rest.write_client_secret("arm_sa_a", "arm_sk_a")
    SecretStoreTokenCache(rest, "arm_sa_a").save({"access_token": "a"})
    SecretStoreTokenCache(rest, "arm_sa_b").save({"access_token": "b"})

    assert rest.clear_token_caches() == 2
    assert list(fake.entries) == ["adversarial:secret_arm_sa_a:"]
    assert rest.stored_client_ids() == ["arm_sa_a"]


# -- the settings of an alert -------------------------------------------------


def store_default(fake, client_id="arm_sa_a", secret="arm_sk_a", base_url=BASE_URL):
    rest = rest_for(fake)
    rest.write_client_secret(client_id, secret)
    rest.write_config(base_url, client_id)


ACTION = "adversarial_incident"


def connect(fake, **configuration):
    """Connect as the alert owner, with the session key "key"."""
    return alert.connect(payload(**configuration), ACTION)


def test_an_alert_uses_the_stored_default_account(splunkd, client):
    store_default(splunkd)
    created, code = connect(splunkd)

    assert code == alert.OK
    assert isinstance(created, alert.BrokerClient)
    used = FakeClient.instances[-1]
    assert (used.base_url, used.client_id, used.client_secret) == (BASE_URL, "arm_sa_a", "arm_sk_a")


def test_an_owner_without_secret_store_access_creates_a_record(splunkd, client):
    """The customer case: the owner has no list_storage_passwords. Only the
    system token of the broker reads the store."""
    store_default(splunkd)
    splunkd.store_keys = set()

    created, code = connect(splunkd)
    answer = created.create_incident({"title": "t"})
    created.add_incident_comment("INC-00042", "c")

    assert code == alert.OK
    assert answer["incident"]["id"] == "INC-00042"
    assert [r for used in FakeClient.instances for r in used.records] == [{"title": "t"}]
    assert [c for used in FakeClient.instances for c in used.comments] == [("INC-00042", "c")]
    assert created.token_source == "client_credentials"


def test_an_owner_who_may_not_read_the_action_gets_exit_code_2(splunkd, client, capsys):
    store_default(splunkd)
    splunkd.action_keys = set()

    created, code = connect(splunkd)

    assert (created, code) == (None, alert.EXIT_VALIDATION_FAILED)
    assert "read permission on adversarial_incident" in capsys.readouterr().err
    assert FakeClient.instances == []


def test_an_overriding_client_id_uses_its_own_secret(splunkd, client):
    store_default(splunkd)
    rest_for(splunkd).write_client_secret("arm_sa_b", "arm_sk_b")

    _, code = connect(splunkd, client_id="arm_sa_b")

    assert code == alert.OK
    used = FakeClient.instances[-1]
    assert (used.client_id, used.client_secret) == ("arm_sa_b", "arm_sk_b")


def test_an_overriding_client_id_without_a_secret_fails_validation(splunkd, client, capsys):
    """An override never uses the secret of the default account."""
    store_default(splunkd)
    adversarial_incident = __import__("adversarial_incident")

    code = adversarial_incident.send(payload(client_id="arm_sa_b", source="SIEM"))

    assert code == alert.EXIT_VALIDATION_FAILED
    assert "no client secret for arm_sa_b" in capsys.readouterr().err
    assert FakeClient.instances == []


def test_a_secret_goes_only_to_its_stored_url(splunkd, client, capsys):
    """An alert author cannot send a stored secret to a host of their choice."""
    store_default(splunkd)

    created, code = connect(splunkd, base_url="https://attacker.example/api")

    assert (created, code) == (None, alert.EXIT_VALIDATION_FAILED)
    assert "not the API URL stored for arm_sa_a" in capsys.readouterr().err
    assert FakeClient.instances == []


def test_an_added_client_uses_the_url_stored_with_it(splunkd, client):
    store_default(splunkd)
    other = "https://api.other.example/api"
    broker.add_client(rest_for(splunkd), {
        "client_id": "arm_sa_b", "client_secret": "arm_sk_b", "base_url": other})

    _, code = connect(splunkd, client_id="arm_sa_b", base_url=other)

    assert code == alert.OK
    assert (FakeClient.instances[-1].base_url, FakeClient.instances[-1].client_secret) == (
        other, "arm_sk_b")


def test_each_client_gets_its_own_token_cache(splunkd, client):
    store_default(splunkd)
    rest_for(splunkd).write_client_secret("arm_sa_b", "arm_sk_b")

    connect(splunkd)
    connect(splunkd, client_id="arm_sa_b")

    assert [used.cache.username for used in FakeClient.instances] == [
        "token_arm_sa_a", "token_arm_sa_b"]


def test_an_api_failure_comes_back_with_its_exit_code(splunkd, client):
    store_default(splunkd)
    client["create_error"] = alert.ApiError(403, "no incidents:write", BASE_URL)
    created, _ = connect(splunkd)

    _, code = alert.submit(created.create_incident, {"title": "t"}, "incident")

    assert code == alert.EXIT_FORBIDDEN


# -- the settings endpoint ----------------------------------------------------


def settings(fake, key="key", **fields):
    """POST to the settings endpoint as the user with `key`."""
    rest = fake.install(SplunkRest("https://127.0.0.1:8089", key))
    return rest._call("POST", "/services/adversarial/settings", fields)  # noqa: SLF001


def test_a_user_with_write_permission_on_the_app_configures_it():
    """The person who configures holds no secret store capability."""
    fake = FakeSplunkd()
    fake.store_keys = set()

    view = settings(fake, base_url=BASE_URL, client_id="arm_sa_a", client_secret="arm_sk_a")

    assert fake.entries["adversarial:secret_arm_sa_a:"] == "arm_sk_a"
    assert fake.configured == "1"
    assert view["client_id"] == "arm_sa_a"
    assert "arm_sk_a" not in json.dumps(view)


def test_a_user_without_write_permission_on_the_app_cannot_configure_it():
    fake = FakeSplunkd()
    fake.writer_keys = set()

    with pytest.raises(SplunkRestError, match="HTTP 403"):
        settings(fake, base_url=BASE_URL, client_id="arm_sa_a", client_secret="arm_sk_a")
    assert fake.entries == {}


def test_a_new_api_url_needs_the_secret_again():
    fake = FakeSplunkd()
    store_default(fake)

    with pytest.raises(SplunkRestError, match="needs the secret again"):
        settings(fake, base_url="https://attacker.example/api")
    assert json.loads(fake.entries["adversarial:config:"])["base_url"] == BASE_URL


def test_the_same_settings_keep_the_stored_secret():
    fake = FakeSplunkd()
    store_default(fake)

    settings(fake, base_url=BASE_URL, client_id="arm_sa_a")

    assert fake.entries["adversarial:secret_arm_sa_a:"] == "arm_sk_a"


def test_a_new_proxy_needs_the_proxy_password_again():
    fake = FakeSplunkd()
    rest = rest_for(fake)
    rest.write_client_secret("arm_sa_a", "arm_sk_a")
    rest.write_proxy_password("pw")
    rest.write_config(BASE_URL, "arm_sa_a", "http://proxy:3128", "splunk")

    with pytest.raises(SplunkRestError, match="password of the proxy user"):
        settings(fake, proxy_url="http://attacker:3128")
    settings(fake, proxy_url="http://proxy:3128")
    assert fake.entries["adversarial:proxy_password:"] == "pw"


def test_an_http_api_url_needs_the_secret_for_a_new_proxy():
    """Over http:// the proxy sees the client secret."""
    fake = FakeSplunkd()
    store_default(fake, base_url="http://api.example.test/api")

    with pytest.raises(SplunkRestError, match="needs the secret again"):
        settings(fake, proxy_url="http://attacker:3128")


def test_the_view_shows_no_secret():
    fake = FakeSplunkd()
    store_default(fake)
    broker.add_client(rest_for(fake), {"client_id": "arm_sa_b", "client_secret": "arm_sk_b"})

    view = rest_for(fake)._call("GET", "/services/adversarial/settings")  # noqa: SLF001

    assert [c["client_id"] for c in view["clients"]] == ["arm_sa_a", "arm_sa_b"]
    assert "arm_sk" not in json.dumps(view)


def test_the_default_client_cannot_be_removed():
    fake = FakeSplunkd()
    store_default(fake)

    with pytest.raises(SplunkRestError, match="default client"):
        settings(fake, operation="remove_client", client_id="arm_sa_a")


# -- configure_credentials.py -------------------------------------------------


def options(*argv):
    return configure_credentials.parse_arguments(list(argv) + ["--splunk-password", "x"])


def test_the_script_stores_the_default_account_and_its_secret_apart():
    fake = FakeSplunkd()
    rest = rest_for(fake)
    code = configure_credentials.run(rest, options(
        "--base-url", BASE_URL, "--client-id", "arm_sa_a", "--client-secret", "arm_sk_a"))

    assert code == 0
    assert "client_secret" not in json.loads(fake.entries["adversarial:config:"])
    assert fake.entries["adversarial:secret_arm_sa_a:"] == "arm_sk_a"


def test_the_script_marks_the_app_configured():
    """Splunk then stops opening the setup page when a user opens the app."""
    fake = FakeSplunkd()
    configure_credentials.run(rest_for(fake), options(
        "--base-url", BASE_URL, "--client-id", "arm_sa_a", "--client-secret", "arm_sk_a"))
    assert fake.configured == "1"


def test_add_client_needs_the_default_settings_first(capsys):
    """The API URL of an added client defaults to the stored API URL."""
    fake = FakeSplunkd()
    code = configure_credentials.run(rest_for(fake), options(
        "--add-client", "--client-id", "arm_sa_b", "--client-secret", "arm_sk_b"))

    assert code == 2
    assert "Store the default settings first." in capsys.readouterr().err
    assert fake.entries == {}
    assert fake.configured is None


def test_add_client_keeps_the_default_account():
    fake = FakeSplunkd()
    store_default(fake)
    code = configure_credentials.run(rest_for(fake), options(
        "--add-client", "--client-id", "arm_sa_b", "--client-secret", "arm_sk_b"))

    assert code == 0
    assert json.loads(fake.entries["adversarial:config:"])["client_id"] == "arm_sa_a"
    assert fake.entries["adversarial:secret_arm_sa_b:"] == "arm_sk_b"


def test_remove_client_deletes_its_secret_and_token():
    fake = FakeSplunkd()
    rest = rest_for(fake)
    rest.write_client_secret("arm_sa_b", "arm_sk_b")
    SecretStoreTokenCache(rest, "arm_sa_b").save({"access_token": "b"})

    assert configure_credentials.run(rest, options("--remove-client", "arm_sa_b")) == 0
    assert fake.entries == {}


def test_show_never_prints_a_secret(capsys):
    fake = FakeSplunkd()
    store_default(fake)
    assert configure_credentials.run(rest_for(fake), options("--show")) == 0
    output = capsys.readouterr().out
    assert "arm_sa_a" in output
    assert "arm_sk_a" not in output


def test_a_refused_settings_request_gives_a_message_and_not_a_traceback(monkeypatch, capsys):
    def refuse(_options):
        rest = SplunkRest("https://127.0.0.1:8089", "key")

        def call(method, path, fields=None):
            raise SplunkRestError(
                'GET %s returned HTTP 403: {"error": "Your Splunk user needs write '
                'permission on the adversarial app."}' % path, 403)

        rest._call = call  # noqa: SLF001
        return rest

    monkeypatch.setattr(configure_credentials, "connect", refuse)
    assert configure_credentials.main(["--show", "--splunk-password", "x"]) == 1
    assert capsys.readouterr().err == (
        "Your Splunk user needs write permission on the adversarial app.\n")
