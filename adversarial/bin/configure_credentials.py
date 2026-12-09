#!/usr/bin/env python
"""Command-line setup for the Adversarial app.

The app needs the URL of your Adversarial API and the credentials of a
credential service account. The setup page in the app writes those values, and
this script does the same work from a shell. Use it for a scripted install.

Splunk keeps the values encrypted in the secret store. The script sends them
to the endpoint `/services/adversarial/settings` of the app, which writes the
secret store with the system token. The Splunk user needs write permission on
the app, and no secret store capability. See `adversarial_broker.py`.

Examples
--------
Store the settings:

    $SPLUNK_HOME/bin/splunk cmd python3 configure_credentials.py \\
        --base-url https://api.adversarial.com/api \\
        --client-id arm_sa_... --client-secret arm_sk_...

Store the secret of another service account, with the API URL of its
organization. An alert then sends to it when its `param.client_id` names that
client ID. Without `--base-url`, the account uses the default API URL:

    $SPLUNK_HOME/bin/splunk cmd python3 configure_credentials.py \\
        --add-client --client-id arm_sa_... --client-secret arm_sk_... \\
        --base-url https://api.adversarial.com/api

Send the requests to the API through an HTTP proxy. The proxy user and
password are optional. Give only the proxy options to change only the proxy,
and `--no-proxy` to remove it:

    $SPLUNK_HOME/bin/splunk cmd python3 configure_credentials.py \\
        --proxy-url http://proxy.example.com:3128 \\
        --proxy-user splunk --proxy-password ...

Show the stored settings. The script never prints a secret:

    $SPLUNK_HOME/bin/splunk cmd python3 configure_credentials.py --show

Check the credentials against the API, without creating a record. The check
names the roles of the service account and the alert actions it can run.
`--require` names the actions that must work, and the check fails without
them:

    $SPLUNK_HOME/bin/splunk cmd python3 configure_credentials.py --verify \\
        --require incident,risk,tags

The script reads the Splunk user name and password from the `--splunk-user` and
`--splunk-password` options, or from the SPLUNK_USERNAME and SPLUNK_PASSWORD
environment variables.
"""

import argparse
import getpass
import json
import os
import sys

from splunk_rest import SETTINGS_PATH, SplunkRest, SplunkRestError

DEFAULT_MANAGEMENT_URI = "https://localhost:8089"

# What each alert action needs. The permission covers the create request and
# the follow-up comment. `tags` is the `param.tags` setting of either action.
REQUIREMENTS = {
    "incident": ("adversarial_incident", "incidents:write"),
    "risk": ("adversarial_risk", "risks:write"),
    "tags": ("param.tags", "tags:read"),
}


def parse_arguments(argv):
    parser = argparse.ArgumentParser(
        description="Store or check the Adversarial API settings for this app."
    )
    parser.add_argument("--base-url", default=os.environ.get("ADVERSARIAL_BASE_URL"),
                        help="API base URL, for example https://api.adversarial.com/api")
    parser.add_argument("--client-id", default=os.environ.get("ADVERSARIAL_CLIENT_ID"),
                        help="Service account client ID (arm_sa_...)")
    parser.add_argument("--client-secret", default=os.environ.get("ADVERSARIAL_CLIENT_SECRET"),
                        help="Service account client secret (arm_sk_...)")
    parser.add_argument("--proxy-url", default=os.environ.get("ADVERSARIAL_PROXY_URL"),
                        help="HTTP proxy for the API requests, for example "
                             "http://proxy.example.com:3128")
    parser.add_argument("--proxy-user", default=os.environ.get("ADVERSARIAL_PROXY_USER"),
                        help="User name for the proxy, if the proxy needs one")
    parser.add_argument("--proxy-password",
                        default=os.environ.get("ADVERSARIAL_PROXY_PASSWORD"),
                        help="Password of the proxy user")
    parser.add_argument("--no-proxy", action="store_true",
                        help="Remove the stored proxy, so the requests go directly to the API.")
    parser.add_argument("--management-uri", default=DEFAULT_MANAGEMENT_URI,
                        help="Splunk management URI (default: %s)" % DEFAULT_MANAGEMENT_URI)
    parser.add_argument("--splunk-user", default=os.environ.get("SPLUNK_USERNAME", "admin"))
    parser.add_argument("--splunk-password", default=os.environ.get("SPLUNK_PASSWORD"))
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--show", action="store_true", help="Show the stored settings and exit.")
    action.add_argument("--verify", action="store_true",
                        help="Request a token for the default client, or for --client-id, "
                             "and report what it may do.")
    action.add_argument("--add-client", action="store_true",
                        help="Store the secret of another service account, for alerts that "
                             "set param.client_id.")
    action.add_argument("--remove-client", metavar="CLIENT_ID",
                        help="Remove the stored secret and token of one service account.")
    action.add_argument("--clear-token-cache", action="store_true",
                        help="Remove every cached OAuth token pair.")
    parser.add_argument("--require", default="",
                        help="With --verify: a comma-separated list of %s that must work."
                             % ", ".join(sorted(REQUIREMENTS)))
    return parser.parse_args(argv)


def requirements(text):
    """Parse the --require list. Raises ValueError for an unknown name."""
    names = [name.strip().lower() for name in text.split(",") if name.strip()]
    unknown = [name for name in names if name not in REQUIREMENTS]
    if unknown:
        raise ValueError("Unknown --require value: %s. Use %s."
                         % (", ".join(unknown), ", ".join(sorted(REQUIREMENTS))))
    return names


def connect(options):
    """Log in to the Splunk management API and return a client."""
    password = options.splunk_password
    if not password:
        password = getpass.getpass("Password for Splunk user %s: " % options.splunk_user)
    rest = SplunkRest(options.management_uri)
    rest.login(options.splunk_user, password)
    return rest


def refusal(error):
    """Return the message of a refused settings request."""
    text = str(error)
    try:
        return json.loads(text[text.index("{"):])["error"]
    except (ValueError, KeyError, TypeError):
        return text


def settings(rest, operation=None, **fields):
    """Call the settings endpoint. GET without an operation, else POST."""
    if operation is None:
        return rest._call("GET", SETTINGS_PATH)  # noqa: SLF001
    fields["operation"] = operation
    return rest._call(  # noqa: SLF001
        "POST", SETTINGS_PATH, {name: value for name, value in fields.items() if value is not None}
    )


def show(rest):
    view = settings(rest)
    if not view.get("configured"):
        print("The app has no stored settings.")
        return 1
    print("base_url:        %s" % view["base_url"])
    print("default client:  %s" % view["client_id"])
    print("proxy:           %s" % (view["proxy_url"] or "(none)"))
    if view["proxy_user"]:
        password = "stored" if view["proxy_password_stored"] else "MISSING"
        print("proxy user:      %s (password %s)" % (view["proxy_user"], password))
    for client in view["clients"]:
        print("stored secret:   %s -> %s" % (client["client_id"], client["base_url"]))
    if view["client_id"] not in [client["client_id"] for client in view["clients"]]:
        print("warning:         the default client has no stored secret.")
    print("token caches:    %d" % view["token_caches"])
    return 0


def verify(rest, options):
    """Exchange a stored secret for a token and report what the account may do.

    The endpoint sends the requests, so the secret never leaves Splunk.
    """
    answer = settings(rest, "verify", client_id=options.client_id, base_url=options.base_url)
    for level, message in answer.get("log") or []:
        print("%s %s" % (level, message))
    if not answer.get("ok"):
        error = answer.get("error") or {}
        detail = error.get("message") or "HTTP %s from %s: %s" % (
            error.get("status"), error.get("url"), (error.get("body") or "")[:400])
        print("The check failed: %s" % detail, file=sys.stderr)
        return 1
    if answer.get("proxy_url"):
        print("Proxy: %s" % answer["proxy_url"])
    identity = answer["identity"]
    print("The credentials work. The service account is %s (%s), client %s."
          % (identity.get("first_name"), identity.get("email"), answer["client_id"]))
    print("Roles: %s" % (", ".join(answer["roles"]) or "(none)"))
    return report_permissions(set(answer["permissions"]), requirements(options.require))


def report_permissions(granted, required=()):
    """Print what the service account may do.

    `required` names entries of REQUIREMENTS that must work. Returns 1 when one
    of them is missing. Without `required`, returns 1 only when the account can
    run no alert action.
    """
    for name in sorted(REQUIREMENTS):
        what, permission = REQUIREMENTS[name]
        state = "ready" if permission in granted else "MISSING"
        print("%-21s %-8s (%s)" % (what, state, permission))
    failed = [name for name in required if REQUIREMENTS[name][1] not in granted]
    if failed:
        print("The service account lacks what --require names: %s."
              % ", ".join(failed), file=sys.stderr)
        return 1
    actions = [name for name in ("incident", "risk") if REQUIREMENTS[name][1] in granted]
    if not actions:
        print("The service account can run no alert action. Give it the Incident Editor "
              "or the Risk Editor role.", file=sys.stderr)
        return 1
    return 0


def store(rest, options):
    """Store the default settings or, with --add-client, one more account.

    An option that the command does not give keeps its stored value, so only
    proxy options change only the proxy.
    """
    if options.add_client:
        missing = [name for name, value in (("--client-id", options.client_id),
                                            ("--client-secret", options.client_secret))
                   if not value]
        if missing:
            print("Give a value for: %s" % ", ".join(missing), file=sys.stderr)
            return 2
        settings(rest, "add_client", client_id=options.client_id,
                 client_secret=options.client_secret, base_url=options.base_url)
        print("The secret of %s is stored. An alert uses it when param.client_id names it."
              % options.client_id)
        return 0
    view = settings(rest, "save", base_url=options.base_url, client_id=options.client_id,
                    client_secret=options.client_secret, proxy_url=options.proxy_url,
                    proxy_user=options.proxy_user, proxy_password=options.proxy_password,
                    no_proxy="1" if options.no_proxy else None)
    if view["proxy_url"]:
        print("The requests go through the proxy %s." % view["proxy_url"])
    elif options.no_proxy:
        print("The requests go directly to the API.")
    print("The settings are stored. Default client ID: %s" % view["client_id"])
    return 0


def run(rest, options):
    """Run the command. Returns an exit code: 2 when the app refuses a value."""
    try:
        return run_command(rest, options)
    except SplunkRestError as error:
        if error.status != 400:
            raise
        print(refusal(error), file=sys.stderr)
        return 2


def run_command(rest, options):
    if options.clear_token_cache:
        print("Removed %d cached token pairs." % settings(rest, "clear_tokens")["removed"])
        return 0
    if options.remove_client:
        settings(rest, "remove_client", client_id=options.remove_client)
        print("Removed the secret and the cached token of %s." % options.remove_client)
        return 0
    if options.show:
        return show(rest)
    if options.verify:
        return verify(rest, options)
    return store(rest, options)


def main(argv):
    options = parse_arguments(argv)
    try:
        requirements(options.require)
    except ValueError as error:
        print(error, file=sys.stderr)
        return 2
    try:
        rest = connect(options)
    except SplunkRestError as error:
        print("Could not log in to Splunk: %s" % error, file=sys.stderr)
        return 1
    try:
        return run(rest, options)
    except SplunkRestError as error:
        if error.status == 403:
            print(refusal(error), file=sys.stderr)
            return 1
        print("The settings endpoint of the app failed: %s" % error, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
