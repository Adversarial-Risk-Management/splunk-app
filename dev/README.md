# Development helpers

These scripts help you test the app on a workstation. They are not part of the
Splunk app.

## App icons

The app holds five icons. They come from the Adversarial brand mark at
https://static.adversarial.com/adversarial_mark.png:

| Path | Size | Where Splunk shows it |
| --- | --- | --- |
| `adversarial/static/appIcon.png` | 36 x 36 | App list |
| `adversarial/static/appIcon_2x.png` | 72 x 72 | The same, high density |
| `adversarial/static/appIconAlt.png` | 36 x 36 | App rail, the bar on the left |
| `adversarial/static/appIconAlt_2x.png` | 72 x 72 | The same, high density |
| `adversarial/appserver/static/appIcon.png` | 36 x 36 | The alert action list |

The app rail reads the `appIconAlt` files, and the app list reads the `appIcon`
files. An app without the `appIconAlt` files gets a letter in the app rail,
because Splunk answers the request with an empty image. This app holds the same
icon in both sets.

For the alert action icon, Splunk recommends a 48 x 48 PNG file. See
[Create a custom alert action](https://dev.splunk.com/enterprise/docs/devtools/customalertactions/configappcaa).

The mark is a black circle with the letter cut out of it. Splunk puts the app
icon on dark chrome, which shows through the cut and hides the letter. The icons
therefore hold white behind the mark. The icon is then a full square, like the
icon of the other Splunk apps.

Splunk sends an icon with a cache time of one year, and Splunk Web keeps its own
copy. After you copy new icons into a running container, restart Splunk Web and
then do a hard reload in the browser:

    docker exec so1 /opt/splunk/bin/splunk restart splunkweb

The restart takes about 4 seconds. It does not stop the indexer or the
scheduler. `dev/install.sh` restarts all of Splunk, so it needs no extra step.

## `make_sample_data.py`

Write sample events as JSON lines. The script takes the name of a dataset.

    python3 dev/make_sample_data.py auth > /tmp/demo_auth.log
    python3 dev/make_sample_data.py posture > /tmp/demo_posture.log

| Dataset | Events | Content | Example alert |
| --- | --- | --- | --- |
| `auth` | 377 | Authentication events over the last hour. One host holds 137 failed logins from one address. | The detection, which creates an incident |
| `posture` | 124 | Endpoint check-in events over the last two days, for 62 endpoints. Seven endpoints report no endpoint agent. | The posture search, which creates a risk |

## `load_sample_data.sh`

Build the sample events, copy them into the Splunk container and index them
into the `main` index. The source type of a dataset is `demo:<dataset>`. Run
the script again before a new demo, because the events must be recent.

    dev/load_sample_data.sh              # both datasets
    dev/load_sample_data.sh posture      # one dataset

## `api_report.py`

Read the Adversarial API and print the result as text. The demo script uses it
to show the records that Splunk created. The script needs the values of `.env`
in the environment:

    set -a; source .env; set +a

| Command | Result |
| --- | --- |
| `whoami` | The identity of the service account |
| `sources` | The incident sources of the organization |
| `risk-sources` | The risk sources of the organization |
| `latest [n]` | The newest incidents, one for each line |
| `risks [n]` | The newest risks, one for each line |
| `show INC-00001` | One incident, with its description and its comments |
| `show-risk RSK-00001` | One risk, with its score, its description and its comments |
| `count` | The number of incidents |

The API reads a record ID in the display form, `INC-00001` or `RSK-00001`, as
well as the bare number, `1`. The prefix is not case sensitive, and the zeros
in front are optional. Both record types read the same forms, so `show 1` and
`show-risk 1` also work.

## `age_token_cache.py`

Move the expiry time of the cached access token to a point inside the refresh
margin. The next alert then uses the refresh token. Run it on the Splunk
server.

    $SPLUNK_HOME/bin/splunk cmd python3 age_token_cache.py

## `package.sh`

Build the installable app archive in `dist/`.

    dev/package.sh

## `install.sh`

Build the archive, copy it into a local Splunk container and restart Splunk.
The script reads the settings from `.env`.

    dev/install.sh

## `proxy_e2e.sh`

Test the proxy setting end to end. The script starts `dev/proxy/compose.yaml`:
Splunk on a Docker network with no route out, an HTTP proxy with a user and a
password, and a TLS front for the API as `https://api.test:8443`. Only the
proxy can reach the API. The script installs the app and checks that:

1. Splunk cannot reach the API directly.
2. With no proxy setting, an alert stops with exit code 5 and creates nothing.
3. With a wrong proxy password, the proxy refuses the tunnel, and the alert
   stops with exit code 5.
4. With the proxy setting, an alert creates 2 incidents over HTTPS, and the
   proxy log shows each `CONNECT` tunnel.
5. With an `http://` API URL, the proxy log shows each forwarded request.

The API must listen on port 8080 of the workstation, on `0.0.0.0`. The script
reads `.env`. `--keep` keeps the containers, and Splunk Web stays at
`http://localhost:8889`.

    dev/proxy_e2e.sh
    dev/proxy_e2e.sh --keep

## `rbac_e2e.sh`

Test the app for users that are not administrators. The script uses the Splunk
container of `install.sh`, with the app installed. It makes a configurer with
the `power` role and an alert owner with a role that inherits `user`. Neither
holds a capability of the secret store, and the test changes no role for the
app. It checks that:

1. Neither user can read the secret store directly.
2. The owner cannot change the settings of the app.
3. The configurer stores the settings and runs `--verify` through the app.
4. A change of the API URL without the client secret is refused.
5. An ad-hoc `sendalert` search of the owner creates an incident.
6. A saved alert of the owner, started by hand, creates an incident, and the
   app stores the access token.
7. A scheduled alert of the owner creates an incident.

The script removes the role, the users and the alerts at the end. The API must
listen on port 8080 of the workstation, on `0.0.0.0`.

    dev/rbac_e2e.sh

## `demo.sh`

Run the command line demo. Each scenario shows one part of the feature, with
the log lines of the alert action and the record that the API holds.

    dev/demo.sh --list
    dev/demo.sh all
    dev/demo.sh schedule

`DEMO.md` holds the setup steps and a table of the scenarios.
