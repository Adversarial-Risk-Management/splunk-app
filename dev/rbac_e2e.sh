#!/usr/bin/env bash
# End-to-end test of the app for users that are not administrators.
#
# The test uses the local Splunk container of dev/install.sh, with the app
# installed. It makes two users with no `list_storage_passwords`, no
# `edit_storage_passwords` and no `admin_all_objects`:
#
#   configurer  the `power` role, which has write permission on the app
#   owner       a role that inherits `user`, with `schedule_search`
#
# The test changes no role of the server for the app. It then shows:
#
#   1. Neither user can read the secret store directly (HTTP 403).
#   2. The owner cannot change the settings of the app (HTTP 403).
#   3. The configurer stores the settings through the app.
#   4. A change of the API URL without the client secret is refused.
#   5. An ad-hoc `sendalert` search of the owner creates an incident.
#   6. A saved alert of the owner, started by hand, creates an incident, and
#      the app stores the access token.
#   7. A scheduled alert of the owner creates an incident.
#
# Each check counts the incidents in the API that hold a marker of this run.
#
# The script reads .env. The API must listen on port 8080 of this workstation,
# on 0.0.0.0. See DEMO.md.
#
# Usage:
#     dev/rbac_e2e.sh
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
splunk_home="/opt/splunk"

set -a
# shellcheck disable=SC1091
source "${root}/.env"
set +a

container="${SPLUNK_CONTAINER:-so1}"
role="adversarial_rbac_owner"
owner="adversarial-rbac-owner"
configurer="adversarial-rbac-configurer"
password="$(python3 -c 'import secrets; print(secrets.token_urlsafe(18))')"
saved_searches=("Adversarial RBAC test by hand" "Adversarial RBAC test scheduled")
management="https://localhost:8089"
run_id="rbac-e2e-$(date +%s)"
failures=0

step() { printf '\n== %s\n' "$*"; }
pass() { printf '   PASS: %s\n' "$*"; }
fail() { printf '   FAIL: %s\n' "$*"; failures=$((failures + 1)); }

# Call the management API in the container. The first argument is the user.
rest() {
    local who="$1"
    shift
    local secret="${password}"
    [ "${who}" = "admin" ] && secret="${SPLUNK_PASSWORD}"
    docker exec "${container}" curl -sk -u "${who}:${secret}" "$@"
}

quote() { python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1]))' "$1"; }

# Run configure_credentials.py in Splunk as the configurer.
configure() {
    docker exec --user splunk -e "SPLUNK_USERNAME=${configurer}" -e "SPLUNK_PASSWORD=${password}" \
        "${container}" "${splunk_home}/bin/splunk" cmd python3 \
        "${splunk_home}/etc/apps/adversarial/bin/configure_credentials.py" "$@"
}

cleanup() {
    for name in "${saved_searches[@]}"; do
        rest "${owner}" -X DELETE -o /dev/null \
            "${management}/servicesNS/${owner}/search/saved/searches/$(quote "${name}")" || true
    done
    for user in "${owner}" "${configurer}"; do
        rest admin -X DELETE -o /dev/null "${management}/services/authentication/users/${user}" || true
    done
    rest admin -X DELETE -o /dev/null "${management}/services/authorization/roles/${role}" || true
}
trap cleanup EXIT

count_incidents() {
    python3 "${root}/dev/api_report.py" latest 50 | grep -c -- "$1" || true
}

# Wait up to 3 minutes until the API holds an incident with the marker.
wait_for_incident() {
    local count="0"
    for _ in $(seq 1 18); do
        count="$(count_incidents "$1")"
        [ "${count}" != "0" ] && break
        sleep 10
    done
    echo "${count}"
}

# Run a `sendalert` search as the owner. Prints the action log lines.
send_alert() {
    local marker="$1"
    rest "${owner}" -o /dev/null "${management}/services/search/jobs" \
        -d exec_mode=oneshot \
        --data-urlencode "search=| makeresults | sendalert adversarial_incident param.title=\"${marker}\" param.source=\"SIEM\" param.add_comment=\"0\""
    docker exec --user splunk "${container}" sh -c "grep -la '${marker}' \
        ${splunk_home}/var/run/splunk/dispatch/*/search.log | head -1 \
        | xargs grep -a 'action=adversarial_incident'" \
        | sed -E 's/.*(STDERR -  |sendmodalert[^-]*- )//' || true
}

# Save an alert of the owner: the name, the title of the incident, the cron
# schedule.
save_alert() {
    rest "${owner}" -o /dev/null "${management}/servicesNS/${owner}/search/saved/searches" \
        -d "name=$1" -d "search=| makeresults" \
        -d is_scheduled=1 -d "cron_schedule=$3" \
        -d dispatch.earliest_time=-1m -d dispatch.latest_time=now \
        -d alert_type=always -d alert.track=0 -d actions=adversarial_incident \
        -d "action.adversarial_incident.param.title=$2" \
        -d action.adversarial_incident.param.source=SIEM \
        -d action.adversarial_incident.param.add_comment=0
}

if ! python3 "${root}/dev/api_report.py" whoami >/dev/null; then
    echo "The API is not reachable at ${ADVERSARIAL_BASE_URL}. Start it first." >&2
    exit 1
fi

step "Make the users ${configurer} (power) and ${owner} (user)"
cleanup
rest admin -o /dev/null "${management}/services/authorization/roles" \
    -d "name=${role}" -d imported_roles=user -d srchIndexesAllowed=main \
    -d capabilities=schedule_search
rest admin -o /dev/null "${management}/services/authentication/users" \
    -d "name=${owner}" -d "password=${password}" -d "roles=${role}"
rest admin -o /dev/null "${management}/services/authentication/users" \
    -d "name=${configurer}" -d "password=${password}" -d roles=power
for user in "${owner}" "${configurer}"; do
    capabilities="$(rest "${user}" "${management}/services/authentication/current-context?output_mode=json" \
        | python3 -c 'import json, sys; print(" ".join(json.load(sys.stdin)["entry"][0]["content"]["capabilities"]))')"
    case " ${capabilities} " in
        *" list_storage_passwords "* | *" edit_storage_passwords "* | *" admin_all_objects "*)
            fail "${user} holds a capability of the secret store" ;;
        *) pass "${user} holds no capability of the secret store" ;;
    esac
done

step "1. Neither user can read the secret store directly"
for user in "${owner}" "${configurer}"; do
    status="$(rest "${user}" -o /dev/null -w '%{http_code}' \
        "${management}/servicesNS/nobody/adversarial/storage/passwords?output_mode=json")"
    if [ "${status}" = "403" ]; then pass "${user}: HTTP 403"; else fail "${user}: HTTP ${status}"; fi
done

step "2. The owner cannot change the settings of the app"
status="$(rest "${owner}" -o /dev/null -w '%{http_code}' \
    "${management}/services/adversarial/settings" -d operation=save -d base_url=https://example.test)"
if [ "${status}" = "403" ]; then pass "HTTP 403"; else fail "expected HTTP 403, got ${status}"; fi

step "3. The configurer stores the settings through the app"
if configure --base-url "${ADVERSARIAL_BASE_URL_CONTAINER}" --client-id "${ADVERSARIAL_CLIENT_ID}" \
    --client-secret "${ADVERSARIAL_CLIENT_SECRET}" --no-proxy >/dev/null; then
    pass "the settings are stored"
else
    fail "the configurer could not store the settings"
fi
if configure --verify --require incident >/dev/null; then
    pass "--verify gets a token through the app"
else
    fail "--verify failed"
fi

step "4. A new API URL without the client secret is refused"
if configure --base-url https://attacker.example/api >/dev/null 2>&1; then
    fail "the app accepted a new API URL without the secret"
else
    pass "refused"
fi

step "5. An ad-hoc sendalert search of the owner creates an incident"
marker="${run_id}-sendalert"
log="$(send_alert "${marker}")"
code="$(grep -oE 'exit code=[0-9]+' <<<"${log}" | tail -1 | cut -d= -f2)"
created="$(count_incidents "${marker}")"
if [ "${code}" = "0" ] && [ "${created}" = "1" ]; then
    pass "exit code 0, and 1 incident"
else
    fail "expected exit code 0 and 1 incident, got exit code '${code}' and ${created}"
    printf '%s\n' "${log}" | sed 's/^/     /'
fi

step "6. A saved alert of the owner, started by hand, creates an incident"
marker="${run_id}-by-hand"
token_entry="${management}/servicesNS/nobody/adversarial/storage/passwords/adversarial%3Atoken_${ADVERSARIAL_CLIENT_ID}%3A"
rest admin -X DELETE -o /dev/null "${token_entry}" || true
save_alert "${saved_searches[0]}" "${marker}" "0 0 1 1 *"
rest "${owner}" -o /dev/null \
    "${management}/servicesNS/${owner}/search/saved/searches/$(quote "${saved_searches[0]}")/dispatch" \
    -d trigger_actions=1
created="$(wait_for_incident "${marker}")"
if [ "${created}" = "1" ]; then pass "1 incident"; else fail "expected 1 incident, got ${created}"; fi
status="$(rest admin -o /dev/null -w '%{http_code}' "${token_entry}?output_mode=json")"
if [ "${status}" = "200" ]; then
    pass "the app stored the access token"
else
    fail "no stored access token (HTTP ${status})"
fi

step "7. A scheduled alert of the owner creates an incident"
marker="${run_id}-scheduled"
save_alert "${saved_searches[1]}" "${marker}" "* * * * *"
created="$(wait_for_incident "${marker}")"
if [ "${created}" -ge 1 ]; then
    pass "the scheduled alert created an incident"
else
    fail "no incident after 3 minutes"
    docker exec --user splunk "${container}" sh -c \
        "grep -a 'action=adversarial_incident' ${splunk_home}/var/log/splunk/splunkd.log | tail -5" \
        | sed 's/^/     /'
fi

printf '\n'
if [ "${failures}" -eq 0 ]; then
    echo "All checks passed."
else
    echo "${failures} check(s) failed."
    exit 1
fi
