/*
 * Setup page logic for the Adversarial app.
 *
 * The page reads and saves the settings through the endpoint
 * /services/adversarial/settings of the app (bin/adversarial_broker.py). The
 * endpoint keeps the values in the Splunk secret store with the system token,
 * so the user needs write permission on the app and no secret store
 * capability. The endpoint never returns a secret, so the client secret and
 * the proxy password never travel to the browser.
 *
 * The code calls the Splunk management API through the proxy that Splunk Web
 * offers at /splunkd/__raw. It uses no library, so the page keeps working
 * across Splunk versions.
 */
(function () {
    'use strict';

    var SETTINGS_PATH = '/services/adversarial/settings';

    /* The stored settings, as the last load or save returned them. */
    var stored = {};

    /* The page URL looks like /en-US/app/<app>/<view>, so the part before
     * "/app/" is the prefix that the REST proxy needs. */
    function urlPrefix() {
        var path = window.location.pathname;
        var index = path.indexOf('/app/');
        return index > 0 ? path.slice(0, index) : '';
    }

    /* Splunk Web rejects a write without this token. The token sits in a
     * cookie whose name ends with the web port. */
    function formKey() {
        var match = document.cookie.match(/splunkweb_csrf_token_\d+=([^;]+)/);
        return match ? decodeURIComponent(match[1]) : '';
    }

    function request(method, path, fields) {
        var url = urlPrefix() + '/splunkd/__raw' + path;
        url += (url.indexOf('?') === -1 ? '?' : '&') + 'output_mode=json';
        var headers = { 'X-Requested-With': 'XMLHttpRequest' };
        var body;
        if (method !== 'GET' && method !== 'DELETE') {
            headers['Content-Type'] = 'application/x-www-form-urlencoded';
            headers['X-Splunk-Form-Key'] = formKey();
            body = Object.keys(fields || {}).map(function (name) {
                return encodeURIComponent(name) + '=' + encodeURIComponent(fields[name]);
            }).join('&');
        } else if (method === 'DELETE') {
            headers['X-Splunk-Form-Key'] = formKey();
        }
        return fetch(url, {
            method: method,
            headers: headers,
            body: body,
            credentials: 'same-origin'
        }).then(function (response) {
            return response.text().then(function (text) {
                var data = null;
                try { data = text ? JSON.parse(text) : null; } catch (error) { data = null; }
                return { status: response.status, ok: response.ok, data: data, text: text };
            });
        });
    }

    function element(id) {
        return document.getElementById(id);
    }

    function setStatus(kind, message) {
        var status = element('adversarial-status');
        if (!status) { return; }
        status.className = 'adversarial-status adversarial-' + kind;
        status.textContent = message;
    }

    /* The message of a refused request. */
    function problem(result) {
        if (result.status === 403) {
            return 'Your Splunk user needs write permission on the Adversarial app ' +
                '(Apps > Manage Apps > Permissions).';
        }
        return (result.data && result.data.error) || ('HTTP ' + result.status + ': ' + result.text);
    }

    function show(view) {
        stored = view;
        element('adversarial-base-url').value = view.base_url || '';
        element('adversarial-client-id').value = view.client_id || '';
        element('adversarial-proxy-url').value = view.proxy_url || '';
        element('adversarial-proxy-user').value = view.proxy_user || '';
    }

    /* Show what is stored, so the user can confirm the state. The answer
     * holds no secret. */
    function load() {
        return request('GET', SETTINGS_PATH).then(function (result) {
            if (!result.ok) {
                setStatus('error', 'Could not read the stored settings. ' + problem(result));
                return;
            }
            if (!result.data.configured) {
                setStatus('warn', 'The app is not set up yet. Enter the values and click Save.');
                return;
            }
            show(result.data);
            setStatus('ok', 'The app is set up. Client ID: ' + (stored.client_id || 'unknown') +
                '. Leave the secret empty to keep the stored secret.');
        }).catch(function (error) {
            setStatus('error', 'Could not reach the Splunk management API: ' + error);
        });
    }

    function save() {
        var baseUrl = element('adversarial-base-url').value.trim();
        var clientId = element('adversarial-client-id').value.trim();
        var clientSecret = element('adversarial-client-secret').value.trim();
        var proxyUrl = element('adversarial-proxy-url').value.trim();
        var proxyUser = proxyUrl ? element('adversarial-proxy-user').value.trim() : '';
        var proxyPassword = element('adversarial-proxy-password').value;

        if (!baseUrl || !clientId) {
            setStatus('error', 'Enter the API URL and the client ID.');
            return;
        }
        if (baseUrl.indexOf('http://') !== 0 && baseUrl.indexOf('https://') !== 0) {
            setStatus('error', 'The API URL must start with http:// or https://.');
            return;
        }

        if (!/^[A-Za-z0-9_]+$/.test(clientId)) {
            setStatus('error', 'The client ID holds only letters, digits and underscores.');
            return;
        }

        /* The proxy password stays apart from the URL, in the secret store. */
        if (proxyUrl && !/^https?:\/\/[^\/\s@:]+(:\d{1,5})?\/?$/.test(proxyUrl)) {
            setStatus('error', 'The proxy URL must look like http://proxy.example.com:3128, ' +
                'with no user name, password or path in it.');
            return;
        }
        setStatus('warn', 'Saving...');

        /* The endpoint checks the values again. An empty secret or proxy
         * password keeps the stored value, but only while the client ID, the
         * API URL and the proxy stay the same. */
        var fields = {
            operation: 'save',
            base_url: baseUrl,
            client_id: clientId,
            proxy_url: proxyUrl,
            proxy_user: proxyUser
        };
        if (clientSecret) { fields.client_secret = clientSecret; }
        if (proxyPassword) { fields.proxy_password = proxyPassword; }
        request('POST', SETTINGS_PATH, fields).then(function (result) {
            if (!result.ok) {
                setStatus('error', 'Could not save the settings. ' + problem(result));
                return;
            }
            show(result.data);
            element('adversarial-client-secret').value = '';
            element('adversarial-proxy-password').value = '';
            setStatus('ok', 'The settings are saved. Splunk keeps the secret encrypted.');
        }).catch(function (error) {
            setStatus('error', 'Could not save the settings: ' + error);
        });
    }

    function start() {
        var button = element('adversarial-save');
        if (!button) {
            /* The dashboard HTML panel is not in the page yet. */
            window.setTimeout(start, 200);
            return;
        }
        button.addEventListener('click', save);
        load();
    }

    start();
}());
