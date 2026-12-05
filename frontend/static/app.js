// ─── API URL ──────────────────────────────────────────────────────────────
// Update RENDER_API_BASE when you deploy to Render.
const RENDER_API_BASE = 'https://cyberguard-api-grx6.onrender.com';

function resolveScanApiUrl() {
  const custom = localStorage.getItem('API_URL');
  if (custom) return custom.replace(/\/$/, '') + '/api/scan';
  const { protocol, hostname, origin } = window.location;
  if (protocol === 'file:') return 'http://127.0.0.1:5000/api/scan';
  if (hostname === 'localhost' || hostname === '127.0.0.1') return `${origin}/api/scan`;
  return `${RENDER_API_BASE}/api/scan`;
}

async function fetchWithTimeout(url, options, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function requestScan(apiUrl, payload, onWarmingUp) {
  const options = {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  };
  if (payload.probe_http) return fetchWithTimeout(apiUrl, options, 20000);

  try {
    return await fetchWithTimeout(apiUrl, options, 12000);
  } catch {
    onWarmingUp();
    return fetchWithTimeout(apiUrl, options, 60000);
  }
}

const resultContainer = document.getElementById('result-container');

document.getElementById('scan-form').addEventListener('submit', async (e) => {
  e.preventDefault();

  const loading = document.getElementById('loading');
  const loadingText = document.querySelector('.loading-text');
  const payload = {
    url: e.target.elements.url.value,
    probe_http: e.target.elements.probe_http.checked,
  };
  const apiUrl = resolveScanApiUrl();

  loading.style.display = 'flex';
  loadingText.textContent = 'ANALYZING THREATS...';
  resultContainer.hidden = true;

  try {
    const resp = await requestScan(apiUrl, payload, () => {
      loadingText.textContent = 'WARMING UP API...';
    });

    if (!resp.ok) throw Error(`HTTP error ${resp.status}`);
    renderResult(await resp.json());
  } catch (err) {
    console.error(err);
    renderError(err, apiUrl);
  } finally {
    loading.style.display = 'none';
    loadingText.textContent = 'ANALYZING THREATS...';
  }
});

function reportElement(tag, className = '', text = '') {
  const node = document.createElement(tag);
  node.className = className;
  node.textContent = text;
  return node;
}

function showReport(card) {
  resultContainer.replaceChildren(card);
  resultContainer.hidden = false;
}

function renderError(error, apiUrl) {
  const timedOut = error.name === 'AbortError';
  const card = reportElement('div', 'card error-card');
  card.append(
    reportElement('p', 'error-title', timedOut ? 'API timed out' : 'Scan failed'),
    reportElement('code', '', error.message),
    reportElement('p', 'error-hint', timedOut
      ? 'The API took too long to respond. Wait a moment and try again.'
      : `Check that the backend is running at ${apiUrl}.`),
  );
  showReport(card);
}

function renderResult(data) {
  const card = reportElement('div', 'card');
  const header = reportElement('div', 'verdict-header');
  const [verdictClass, verdictText] = data.verdict === 'likely_safe'
    ? ['likely_safe', 'Low observed risk']
    : data.verdict === 'suspicious'
      ? ['suspicious', 'Suspicious']
      : ['likely_malicious', 'High observed risk'];
  const score = reportElement('p', 'score', 'Risk Index: ');
  score.append(reportElement('strong', '', data.risk_score), ' / 100');
  header.append(reportElement('span', `verdict ${verdictClass}`, verdictText), score);
  card.append(reportElement('div', 'scanner-line'), header);

  if (data.normalized_host) {
    const host = reportElement('p', 'score target-host', 'Target Host: ');
    host.append(reportElement('code', '', data.normalized_host));
    card.append(host);
  }

  if (data.findings?.length) {
    const findings = reportElement('ul', 'findings');
    for (const finding of data.findings) {
      const item = reportElement('li');
      item.append(reportElement('span', '', finding.message), reportElement('span', 'code', finding.code));
      findings.append(item);
    }
    card.append(findings);
  } else {
    card.append(reportElement('p', 'score no-findings', 'No heuristic or blocklist findings.'));
  }

  if (data.features) {
    const telemetry = reportElement('div', 'telemetry');
    telemetry.append(
      reportElement('h3', '', 'LEXICAL TELEMETRY'),
      reportElement('pre', '', JSON.stringify(data.features, null, 2)),
    );
    card.append(telemetry);
  }

  const probe = data.live?.probe;
  if (probe) {
    const details = reportElement('div', 'telemetry probe-result');
    details.append(reportElement('h3', '', 'HTTP REACHABILITY'));
    if (probe.ok) {
      const response = [`HTTP ${probe.status_code} from ${probe.final_host}`, `${probe.redirects} redirect(s)`];
      if (probe.content_type) response.push(probe.content_type);
      details.append(reportElement('p', 'score', response.join(' · ')));
    } else {
      const messages = new Map([
        ['disabled', 'Probe skipped: not enabled on this server.'],
        ['local_only', 'Probe skipped: available only from the local Flask app.'],
        ['blocklist_hit', 'Probe skipped: URL matched the local blocklist.'],
        ['unsupported_target', 'Probe blocked: use an HTTP(S) URL on a standard port with no credentials.'],
        ['non_public_address', 'Probe blocked: the destination must resolve only to public IPv4 addresses.'],
        ['dns_error', 'Probe failed: could not resolve the destination.'],
        ['connection_failed', 'Probe failed: could not get a verified HTTP response.'],
        ['redirect_limit', 'Probe stopped: reached the redirect limit.'],
        ['invalid_redirect', 'Probe stopped: the site returned an invalid redirect.'],
      ]);
      const reason = probe.skipped ? probe.reason : probe.error;
      details.append(reportElement('p', 'score', messages.get(reason) || 'Probe unavailable.'));
    }
    card.append(details);
  }

  if (data.scoring_note) {
    card.append(reportElement('p', 'caveat', data.scoring_note));
  }
  showReport(card);
}
