/**
 * Main application logic: orchestrates browser tests, import, and result merging.
 */

// Import diagnostic log (set up by inline script in index.html)
function ilog(msg) { if (window._importLog) window._importLog(msg); else console.log('[W365]', msg); }

// Render an error banner safely using textContent (no HTML injection from error strings)
function showErrorBanner(label, detail) {
    const info = document.getElementById('info-banner');
    if (!info) return;
    const textEl = info.querySelector('.info-text');
    if (!textEl) return;
    info.classList.remove('hidden');
    textEl.textContent = '';
    const strong = document.createElement('strong');
    strong.textContent = label;
    textEl.appendChild(strong);
    textEl.appendChild(document.createTextNode(' ' + detail));
}

// Global error handler — show JS errors visibly so import issues are not silent.
// Filter out cross-origin noise: browsers deliver exceptions from scripts on
// other origins (extensions, injected corporate-agent overlays, captive-portal
// interstitials, CDN scripts without crossorigin=anonymous) as the sanitised
// string "Script error." with lineno=0 and no filename. We cannot act on those,
// so suppress them from the user-facing banner but keep the console log.
window.onerror = function(msg, url, line, col, error) {
    console.error('Global error:', msg, url, line, col, error);
    const isCorsSanitised = msg === 'Script error.' && !url && !line;
    const sameOrigin = url && typeof url === 'string' && url.startsWith(window.location.origin);
    if (isCorsSanitised || (url && !sameOrigin)) {
        ilog('JS ERROR (cross-origin, suppressed): ' + msg + ' at ' + (url || '?') + ':' + (line || 0));
        return; // do not show banner for errors we cannot diagnose
    }
    ilog('JS ERROR: ' + msg + ' at ' + url + ':' + line);
    showErrorBanner('JavaScript error:', `${msg} (${url}:${line})`);
};
window.addEventListener('unhandledrejection', function(event) {
    console.error('Unhandled promise rejection:', event.reason);
    const reasonText = event.reason?.message || String(event.reason);
    ilog('ASYNC ERROR: ' + reasonText);
    showErrorBanner('Async error:', reasonText);
});

// All collected results (browser + imported)
let allResults = [];
let isRunning = false;
let _importedScanTimestamp = '';   // when the imported scanner data was captured
let _importedScanTimestampRaw = ''; // original machine-readable timestamp for round trips
let _importedMachineName = '';     // machine name from imported scanner data
let cloudPcMode = false;           // true when user toggles Cloud PC Mode
let hostType = null;               // 'cloudpc', 'avd', 'avd-arc' (hybrid), or null (determines labels)
let arcMetadata = null;            // Arc-onboarded (hybrid) host metadata, if present in the imported scan

// Map browser test IDs to their Cloud PC equivalents
const BROWSER_TO_CPC_ID = {
    // B-EP-01 has no Cloud PC equivalent: the browser test covers end-user
    // device required endpoints, while C-EP-02 covers session-host required
    // endpoints — a different list. C-EP-01 (a redundant wrapper) was removed
    // in v1.10.1, so B-EP-01 is intentionally unmapped in Cloud PC mode.
    'B-LE-01': 'C-LE-01',
    'B-LE-02': 'C-LE-02',
    'B-LE-03': 'C-LE-03',
    // Browser HTTPS timing is neither pure DNS timing nor a CNAME-chain check.
    'B-TCP-03': 'C-B-TCP-03',
    'B-TCP-04': 'C-TCP-09',
    'B-UDP-01': 'C-UDP-03',
    'B-UDP-02': 'C-UDP-04',
    'B-UDP-03': 'C-UDP-05'
};

function dedupeResultsById(results) {
    const byId = new Map();
    for (const result of results) {
        byId.set(String(result.id), result);
    }
    return Array.from(byId.values());
}

// ── B-EP-01 / L-EP-02 merge ──
// B-EP-01 cannot probe *.events.data.microsoft.com because browsers block OneDS
// telemetry via tracker-prevention, so its detail text points users at the
// Local Scanner. When L-EP-02 is imported (the scanner's raw-TCP probe for
// the same wildcard), rewrite B-EP-01 to show the actual scanner result
// instead of the "run the Local Scanner" instructions.
//
// The pending-text wording is owned by browser-tests.js but both files
// reference the same `EndpointConfig.browserBlocked` sentinels so they
// can't drift apart if the wording is ever changed.
function mergeBrowserBlockedEndpointResult() {
    try {
        const bEp01 = allResults.find(r => String(r.id) === 'B-EP-01');
        const lEp02 = allResults.find(r => String(r.id) === 'L-EP-02');
        if (!bEp01 || !lEp02) return;

        const sentinels = (typeof EndpointConfig !== 'undefined' && EndpointConfig.browserBlocked) || {
            // Defensive fallback in case config.js hasn't loaded (shouldn't
            // happen in production — scripts are loaded in declared order).
            headlineMarker: '*.events.data.microsoft.com',
            detailMarker: '\u2550\u2550 Endpoint not tested from browser \u2550\u2550',
            headlineSeparator: ' \u2022 '
        };

        // ── Detail block: replace the "not tested from browser" section ──
        // Locate by the shared detailMarker constant. Everything from the
        // marker to end-of-string is the pending block; replace it with the
        // verified/unreachable block derived from L-EP-02.
        const detail = bEp01.detailedInfo || '';
        const idx = detail.indexOf(sentinels.detailMarker);
        const base = idx >= 0 ? detail.substring(0, idx).replace(/\s+$/, '') : detail;

        const reachable = (lEp02.status === 'Passed');
        const icon = reachable ? '\u2714' : '\u2718';
        const headerLabel = reachable
            ? 'Endpoint verified via Local Scanner (TCP probe)'
            : 'Endpoint unreachable from Local Scanner (TCP probe)';

        const scannerSummary = (lEp02.resultValue || '').trim();
        const scannerDetailLines = (lEp02.detailedInfo || '')
            .split('\n')
            .map(l => l.trim())
            .filter(l => l.startsWith('\u2714') || l.startsWith('\u2718'));

        const merged =
            base
            + '\n'
            + '\n\u2550\u2550 ' + headerLabel + ' \u2550\u2550'
            + '\n' + icon + ' ' + sentinels.headlineMarker + ' (Client telemetry)'
            + (scannerSummary ? ('\n    ' + scannerSummary) : '')
            + (scannerDetailLines.length ? ('\n    ' + scannerDetailLines.join('\n    ')) : '');

        bEp01.detailedInfo = merged;

        // ── Headline: structural split on the shared separator ──
        // Drop the "not tested" watson segment on success — the detail block
        // already shows the scanner verification. On failure, swap in a
        // concise "unreachable" segment and degrade B-EP-01 status so the
        // card surfaces the issue. Split on the shared separator, preserve
        // any trailing parenthesised remark (e.g. "(browser check via ...)")
        // wherever it sits, and rejoin — no regex gymnastics.
        const rv = bEp01.resultValue || '';
        const suffixMatch = rv.match(/\s\([^)]*\)\s*$/);
        const suffix = suffixMatch ? suffixMatch[0] : '';
        const body = suffix ? rv.substring(0, rv.length - suffix.length) : rv;
        const segments = body.split(sentinels.headlineSeparator)
            .map(s => s.trim())
            .filter(s => s && !s.includes(sentinels.headlineMarker));
        if (!reachable) {
            // Keep visibility in the headline only when it's a real problem.
            segments.push(sentinels.headlineMarker + ' unreachable (scanner)');
            // Degrade B-EP-01 so the card colour / counts reflect the issue.
            if (bEp01.status === 'Passed') bEp01.status = 'Warning';
        }
        bEp01.resultValue = segments.join(sentinels.headlineSeparator) + suffix;

        // Push the update to the UI card
        if (typeof updateTestUI === 'function') {
            updateTestUI('B-EP-01', bEp01);
        }
    } catch (err) {
        console.warn('mergeBrowserBlockedEndpointResult failed:', err);
    }
}

// Sentinel marking a B-LE-02 detail block that has already had its egress
// GeoIP reconciled against the AFD PoP — keeps this merge idempotent across
// the multiple render passes that call it.
const EGRESS_GEOIP_RECONCILED_MARK = '\u24d8 Egress IP-geolocation is unreliable for this network';

// Reconcile the browser ISP test's (B-LE-02 / C-LE-02) egress GeoIP against
// the AFD PoP. The browser test geolocates the egress IP via a public GeoIP
// provider; for enterprise/corporate ASes (whose blocks are registered to a
// central HQ) that lookup returns the registration address, not the physical
// breakout — e.g. a London egress on UBS AG's AS17071 resolves to Switzerland,
// fabricating a ~769 km "GPS to egress" distance. The AFD PoP (from the
// X-MSEdge-Ref header, NOT GeoIP) is ground truth for where traffic actually
// breaks out. When it proves the egress is local, annotate the misleading
// location/coordinate/distance lines as unreliable rather than presenting them
// as fact — the ISP/Org/AS detection (the test's real job) is left intact.
function reconcileEgressGeoIpAgainstAfdPop() {
    try {
        if (typeof afdPopProvesLocalEgress !== 'function') return;
        const isp = allResults.find(r => String(r.id) === 'B-LE-02')
            || allResults.find(r => String(r.id) === 'C-LE-02');
        if (!isp || !isp.detailedInfo) return;
        if (isp.detailedInfo.includes(EGRESS_GEOIP_RECONCILED_MARK)) return; // already done

        const lookup = {};
        for (const r of allResults) lookup[String(r.id)] = r;
        if (!afdPopProvesLocalEgress(lookup)) return;

        // Pull the true local breakout city from the AFD PoP line
        // ("AFD PoP: LTS — London, UK" → "London, UK").
        const gw = lookup['L-TCP-09'] || lookup['C-TCP-09'] || lookup['L-TCP-04'];
        const popLine = (typeof extractLine === 'function' && gw)
            ? extractLine(gw.detailedInfo, 'AFD PoP:') : '';
        const popCity = (popLine.split('\u2014')[1] || popLine.split('-').slice(1).join('-') || '').trim()
            || 'your region';

        const lines = isp.detailedInfo.split('\n');
        const out = [];
        let annotated = false;
        for (const line of lines) {
            const t = line.trim();
            if (/^Egress location:/i.test(t)) {
                out.push(line.replace(/^(\s*)Egress location:/i, '$1Egress location (IP registry):') + ' \u2014 \u26a0 unreliable here');
                if (!annotated) {
                    out.push(`${EGRESS_GEOIP_RECONCILED_MARK}. This egress IP belongs to an enterprise AS whose address blocks are registered centrally, so IP-geolocation reports the registration HQ, not the physical breakout. Your traffic actually egresses via the Microsoft AFD edge in ${popCity} (see Gateway Used) — that is your true local breakout.`);
                    annotated = true;
                }
            } else if (/^Egress coordinates:/i.test(t)) {
                out.push(line.replace(/^(\s*)Egress coordinates:/i, '$1Egress coordinates (IP registry, unreliable):'));
            } else if (/^GPS to egress:/i.test(t)) {
                // Drop the misleading derived distance; replaced by the note above.
                continue;
            } else {
                out.push(line);
            }
        }
        if (!annotated) return; // nothing matched — leave untouched
        isp.detailedInfo = out.join('\n');

        // Headline: the ISP test appends a " · {city}, {country}" egress suffix
        // (e.g. "AS17071 UBS AG · Unknown, CH"). That location is the same
        // unreliable IP-registry value, so replace the suffix with the true
        // AFD-edge breakout rather than leaving the wrong country in the title.
        if (typeof isp.resultValue === 'string' && / \u00b7 /.test(isp.resultValue)) {
            isp.resultValue = isp.resultValue.replace(/ \u00b7 .*$/, ` \u00b7 egress ${popCity} (IP-geo unreliable)`);
        }

        if (typeof updateTestUI === 'function') updateTestUI(String(isp.id), isp);
    } catch (err) {
        console.warn('reconcileEgressGeoIpAgainstAfdPop failed:', err);
    }
}

// ── Environment snapshot for exported reports ──
// Captures client context that support engineers need to interpret shared
// results: timezone (explains timestamp skew), locale (explains UI-language
// quirks), platform / UA-hints (explains browser-specific behaviour like
// Firefox lacking navigator.connection), screen geometry (hints at remote
// session vs local), and Network Information API hints when available.
// All fields are feature-detected so missing APIs don't throw.
function collectEnvironmentSnapshot() {
    const env = {
        capturedAt: new Date().toISOString(),
        timezone: (() => {
            try { return Intl.DateTimeFormat().resolvedOptions().timeZone || null; }
            catch { return null; }
        })(),
        timezoneOffsetMinutes: new Date().getTimezoneOffset(),
        locale: (() => {
            try { return Intl.DateTimeFormat().resolvedOptions().locale || null; }
            catch { return null; }
        })(),
        languages: Array.isArray(navigator.languages) ? navigator.languages.slice(0, 5) : [navigator.language || ''],
        userAgent: navigator.userAgent,
        platform: (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || '',
        mobile: !!(navigator.userAgentData && navigator.userAgentData.mobile),
        hardwareConcurrency: typeof navigator.hardwareConcurrency === 'number' ? navigator.hardwareConcurrency : null,
        deviceMemoryGb: typeof navigator.deviceMemory === 'number' ? navigator.deviceMemory : null,
        screen: (typeof screen !== 'undefined') ? {
            width: screen.width || null,
            height: screen.height || null,
            devicePixelRatio: typeof window !== 'undefined' ? (window.devicePixelRatio || null) : null,
            colorDepth: screen.colorDepth || null
        } : null,
        connection: navigator.connection ? {
            effectiveType: navigator.connection.effectiveType || null,
            downlinkMbps: typeof navigator.connection.downlink === 'number' ? navigator.connection.downlink : null,
            rttMs: typeof navigator.connection.rtt === 'number' ? navigator.connection.rtt : null,
            saveData: !!navigator.connection.saveData,
            type: navigator.connection.type || null
        } : null,
        pageUrl: (typeof location !== 'undefined')
            // Origin + pathname only. location.href can include share tokens
            // (?share=...), imported-result hashes (#results=...), or other
            // transient state that's irrelevant to the diagnostic context and
            // would leak into any shared report.
            ? (location.origin + location.pathname)
            : null,
        cacheVersion: (() => {
            // Reads the ?v=NN querystring from one of our script tags so support
            // engineers can correlate a report with a specific deployed build.
            try {
                const script = document.querySelector('script[src*="browser-tests.js"]');
                if (!script) return null;
                const match = script.src.match(/[?&]v=(\d+)/);
                return match ? match[1] : null;
            } catch { return null; }
        })()
    };
    return env;
}

function extractCoordinatesFromDetailedInfo(detailedInfo, prefixes = ['Coordinates:']) {
    if (!detailedInfo) return null;
    for (const line of detailedInfo.split('\n')) {
        const trimmed = line.trim();
        const prefix = prefixes.find(p => trimmed.toLowerCase().startsWith(p.toLowerCase()));
        if (!prefix) continue;
        const value = trimmed.substring(prefix.length).trim();
        const parts = value.split(',').map(p => Number.parseFloat(p.trim()));
        if (parts.length === 2 && !parts.some(Number.isNaN)) {
            return { lat: parts[0], lon: parts[1] };
        }
    }
    return null;
}

function haversineDistanceKm(lat1, lon1, lat2, lon2) {
    const toRad = deg => deg * Math.PI / 180;
    const R = 6371;
    const dLat = toRad(lat2 - lat1);
    const dLon = toRad(lon2 - lon1);
    const a = Math.sin(dLat / 2) ** 2 +
        Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) ** 2;
    return R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}

function formatDistanceKmMi(kilometers) {
    const miles = kilometers * 0.621371;
    return `~${Math.round(kilometers)} km (${Math.round(miles)} mi)`;
}

// ── Cross-tab communication (bidirectional sync) ──
// When the scanner opens a NEW tab with results, both tabs exchange data:
//   New tab  → sends scanner results  → Existing tab
//   Existing tab → sends browser results back → New tab
// Result: BOTH tabs end up with complete data (browser + local).
const scannerChannel = new BroadcastChannel('w365-scanner-results');
let isNewScannerTab = false; // true if this tab was opened with scanner results

scannerChannel.onmessage = (event) => {
    const msg = event.data;
    if (!msg?.type) return;

    if (msg.type === 'scanner-results') {
        // We're an EXISTING tab — import the scanner's local results
        console.log('Received scanner results from new tab via BroadcastChannel');
        processImportedData(msg.payload);
        // Send our browser results back so the new tab also has them
        const browserResults = allResults.filter(r => r.source === 'browser');
        if (browserResults.length > 0) {
            console.log(`Sending ${browserResults.length} browser results back to new tab`);
            scannerChannel.postMessage({ type: 'browser-results', payload: browserResults });
        }
    } else if (msg.type === 'browser-results' && isNewScannerTab) {
        // We're the NEW tab — merge in browser results from the existing tab
        console.log(`Received ${msg.payload?.length ?? 0} browser results from existing tab`);
        const browserResults = msg.payload || [];
        for (const br of browserResults) {
            // Only add if we don't already have a result for this test
            if (!allResults.some(r => r.id === br.id)) {
                br.source = 'browser';
                allResults.push(br);
                updateTestUI(br.id, br);
            }
        }
        mergeBrowserBlockedEndpointResult();
        reconcileEgressGeoIpAgainstAfdPop();
        updateSummary(allResults);
        updateCategoryBadges(allResults);
        updateConnectivityMap(allResults);
        updateSatelliteBanner(allResults);
        updateKeyFindings(allResults);
        updateExportButton();
        // Show confirmation
        const info = document.getElementById('info-banner');
        if (info) {
            info.classList.remove('hidden');
            const infoText = info.querySelector('.info-text');
            infoText.textContent = '';
            const strong = document.createElement('strong');
            strong.textContent = 'Browser test results synced from your other tab.';
            infoText.appendChild(strong);
            infoText.appendChild(document.createTextNode(
                ` All ${allResults.length} results (browser + local) are shown below.`));
        }
    }
};

// Fallback: listen for localStorage changes from other tabs
window.addEventListener('storage', (event) => {
    if (event.key === 'w365-scanner-results' && event.newValue) {
        try {
            const data = JSON.parse(event.newValue);
            console.log('Received scanner results from another tab via localStorage');
            processImportedData(data);
        } catch (e) {
            console.error('Failed to parse localStorage scanner results:', e);
        }
    }
});

// ── Initialize on page load ──
document.addEventListener('DOMContentLoaded', () => {
    ilog('DOMContentLoaded fired, initializing...');
    renderTestList();
    ilog('renderTestList done, ' + ALL_TESTS.length + ' tests rendered');
    checkForAutoImport();
    setupDragDrop();

    // Check for ?mode=cloudpc URL parameter (set by scanner exe)
    const urlMode = new URLSearchParams(window.location.search).get('mode');
    if (urlMode === 'cloudpc' || urlMode === 'avd' || urlMode === 'avd-arc') {
        hostType = urlMode;
        const toggle = document.getElementById('cpc-mode-toggle');
        if (toggle) toggle.checked = true;
        toggleCloudPcMode(true);
        const sel = document.getElementById('host-type-select');
        if (sel) sel.value = hostType;
        ilog(`CPC mode enabled via URL param: mode=${urlMode}`);
        try { localStorage.setItem('w365-last-mode', urlMode); } catch (e) {}
    }

    // On the hybrid dashboard the default host type is 'avd-arc'. When the
    // user opens /hybrid/ fresh (no URL param, no imported scan, no sticky
    // preference), this ensures the label reads "AVD Hybrid Session Host"
    // instead of the fallback "Cloud PC (W365)" which was Jan's very first
    // observation (Sep 2026): "When running the tool from the hybrid URL,
    // it starts in W365 mode, should probably be Hybrid mode to avoid
    // mistakes." Detection: check either the URL path (public deploy under
    // /hybrid/) or the presence of the "Hybrid Preview" pill in the DOM
    // (works when the hybrid folder is served from a webroot for local dev
    // or a preview URL where /hybrid/ isn't in the path).
    const isHybridDashboard = window.location.pathname.includes('/hybrid/')
        || Array.from(document.querySelectorAll('.preview-pill')).some(p => /hybrid/i.test(p.textContent));
    if (hostType === null && isHybridDashboard) {
        hostType = 'avd-arc';
        const sel = document.getElementById('host-type-select');
        if (sel) sel.value = hostType;
        // Refresh every host-type-aware label so the toggle text, section
        // subtitles etc. all read "AVD Hybrid" without waiting for the user
        // to interact with anything.
        if (typeof updateHostTypeLabels === 'function') updateHostTypeLabels();
        ilog('Hybrid dashboard: defaulting hostType to avd-arc');
    }

    // Consume the early-CPC bootstrap hint: if the inline <head> script set
    // `early-cpc-mode` but we haven't yet enabled CPC mode in the runtime
    // (e.g. because it was driven by a sticky localStorage entry rather than
    // a URL param), promote to real CPC mode so the cards don't briefly
    // render wrong data below. The sticky value is the last authoritative
    // mode we saw from this machine — if they're loading the page fresh it
    // almost certainly still applies.
    if (document.documentElement.classList.contains('early-cpc-mode') && !cloudPcMode) {
        const earlyHost = document.documentElement.getAttribute('data-early-host');
        if (earlyHost === 'cloudpc' || earlyHost === 'avd' || earlyHost === 'avd-arc') {
            hostType = earlyHost;
            const toggle = document.getElementById('cpc-mode-toggle');
            if (toggle) toggle.checked = true;
            toggleCloudPcMode(true);
            const sel = document.getElementById('host-type-select');
            if (sel) sel.value = hostType;
            ilog(`CPC mode enabled via early-bootstrap hint: ${earlyHost}`);
        }
    }

    // Auto-detect Cloud PC environment (IMDS probe) — skip if already set via URL param
    if (!cloudPcMode) detectCloudPcEnvironment().then(result => {
        if (result.detected) {
            if (result.hostType) {
                hostType = result.hostType;
                ilog(`Auto-detected host type: ${result.hostType}`);
            }
            const toggle = document.getElementById('cpc-mode-toggle');
            if (toggle) toggle.checked = true;
            toggleCloudPcMode(true);
            // Update host-type selector to match detected value
            const sel = document.getElementById('host-type-select');
            if (sel && result.hostType) sel.value = result.hostType;
            // If we couldn't determine type, show the picker banner
            if (!result.hostType) {
                const picker = document.getElementById('host-type-picker');
                if (picker) picker.classList.remove('hidden');
                ilog('Host type unknown — showing picker banner');
            }
            try { localStorage.setItem('w365-last-mode', result.hostType || 'cloudpc'); } catch (e) {}
            ilog('CPC Mode auto-enabled');
        } else {
            // IMDS unreachable AND no URL hint AND we optimistically promoted
            // to CPC based on a sticky preference — that promotion stands;
            // no action needed. If we did NOT promote, reset any early hint
            // on <html> so styling reverts to client mode.
            if (!cloudPcMode) {
                document.documentElement.classList.remove('early-cpc-mode');
            }
        }
    });

    ilog('Init complete');
});

// ── Handle hash changes (e.g. browser reuses existing tab) ──
window.addEventListener('hashchange', () => {
    // If the new hash carries scanner results, re-apply the bootstrap shroud
    // so the user sees a clean "importing" state rather than stale prior
    // test data flashing through during decode.
    const hash = window.location.hash || '';
    if (hash.indexOf('#zresults=') === 0 || hash.indexOf('#results=') === 0) {
        document.documentElement.classList.add('awaiting-scanner-import');
    }
    checkForAutoImport();
});

// ── Drag-and-drop import ──
function setupDragDrop() {
    document.body.addEventListener('dragover', (e) => { e.preventDefault(); e.dataTransfer.dropEffect = 'copy'; });
    document.body.addEventListener('drop', async (e) => {
        e.preventDefault();
        const file = e.dataTransfer.files[0];
        if (!file || !file.name.endsWith('.json')) return;
        try {
            const data = await parseLocalJsonFile(file);
            if (routeWatchTimeline(data)) return;
            processImportedData(data);
        } catch (err) {
            console.error('Drag-drop import failed:', err);
            alert(`Error reading file: ${err.message}`);
        }
    });
}

// Route a dropped/imported Session Watch timeline (scanner --watch output) to the
// isolated Watch view instead of the snapshot pipeline. Returns true if handled.
// Defined here so both import entry points (file picker + drag-drop) share it; the
// renderer itself lives in watch.js (loaded after app.js).
function routeWatchTimeline(data) {
    if (data && data.type === 'watch-timeline' && typeof window.renderWatchTimeline === 'function') {
        window.renderWatchTimeline(data);
        return true;
    }
    return false;
}


// ── Cloud PC environment auto-detection ──
// Probes the Azure IMDS endpoint (169.254.169.254). First tries to read the full
// response (to distinguish Cloud PC vs AVD). Falls back to no-cors reachability.
async function detectCloudPcEnvironment() {
    // First, try full CORS read with Metadata header (works from file:// or relaxed envs)
    try {
        const ctrl = new AbortController();
        const t = setTimeout(() => ctrl.abort(), 3000);
        const resp = await fetch('http://169.254.169.254/metadata/instance/compute?api-version=2021-02-01', { // DevSkim: ignore DS137138 - Azure IMDS is HTTP-only by design (link-local)
            headers: { 'Metadata': 'true' },
            signal: ctrl.signal
        });
        clearTimeout(t);
        if (resp.ok) {
            const meta = await resp.json();
            const offer = (meta.offer || '').toLowerCase();
            const sku   = (meta.sku   || '').toLowerCase();
            const vmSz  = (meta.vmSize || '').toLowerCase();
            const isCpc = offer.includes('cpc') || sku.includes('cpc') || vmSz.includes('_cpc');
            const ht = isCpc ? 'cloudpc' : 'avd';  // If IMDS is reachable but no CPC indicators → AVD
            ilog(`IMDS metadata read — offer=${meta.offer}, sku=${meta.sku}, vmSize=${meta.vmSize} → hostType=${ht}`);
            return { detected: true, hostType: ht, meta };
        }
    } catch { /* CORS or mixed content blocked — expected from https:// pages */ }
    // Fallback: opaque no-cors probe (just reachability)
    try {
        const ctrl2 = new AbortController();
        const t2 = setTimeout(() => ctrl2.abort(), 3000);
        await fetch('http://169.254.169.254/metadata/instance?api-version=2021-02-01', { // DevSkim: ignore DS137138 - Azure IMDS is HTTP-only by design (link-local)
            mode: 'no-cors',
            signal: ctrl2.signal
        });
        clearTimeout(t2);
        ilog('IMDS reachable (opaque) — Azure VM detected, hostType unknown');
        return { detected: true, hostType: null };
    } catch { /* IMDS blocked — expected over HTTPS due to mixed-content / CSP */ }

    // Fallback: GeoIP ASN/org heuristic.
    // Over HTTPS (e.g. github.io) browsers block the IMDS probes above, so we
    // lean on the public egress IP: if the org/ASN is Microsoft (AS8075) and
    // the OS is Windows, we're almost certainly inside a Cloud PC or AVD
    // session host. False positives are rare — home ISPs are never on AS8075.
    // This only catches the environment, not the exact host type; the
    // existing picker banner handles CPC vs AVD disambiguation.
    try {
        const platformHint = (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || '';
        const isWindows = /win/i.test(platformHint);
        if (!isWindows) {
            ilog('GeoIP ASN fallback skipped — OS is not Windows');
            return { detected: false, hostType: null };
        }
        const geo = await fetchGeoIp();
        const org = ((geo && (geo.org || geo.as || geo.isp)) || '').toString();
        // Match explicit Microsoft-owned AS numbers only. AS8075 = Microsoft
        // Corp (covers Cloud PC / AVD / Azure compute); AS12076 = Azure global
        // edges; AS8068 = Microsoft Office 365. Name-based matching (e.g.
        // /microsoft/i) produces false positives against resellers, university
        // tenants, and partner hosters, which mis-brands a machine as a remote
        // session host and skips relevant remediation.
        const MS_ASNS = [8075, 12076, 8068];
        const asnMatch = org.match(/\bAS(\d+)\b/i);
        const asnNum = asnMatch ? parseInt(asnMatch[1], 10) : null;
        const isMsAsn = asnNum !== null && MS_ASNS.includes(asnNum);
        if (isMsAsn) {
            ilog(`GeoIP ASN fallback — egress AS${asnNum} ("${org}") is Microsoft-owned → assuming remote session host`);
            return { detected: true, hostType: null, via: 'geoip-asn' };
        }
        ilog(`GeoIP ASN fallback — egress org "${org}" (AS${asnNum ?? '?'}) is not a Microsoft ASN; not a remote session host`);
    } catch (e) {
        ilog('GeoIP ASN fallback failed: ' + e.message);
    }
    return { detected: false, hostType: null };
}

// ── Host label helper ──
function hostLabel() {
    if (hostType === 'avd-arc') return 'AVD Hybrid Session Host';
    return hostType === 'avd' ? 'AVD Session Host' : 'Cloud PC';
}
function hostLabelShort() {
    if (hostType === 'avd-arc') return 'AVD Hybrid';
    return hostType === 'avd' ? 'AVD Host' : 'Cloud PC';
}
function isHybridHost() { return hostType === 'avd-arc'; }

// ── Host-type dropdown handler ──
function onHostTypeChanged(value) {
    hostType = value; // 'cloudpc' | 'avd' | 'avd-arc'
    ilog('Host type changed to: ' + value);
    // Hide picker banner if showing
    const picker = document.getElementById('host-type-picker');
    if (picker) picker.classList.add('hidden');
    updateHostTypeLabels();
    // Re-render key findings if we have results
    if (allResults.length > 0) {
        updateKeyFindings(allResults);
    }
}

// ── Host-type picker (shown when IMDS detected but type unknown) ──
function pickHostType(type) {
    hostType = type;
    ilog('User selected host type: ' + type);
    // Hide the picker banner
    const picker = document.getElementById('host-type-picker');
    if (picker) picker.classList.add('hidden');
    // Sync the dropdown
    const sel = document.getElementById('host-type-select');
    if (sel) sel.value = type;
    // Update all labels
    updateHostTypeLabels();
    // Re-render key findings if we have results
    if (allResults.length > 0) {
        updateKeyFindings(allResults);
    }
}

// ── Update all host-type-sensitive labels in the UI ──
function updateHostTypeLabels() {
    const label = hostLabel();
    const short = hostLabelShort();
    // Map card title
    const cpcTitle = document.getElementById('map-cpc-title');
    if (cpcTitle) cpcTitle.textContent = cloudPcMode ? `${short} (this device)` : short;
    // Map CPC badge
    const cpcBadge = document.getElementById('cpc-detected-badge');
    if (cpcBadge) cpcBadge.textContent = `☁ ${label} Detected`;
    // CPC toggle label
    const toggleLabel = document.getElementById('cpc-toggle-label');
    if (toggleLabel) toggleLabel.textContent = `${short} Mode`;
    // CPC diagnostics section header
    const cpcSectionTitle = document.querySelector('.cloudpc-header .live-title');
    if (cpcSectionTitle) cpcSectionTitle.textContent = `${label} Diagnostics`;
    const cpcSectionSub = document.querySelector('.cloudpc-header .live-subtitle');
    if (cpcSectionSub) {
        cpcSectionSub.textContent = hostType === 'avd-arc'
            ? `Connectivity tests run from within the ${label} (on-prem, Azure Arc-onboarded)`
            : `Connectivity tests run from within the ${label} (Azure VM)`;
    }
    // CPC diagnostics info bar
    const cpcInfoBar = document.querySelector('#cloudpc-info-bar span:last-child');
    if (cpcInfoBar) cpcInfoBar.innerHTML = `Run this tool on your ${label}, then drag the <code>W365ScanResults.json</code> file here to see end-to-end results, or&nbsp;<button class="info-bar-link" onclick="document.getElementById('file-import').click()">browse to import it</button>.`;
    // Live Connection subtitle
    const liveSub = document.querySelector('#live-diagnostics-section .live-subtitle');
    if (liveSub) liveSub.textContent = `Real-time analysis of your active ${label} session`;
    // Live Connection info bar
    const liveInfo = document.querySelector('#cloud-info-bar span:last-child');
    if (liveInfo) liveInfo.textContent = `Run the desktop tool while connected to your ${label}, or from within the ${label} session itself.`;
    // SVG label inside Cloud PC card
    const svgText = document.querySelector('#map-cloudpc .device-svg text');
    if (svgText) svgText.textContent = short;
    // Run button
    const btn = document.getElementById('btn-run-all');
    if (btn && !isRunning && cloudPcMode) {
        const hasResults = allResults.some(r => r.source === 'cloudpc' || r.source === 'browser');
        btn.innerHTML = '<svg width="14" height="14" viewBox="0 0 14 14" fill="none"><path d="M3 1.5v11l9-5.5L3 1.5z" fill="currentColor"/></svg> ' +
            (hasResults ? `Re-run ${short} Tests` : `Run ${short} Tests`);
    }
}

// ── Cloud PC Mode toggle ──
function toggleCloudPcMode(enabled) {
    cloudPcMode = enabled;
    const clientSections = ['cat-endpoint', 'cat-local', 'cat-tcp', 'cat-udp'];
    const cpcSection = document.getElementById('cloudpc-diagnostics-section');
    const mapContainer = document.getElementById('connectivity-map');
    const btn = document.getElementById('btn-run-all');

    if (enabled) {
        // Hide client-side test sections
        clientSections.forEach(id => {
            const el = document.getElementById(id);
            if (el) el.classList.add('hidden');
        });
        // Show host-type selector
        const htSel = document.getElementById('host-type-select');
        if (htSel) {
            htSel.classList.remove('hidden');
            if (hostType) htSel.value = hostType;
        }
        // Show Cloud PC diagnostics section (always visible — no longer toggled hidden)
        if (cpcSection) {
            const cpcInfoBar = document.getElementById('cloudpc-info-bar');
            if (cpcInfoBar) cpcInfoBar.style.display = 'none';
        }
        if (mapContainer) mapContainer.classList.add('cpc-only-active');
        // Show CPC detected badge in map header
        const cpcBadge = document.getElementById('cpc-detected-badge');
        if (cpcBadge) cpcBadge.classList.remove('hidden');
        // Switch map to CPC layout: hide left-side, show right-side Cloud PC + Azure
        const mapDiagram = document.querySelector('.map-diagram');
        if (mapDiagram) {
            mapDiagram.classList.add('cpc-mode');
            mapDiagram.classList.remove('has-cloudpc');
        }
        // Update button text
        if (btn && !isRunning) {
            const hasResults = allResults.some(r => r.source === 'cloudpc' || r.source === 'browser');
            const label = hostLabelShort();
            btn.innerHTML = '<svg width="14" height="14" viewBox="0 0 14 14" fill="none"><path d="M3 1.5v11l9-5.5L3 1.5z" fill="currentColor"/></svg> ' +
                (hasResults ? `Re-run ${label} Tests` : `Run ${label} Tests`);
        }
        // Apply host-type-aware labels
        updateHostTypeLabels();
    } else {
        // Show client-side test sections
        clientSections.forEach(id => {
            const el = document.getElementById(id);
            if (el) el.classList.remove('hidden');
        });
        // Hide CPC section info bar if we have imported CPC data
        const hasImportedCpc = allResults.some(r => r.source === 'cloudpc' && r.category === 'cloudpc');
        if (cpcSection && hasImportedCpc) {
            const cpcInfoBar = document.getElementById('cloudpc-info-bar');
            if (cpcInfoBar) cpcInfoBar.style.display = 'none';
        }
        // Restore map
        if (mapContainer) mapContainer.classList.remove('cpc-only-active');
        // Hide CPC detected badge
        const cpcBadge = document.getElementById('cpc-detected-badge');
        if (cpcBadge) cpcBadge.classList.add('hidden');
        // Hide host-type selector
        const htSel = document.getElementById('host-type-select');
        if (htSel) htSel.classList.add('hidden');
        // Restore normal map layout
        const mapDiagram = document.querySelector('.map-diagram');
        if (mapDiagram) {
            mapDiagram.classList.remove('cpc-mode');
            // Remove CPC reveal markers
            mapDiagram.querySelectorAll('.cpc-revealed').forEach(el => el.classList.remove('cpc-revealed'));
        }
        // Also drop the bootstrap early-CPC hint so the next page load
        // starts in client mode (user explicitly chose to leave CPC mode).
        document.documentElement.classList.remove('early-cpc-mode');
        try { localStorage.removeItem('w365-last-mode'); } catch (e) {}
        // Restore Cloud PC card title
        const cpcTitle = document.getElementById('map-cpc-title');
        if (cpcTitle) cpcTitle.textContent = hostLabelShort();
        // Remove right-side cards unless imported CPC data exists
        const hasImportedCpcData = allResults.some(r => r.source === 'cloudpc' && r.id === 'C-NET-01');
        if (!hasImportedCpcData) {
            if (mapDiagram) mapDiagram.classList.remove('has-cloudpc');
        }
        // Restore button text
        if (btn && !isRunning) {
            const hasResults = allResults.some(r => r.source === 'browser');
            btn.innerHTML = '<svg width="14" height="14" viewBox="0 0 14 14" fill="none"><path d="M3 1.5v11l9-5.5L3 1.5z" fill="currentColor"/></svg> ' +
                (hasResults ? 'Re-run Browser Tests' : 'Run Browser Tests');
        }
    }

    // Re-paint the connectivity map so right-side cards are re-revealed (when
    // flipping back ON) or fully hidden (when flipping OFF). Without this the
    // cpc-revealed markers stripped on OFF stay gone, and a subsequent ON
    // shows an empty CPC layout.
    if (typeof updateConnectivityMap === 'function' && Array.isArray(allResults)) {
        updateConnectivityMap(allResults);
    }
}


// ── Run all browser tests ──
async function runAllBrowserTests() {
    if (isRunning) return;
    isRunning = true;

    const btn = document.getElementById('btn-run-all');
    btn.disabled = true;
    btn.innerHTML = '<span class="btn-icon">\u27F3</span> Running...';

    // Hide info banner and map (map reveals after tests finish)
    document.getElementById('info-banner').classList.add('hidden');
    const mapContainer = document.getElementById('connectivity-map');
    if (mapContainer) mapContainer.classList.add('hidden');

    const browserTests = ALL_TESTS.filter(t =>
        t.source === 'browser' && t.run && (!cloudPcMode || t.id !== 'B-TCP-02'));
    const total = browserTests.length;
    let completed = 0;

    // Reset filter to 'all' at start of scan
    setResultFilter('all');
    const filterBar = document.getElementById('filter-bar');
    if (filterBar) filterBar.classList.add('hidden');

    // Reset browser results (keep imported scanner results — never drop _fromImport data)
    if (cloudPcMode) {
        allResults = allResults.filter(r => r._fromImport || r.source === 'local' || r.source === 'browser');
    } else {
        allResults = allResults.filter(r => r._fromImport || r.source === 'local' || r.source === 'cloudpc');
    }

    // Clear GeoIP and user-location caches so location is re-fetched fresh
    if (typeof resetGeoCache === 'function') resetGeoCache();
    if (typeof resetUserLocCache === 'function') resetUserLocCache();

    // Show progress
    updateProgress(0, total, browserTests[0]?.name);

    // Run one test and merge its result into allResults / UI. Returns a
    // promise that never rejects (errors are captured as an Error result).
    const runOne = async (test) => {
        const targetId = cloudPcMode ? (BROWSER_TO_CPC_ID[test.id] || test.id) : test.id;
        setTestRunning(targetId);
        try {
            const result = await test.run(test);
            if (cloudPcMode) {
                result.id = targetId;
                result.source = 'cloudpc';
                result.category = 'cloudpc';
            } else {
                result.source = 'browser';
            }
            // Don't overwrite scanner-imported results with browser GeoIP —
            // scanner data is authoritative (has IMDS region, actual Azure IP, etc.)
            const existing = allResults.find(r => String(r.id) === String(targetId));
            if (existing && existing._fromImport) {
                // Scanner already provided this data — skip browser override
                // but still update the UI card with scanner data
                updateTestUI(targetId, existing);
            } else {
                allResults = allResults.filter(r => String(r.id) !== String(targetId));
                allResults.push(result);
                updateTestUI(targetId, result);
            }
        } catch (err) {
            const errorResult = {
                id: targetId,
                name: test.name,
                category: cloudPcMode ? 'cloudpc' : test.category,
                source: cloudPcMode ? 'cloudpc' : 'browser',
                status: 'Error',
                resultValue: `Error: ${err.message}`,
                detailedInfo: err.stack || err.message,
                duration: 0
            };
            allResults = allResults.filter(r => String(r.id) !== String(targetId));
            allResults.push(errorResult);
            updateTestUI(targetId, errorResult);
        }
        completed++;
        updateProgress(completed, total);
    };

    // Split tests into serial-first and parallel groups.
    //
    // Serial-first tests must run before the parallel batch because they
    // either:
    //   • saturate the link (speed test) and would corrupt concurrent
    //     latency/throughput measurements, or
    //   • trigger a native browser permission prompt (geolocation) which
    //     browsers serialise anyway, and which the user needs to see
    //     cleanly before dozens of other network requests fire.
    //
    // Everything else hits independent hosts (AFD, Entra, DNS providers,
    // STUN servers, GeoIP providers, captive-portal check, etc.) and can
    // run concurrently via Promise.allSettled. This cuts a healthy-run
    // wall-clock from ~25–40 s to ~8–12 s; a worst-case all-timeouts run
    // from ~3 min to ~15 s (dominated by the longest individual timeout).
    const SERIAL_IDS = new Set(['B-LE-01', 'B-LE-03']); // user location (geolocation prompt) + connection speed
    const serialTests   = browserTests.filter(t => SERIAL_IDS.has(t.id));
    const parallelTests = browserTests.filter(t => !SERIAL_IDS.has(t.id));

    for (const test of serialTests) {
        updateProgress(completed, total, test.name);
        await runOne(test);
    }

    if (parallelTests.length > 0) {
        updateProgress(completed, total, `${parallelTests.length} tests in parallel…`);
        await Promise.allSettled(parallelTests.map(runOne));
    }

    hideProgress();

    // Reveal the map now that we have results
    if (mapContainer) mapContainer.classList.remove('hidden');

    // If an L-EP-02 scanner result is already present (e.g. the scanner
    // opened this tab with #zresults=... before browser tests started),
    // merge it into the freshly-created B-EP-01 card so the "run Local
    // Scanner to verify" note is replaced with the actual scanner result.
    mergeBrowserBlockedEndpointResult();
    reconcileEgressGeoIpAgainstAfdPop();

    updateSummary(allResults);
    updateCategoryBadges(allResults);
    updateConnectivityMap(allResults);
    updateSatelliteBanner(allResults);
    updateKeyFindings(allResults);
    updateExportButton();

    // Only show download banner if no scanner results have been imported
    const hasLocalResults = allResults.some(r => r.source === 'local');
    if (!hasLocalResults) {
        const importedIds = allResults.map(r => r.id);
        const pendingLocal = ALL_TESTS.filter(t => t.source === 'local' && !importedIds.includes(t.id)).length;
        showDownloadBanner(pendingLocal);
    }

    btn.disabled = false;
    if (cloudPcMode) {
        btn.innerHTML = `<span class="btn-icon">\u25B6</span> Re-run ${hostLabelShort()} Tests`;
    } else {
        btn.innerHTML = '<span class="btn-icon">\u25B6</span> Re-run Browser Tests';
    }

    // Restore CPC card visibility — browser tests can disturb state when cloudPcMode flipped mid-run
    restoreCpcCards();

    isRunning = false;
}

// ── Import local scanner results from file picker ──
async function importLocalResults(event) {
    const file = event.target.files[0];
    if (!file) return;

    try {
        const data = await parseLocalJsonFile(file);
        if (routeWatchTimeline(data)) return;
        processImportedData(data);
    } catch (e) {
        alert(`Error reading file: ${e.message}`);
    }

    // Reset file input so same file can be re-imported
    event.target.value = '';
}

// ── Auto-import from URL query param or hash ──
// Scanner and newly copied share links use #zresults=COMPRESSED so the payload
// is not sent to the web server. Legacy ?zresults= and #results= remain supported.
async function checkForAutoImport() {
    const params = new URLSearchParams(window.location.search);
    const hash = window.location.hash;
    let data = null;
    let source = '';

    // Show immediate feedback that import is starting
    const info = document.getElementById('info-banner');
    const hasZResults = params.has('zresults');
    const hasHashZ = hash.startsWith('#zresults=');
    const hasHashR = hash.startsWith('#results=');
    // The scanner's watch tab packs BOTH payloads into the hash as
    //   #zwatch=<watch>&zresults=<snapshot>
    // (the hash is never sent to the server, so it can't trip HTTP 414).
    // Detect a zresults SUB-param embedded after #zwatch= so the Snapshot
    // sub-tab is populated even though the hash doesn't START with #zresults=.
    let hashCombinedZ = null;
    if (!hasHashZ && !hasHashR && hash.length > 1) {
        try {
            const hp = new URLSearchParams(hash.substring(1));
            if (hp.has('zresults')) hashCombinedZ = hp.get('zresults');
        } catch { /* ignore */ }
    }

    ilog('checkForAutoImport: zresults=' + hasZResults + ' hashZ=' + hasHashZ + ' hashR=' + hasHashR + ' combinedZ=' + (hashCombinedZ ? 'yes' : 'no'));
    ilog('  search.length=' + window.location.search.length + ' hash.length=' + hash.length);

    if (!hasZResults && !hasHashZ && !hasHashR && !hashCombinedZ) {
        ilog('No import data found in URL, skipping auto-import');
        return;
    }

    // Show importing status
    if (info) {
        info.classList.remove('hidden');
        info.querySelector('.info-text').innerHTML =
            '<strong>Importing scanner results...</strong> Decompressing data.';
    }

    try {
        if (hasZResults) {
            const raw = params.get('zresults');
            ilog('zresults param: ' + raw.length + ' chars');
            try {
                data = await decodeCompressedHash(raw);
                source = 'query-compressed';
                ilog('Decompression OK: ' + (data?.results?.length ?? 0) + ' results');
            } catch (compressErr) {
                ilog('Compressed import FAILED: ' + compressErr.message);
                console.warn('Compressed import failed, trying uncompressed hash fallback:', compressErr);
                // Fallback: try uncompressed #results= hash (scanner sends both)
                if (hash.startsWith('#results=')) {
                    const hashRaw = hash.substring('#results='.length);
                    data = decodeUncompressedHash(hashRaw);
                    source = 'hash-fallback';
                } else {
                    throw compressErr; // No fallback available, re-throw
                }
            }
        } else if (hashCombinedZ) {
            ilog('combined-hash zresults: ' + hashCombinedZ.length + ' chars');
            data = await decodeCompressedHash(hashCombinedZ);
            source = 'hash-combined-compressed';
        } else if (hasHashZ) {
            const raw = hash.substring('#zresults='.length);
            data = await decodeCompressedHash(raw);
            source = 'hash-compressed';
        } else if (hasHashR) {
            const raw = hash.substring('#results='.length);
            data = decodeUncompressedHash(raw);
            source = 'hash-uncompressed';
        }

        // Clear the URL so it doesn't re-import on refresh / bookmarking
        history.replaceState(null, '', window.location.pathname);

        ilog('Auto-import (' + source + '): parsed ' + (data.results?.length ?? 0) + ' results');
        console.log(`Auto-import (${source}): parsed ${data.results?.length ?? 0} results`);

        // Mark this as a scanner-opened tab so we accept browser-results replies
        isNewScannerTab = true;

        // Process scanner results immediately on THIS tab
        ilog('Calling processImportedData...');
        processImportedData(data);
        ilog('processImportedData complete');

        // Broadcast to any existing tabs so they also get the scanner results
        // (and can send back their browser results)
        try {
            scannerChannel.postMessage({ type: 'scanner-results', payload: data });
            // Also write to localStorage as a fallback signal
            localStorage.setItem('w365-scanner-results', JSON.stringify(data));
            localStorage.removeItem('w365-scanner-results');
        } catch (broadcastErr) {
            console.warn('Could not broadcast to other tabs:', broadcastErr);
        }

        // Auto-run browser tests so the scanner tab has complete results
        // (don't rely solely on cross-tab sync from an existing tab)
        runAllBrowserTests();
    } catch (e) {
        ilog('AUTO-IMPORT FAILED: ' + (e.message || e));
        console.error('Auto-import from URL failed:', e);
        // Clear the bootstrap "importing" shroud so the user isn't left
        // staring at "Importing scanner results…" forever.
        document.documentElement.classList.remove('awaiting-scanner-import');
        // Show a helpful message to the user instead of failing silently
        if (info) {
            info.classList.remove('hidden');
            const textEl = info.querySelector('.info-text');
            if (textEl) {
                // Build the message with DOM APIs so the untrusted e.message
                // cannot inject HTML. Previously interpolated via innerHTML,
                // which would execute any <img onerror> / <script> inside an
                // error string originating from the imported JSON.
                textEl.textContent = '';
                const strong = document.createElement('strong');
                strong.textContent = 'Auto-import failed:';
                textEl.appendChild(strong);
                const reason = (e && e.message) ? String(e.message) : String(e);
                textEl.appendChild(document.createTextNode(
                    ' ' + reason + '. Please drag and drop the '));
                const fileName = document.createElement('strong');
                fileName.textContent = 'W365ScanResults.json';
                textEl.appendChild(fileName);
                textEl.appendChild(document.createTextNode(
                    ' file onto this page, or open the file manually from the folder where you ran the scanner.'));
            }
        }
        // Clear the hash
        history.replaceState(null, '', window.location.pathname + window.location.search);
    }
}

// ── Decode compressed hash (deflate-raw → JSON) ──
// Defends against zip-bomb share links: a crafted ~30KB base64 payload can
// expand to many GB under deflate, which would OOM the tab long before the
// 10s wall-clock timeout fires. We cap both the compressed input size and
// the running decompressed output size, aborting the stream the instant
// either breaches the cap.
const MAX_COMPRESSED_HASH_BYTES   = 2 * 1024 * 1024; // 2 MB compressed input
const MAX_DECOMPRESSED_HASH_BYTES = 5 * 1024 * 1024; // 5 MB decompressed output
async function decodeCompressedHash(raw) {
    let base64 = raw.replace(/-/g, '+').replace(/_/g, '/');
    const pad = (4 - (base64.length % 4)) % 4;
    if (pad > 0) base64 += '='.repeat(pad);

    const binaryStr = atob(base64);
    if (binaryStr.length > MAX_COMPRESSED_HASH_BYTES) {
        throw new Error(`Share link too large: ${binaryStr.length} bytes exceeds ${MAX_COMPRESSED_HASH_BYTES} limit`);
    }
    const bytes = new Uint8Array(binaryStr.length);
    for (let i = 0; i < binaryStr.length; i++) bytes[i] = binaryStr.charCodeAt(i);

    // Use DecompressionStream with a timeout to detect hangs
    const decompressPromise = (async () => {
        const ds = new DecompressionStream('deflate-raw');
        const writer = ds.writable.getWriter();
        writer.write(bytes);
        writer.close();

        const reader = ds.readable.getReader();
        const chunks = [];
        let totalLength = 0;
        while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            totalLength += value.length;
            if (totalLength > MAX_DECOMPRESSED_HASH_BYTES) {
                // Zip-bomb defence: cancel the stream immediately and throw
                // so we don't allocate any further chunks.
                try { await reader.cancel(); } catch { /* best effort */ }
                throw new Error(`Share link decompression exceeded ${MAX_DECOMPRESSED_HASH_BYTES} bytes (possible zip bomb)`);
            }
            chunks.push(value);
        }
        const decompressed = new Uint8Array(totalLength);
        let offset = 0;
        for (const chunk of chunks) {
            decompressed.set(chunk, offset);
            offset += chunk.length;
        }
        return new TextDecoder().decode(decompressed);
    })();

    let timeoutId;
    const timeoutPromise = new Promise((_, reject) => {
        timeoutId = setTimeout(() => reject(new Error('DecompressionStream timed out after 10s')), 10000);
    });

    let json;
    try {
        json = await Promise.race([decompressPromise, timeoutPromise]);
    } finally {
        clearTimeout(timeoutId);
    }
    ilog('Decompressed: ' + bytes.length + ' → ' + json.length + ' chars');
    console.log(`Auto-import (compressed): decompressed ${bytes.length} → ${json.length} bytes`);
    let parsed = JSON.parse(json);
    ilog('Parsed JSON: ' + (parsed.results?.length ?? parsed.r?.length ?? 0) + ' results, machine=' + (parsed.machineName || 'unknown'));

    // Expand compact share-link format (_f:2) back to standard import format
    if (parsed._f === 2 && Array.isArray(parsed.r)) {
        const STATUS_EXPAND = { P:'Passed', F:'Failed', W:'Warning', I:'Info', N:'NotRun', E:'Pending', X:'Error' };
        parsed = {
            timestamp: parsed.ts,
            machineName: parsed.mn || 'SharedLink',
            scanMode: parsed.sm || undefined,
            azureRegion: parsed.ar || undefined,
            results: parsed.r.map(c => ({
                id: c.i,
                status: STATUS_EXPAND[c.s] || c.s,
                resultValue: c.v || '',
                detailedInfo: c.d || '',
                duration: c.t || 0
            }))
        };
        ilog('Expanded compact format: ' + parsed.results.length + ' results');
    }

    return parsed;
}

// ── Decode uncompressed hash (plain base64 → JSON) ──
function decodeUncompressedHash(raw) {
    let base64 = raw.replace(/-/g, '+').replace(/_/g, '/');
    const pad = (4 - (base64.length % 4)) % 4;
    if (pad > 0) base64 += '='.repeat(pad);
    const binaryStr = atob(base64);
    if (binaryStr.length > MAX_DECOMPRESSED_HASH_BYTES) {
        throw new Error(`Share link too large: ${binaryStr.length} bytes exceeds ${MAX_DECOMPRESSED_HASH_BYTES} limit`);
    }
    const bytes = Uint8Array.from(binaryStr, c => c.charCodeAt(0));
    const json = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    console.log(`Auto-import (uncompressed): decoded ${bytes.length} bytes to ${json.length} chars`);
    return JSON.parse(json);
}

// ── Shared import logic ──
const VALID_IMPORT_STATUSES = new Set(['Passed', 'Failed', 'Warning', 'Error', 'Skipped', 'NotRun', 'Pending', 'Info']);
const MAX_IMPORT_RESULTS = 2000;
const MAX_IMPORT_STRING_LEN = 200000; // 200 KB per field — detailedInfo can be large but not unbounded
const MAX_LOCAL_IMPORT_BYTES = 25 * 1024 * 1024; // Allows long Watch timelines while bounding file.text() and JSON.parse()

function truncateUnicode(text, maxCodeUnits) {
    if (text.length <= maxCodeUnits) return text;
    if (typeof Intl !== 'undefined' && typeof Intl.Segmenter === 'function') {
        const segments = new Intl.Segmenter(undefined, { granularity: 'grapheme' }).segment(text);
        let end = 0;
        for (const part of segments) {
            const nextEnd = part.index + part.segment.length;
            if (nextEnd > maxCodeUnits) break;
            end = nextEnd;
        }
        return text.slice(0, end);
    }
    let end = maxCodeUnits;
    if (end > 0
        && /[\uD800-\uDBFF]/.test(text[end - 1])
        && /[\uDC00-\uDFFF]/.test(text[end])) {
        end--;
    }
    return text.slice(0, end);
}

async function parseLocalJsonFile(file) {
    if (!file || typeof file.size !== 'number') throw new Error('No readable file was selected.');
    if (file.size > MAX_LOCAL_IMPORT_BYTES) {
        const limitMb = MAX_LOCAL_IMPORT_BYTES / (1024 * 1024);
        throw new Error(`File is too large (${file.size.toLocaleString()} bytes). The import limit is ${limitMb} MB.`);
    }
    return JSON.parse(await file.text());
}

function sanitizeImportedResult(lr) {
    if (!lr || typeof lr !== 'object') return null;
    // id is required and must be a primitive that can be coerced to a short string
    const rawId = lr.id;
    if (rawId === null || rawId === undefined) return null;
    if (typeof rawId !== 'string' && typeof rawId !== 'number') return null;
    const id = String(rawId);
    if (id.length === 0 || id.length > 100) return null;

    const clampStr = (v, max = MAX_IMPORT_STRING_LEN) => {
        if (v === null || v === undefined) return '';
        const s = typeof v === 'string' ? v : String(v);
        return truncateUnicode(s, max);
    };

    let status = typeof lr.status === 'string' ? lr.status : 'Passed';
    if (!VALID_IMPORT_STATUSES.has(status)) status = 'NotRun';

    let duration = Number(lr.duration);
    if (!Number.isFinite(duration) || duration < 0) duration = 0;
    if (duration > 3_600_000) duration = 3_600_000; // cap at 1 hour

    return {
        id,
        name: clampStr(lr.name || id, 500),
        description: clampStr(lr.description, 2000),
        category: clampStr(lr.category, 100),
        status,
        resultValue: clampStr(lr.resultValue || lr.result, 10000),
        detailedInfo: clampStr(lr.detailedInfo || lr.details),
        duration,
        remediationUrl: clampStr(lr.remediationUrl, 2000),
        remediationText: clampStr(lr.remediationText, 5000),
        source: typeof lr.source === 'string' ? lr.source : ''
    };
}

function processImportedData(data) {
    ilog('processImportedData called. data type=' + typeof data + ', has results=' + Array.isArray(data?.results) + ', count=' + (data?.results?.length ?? 'N/A'));
    // The local scanner outputs: { timestamp, machineName, scanMode, azureRegion, results: [...] }
    if (!data || typeof data !== 'object') {
        alert('Invalid results file. Expected a JSON object.');
        return;
    }
    let localResults = [];
    if (Array.isArray(data.results)) {
        localResults = data.results;
    } else if (Array.isArray(data)) {
        localResults = data;
    } else {
        alert('Invalid results file. Expected JSON with a "results" array.');
        return;
    }
    if (localResults.length > MAX_IMPORT_RESULTS) {
        ilog('Import truncated: ' + localResults.length + ' results exceeds cap of ' + MAX_IMPORT_RESULTS);
        localResults = localResults.slice(0, MAX_IMPORT_RESULTS);
    }
    // Filter/sanitize each entry up-front. Invalid entries are dropped rather than crashing the import.
    const skipped = [];
    localResults = localResults.map((lr, idx) => {
        const clean = sanitizeImportedResult(lr);
        if (!clean) skipped.push(idx);
        return clean;
    }).filter(Boolean);
    if (skipped.length > 0) ilog('Skipped ' + skipped.length + ' invalid result entries during import');

    // Detect Cloud PC vs AVD session host. The top-level scanMode field is
    // present on raw scanner JSON, but the dashboard's own "Export Results"
    // file drops it — so we also infer CPC origin from the results array
    // (presence of any C-* test or cloudpc-categorised entry). Otherwise a
    // re-imported dashboard export would be treated as a regular client scan
    // and the CPC's own browser-tagged B-LE-01/B-LE-02 entries (run inside
    // the CPC) would pollute the "This Device" / "ISP" cards on the importer's
    // laptop. Either signal is sufficient.
    const isCloudPcImport = data.scanMode === 'cloudpc'
        || localResults.some(r => /^C-/.test(String(r.id || '')))
        || localResults.some(r => (r.category || '').toLowerCase() === 'cloudpc'
            || (r.source || '').toLowerCase() === 'cloudpc');
    if (isCloudPcImport) {
        // Re-key any stale browser-tagged B-* entries to their C-* equivalents.
        // These were produced by the W365 page running inside the CPC's own
        // browser, so although they're tagged `source: browser`, they describe
        // the CPC, not the importing laptop. Without this remap the CPC's
        // location/IP/ISP appears as the user's device on the map.
        let rekeyed = 0;
        localResults = localResults.map(lr => {
            const id = String(lr.id || '');
            const target = BROWSER_TO_CPC_ID[id];
            if (!target) return lr;
            // If a real C-* entry for the same logical test is also present,
            // drop the duplicate B-* one rather than overwriting.
            const haveC = localResults.some(o => String(o.id) === target && o !== lr);
            if (haveC) { rekeyed++; return null; }
            rekeyed++;
            return { ...lr, id: target, source: 'cloudpc', category: 'cloudpc' };
        }).filter(Boolean);
        if (rekeyed > 0) ilog('Re-keyed ' + rekeyed + ' B-* entries from CPC import to C-* (these described the CPC, not the importer)');
        // Read hostType from scanner output (cloudpc, avd, avd-arc, or absent for older builds)
        if (data.hostType === 'avd-arc') {
            hostType = 'avd-arc';
            arcMetadata = data.arcMetadata || null;
            ilog('AVD Hybrid Session Host scan detected. Arc-projected region: ' +
                (arcMetadata?.location || 'unknown') +
                (arcMetadata?.resourceId ? ` (${arcMetadata.resourceId})` : ''));
        } else if (data.hostType === 'avd') {
            hostType = 'avd';
            ilog('AVD Session Host scan detected. Azure region: ' + (data.azureRegion || 'unknown'));
        } else {
            hostType = 'cloudpc';
            ilog('Cloud PC scan detected. Azure region: ' + (data.azureRegion || 'unknown'));
        }
        // Also try to infer from C-NET-01 IMDS result if hostType wasn't in the JSON
        if (!data.hostType) {
            const imdsResult = localResults.find(r => r.id === 'C-NET-01');
            if (imdsResult) {
                const rv = (imdsResult.resultValue || '').toLowerCase();
                const di = (imdsResult.detailedInfo || '').toLowerCase();
                if (rv.startsWith('avd') || di.includes('host type: avd')) {
                    hostType = 'avd';
                } else if (!rv.includes('cpc') && !di.includes('cpc') && !di.includes('host type: cloud pc')) {
                    // IMDS exists but no CPC indicators — likely AVD
                    if (di.includes('host type:')) hostType = di.includes('avd') ? 'avd' : 'cloudpc';
                }
            }
        }
        updateHostTypeLabels();
        // Reveal the CPC right-side cards on the map in ADDITIVE mode.
        // The `has-cloudpc` class shows the Cloud PC / Azure column alongside
        // the existing client-side cards (11-col grid). The exclusive
        // `cpc-mode` class — which HIDES the client-side cards — is reserved
        // for tabs where we have proof the dashboard is running ON a CPC
        // (URL ?mode=cloudpc set by the scanner exe, or a live IMDS probe).
        // Both of those run at init, before any import — so if cloudPcMode is
        // still false here, this is a laptop merging in someone's CPC scan
        // and we must NOT swallow the client view. The user can flip to
        // cpc-only via the Cloud PC Mode toggle if they actually want that.
        const mapDiagram = document.querySelector('.map-diagram');
        if (mapDiagram) mapDiagram.classList.add('has-cloudpc');
        // Hide the "run the local scanner first" info bar — we now have data.
        const cpcInfoBar = document.getElementById('cloudpc-info-bar');
        if (cpcInfoBar) cpcInfoBar.style.display = 'none';
        ilog(cloudPcMode
            ? 'CPC data merged into existing CPC-mode tab'
            : 'CPC data merged additively (end-to-end view) — client cards preserved');
        // NOTE: deliberately do NOT persist `w365-last-mode` here. An imported
        // JSON is data about *some* machine — not necessarily this one. If we
        // wrote the sticky flag on import, a user who imports a colleague's
        // CPC scan onto their laptop would get permanently forced into CPC
        // mode on every subsequent page load (across tab closures), even
        // after running a fresh local scan from their own laptop. The
        // sticky flag is reserved for evidence that THIS device is a CPC
        // (URL param ?mode=cloudpc set by the scanner exe, or successful
        // IMDS detection on the current machine).
        // Sync host-type dropdown and hide picker banner
        const htSel = document.getElementById('host-type-select');
        if (htSel) htSel.value = hostType;
        const picker = document.getElementById('host-type-picker');
        if (picker) picker.classList.add('hidden');
    } else {
        // Imported scan is from a regular client/laptop (not a CPC). Clear any
        // stale `w365-last-mode=cloudpc` sticky flag that an earlier CPC
        // import on this same browser may have left behind — otherwise the
        // page would re-promote to CPC mode on every reload even though the
        // user is now scanning their own laptop. Also flip the runtime mode
        // off if it's currently on from a previous CPC import.
        try { localStorage.removeItem('w365-last-mode'); } catch (e) {}
        if (cloudPcMode) {
            const toggle = document.getElementById('cpc-mode-toggle');
            if (toggle) toggle.checked = false;
            toggleCloudPcMode(false);
            ilog('CPC mode disabled — imported scan is from a regular client');
        }
    }

    // Import complete — remove the "importing" shroud applied by the inline
    // bootstrap so the map becomes visible again.
    document.documentElement.classList.remove('awaiting-scanner-import');

    // Remember when the scanner data was captured
    const importedTimestamp = data.scannerTimestamp || data.timestamp;
    _importedScanTimestampRaw = '';
    _importedScanTimestamp = '';
    if (importedTimestamp) {
        _importedScanTimestampRaw = truncateUnicode(String(importedTimestamp), 100);
        const parsedTimestamp = new Date(_importedScanTimestampRaw);
        _importedScanTimestamp = Number.isNaN(parsedTimestamp.getTime())
            ? _importedScanTimestampRaw
            : parsedTimestamp.toLocaleString();
    }

    // Remember machine name from imported data
    _importedMachineName = data.machineName
        ? truncateUnicode(String(data.machineName), 256)
        : '';

    // Legacy ID mapping: older scanner builds used L-CS-* IDs for cloud tests.
    // Remap them to the current numeric IDs so they match ALL_TESTS.
    const LEGACY_ID_MAP = {
        'L-CS-01': '17',   // Active RDP Session Detection
        'L-CS-02': '18',   // Session Round-Trip Latency
        'L-CS-03': '19',   // Session Frame Rate & Bandwidth
        'L-CS-04': '20',   // Connection Jitter
        'L-CS-05': '21'    // Frame Drops & Packet Loss
    };
    let remappedCount = 0;
    for (const lr of localResults) {
        const sid = String(lr.id);
        if (LEGACY_ID_MAP[sid]) {
            ilog('Remapping legacy ID ' + sid + ' → ' + LEGACY_ID_MAP[sid]);
            lr.id = LEGACY_ID_MAP[sid];
            remappedCount++;
        }
    }
    if (remappedCount > 0) ilog('Remapped ' + remappedCount + ' legacy L-CS-* IDs to numeric IDs');

    // Map local scanner IDs to our test list
    const allIds = localResults.map(r => r.id);
    const cloudIds = localResults.filter(r => (r.category||'').toLowerCase() === 'cloud').map(r => r.id);
    ilog('Processing ' + localResults.length + ' results. IDs: ' + allIds.join(', '));
    ilog('Cloud-category results: ' + (cloudIds.length > 0 ? cloudIds.join(', ') : 'NONE'));
    let importedCount = 0;
    let cloudCount = 0;
    for (const lr of localResults) {
        try {
            // Remove any existing result with this ID (coerce to string for safety)
            const lrId = String(lr.id);
            allResults = allResults.filter(r => String(r.id) !== lrId);

            const mapped = {
                id: lrId,
                name: lr.name || lrId,
                description: lr.description || '',
                category: lr.category || mapCategoryFromId(lrId),
                source: isCloudPcImport ? 'cloudpc' : (lr.source || 'local'),
                _fromImport: true,
                status: lr.status || 'Passed',
                resultValue: lr.resultValue || lr.result || '',
                detailedInfo: lr.detailedInfo || lr.details || '',
                duration: lr.duration || 0,
                remediationUrl: lr.remediationUrl || '',
                remediationText: lr.remediationText || ''
            };

            // Normalize scanner's specific cloudpc sub-categories to dashboard 'cloudpc'
            if (mapped.category && mapped.category.startsWith('cloudpc-'))
                mapped.category = 'cloudpc';

            allResults.push(mapped);

            // Update UI - find matching test definition or create inline
            const testDef = ALL_TESTS.find(t => String(t.id) === lrId);
            if (testDef) {
                if (mapped.category === 'cloud') {
                    ilog('  Cloud test ' + lrId + ': status=' + mapped.status + ', val=' + (mapped.resultValue || '').substring(0,80));
                }
                updateTestUI(lrId, mapped);
                if (mapped.category === 'cloud') cloudCount++;
            } else {
                ilog('  No ALL_TESTS match for id="' + lrId + '" (type=' + typeof lr.id + ', cat=' + mapped.category + ')');
                // Scanner version is newer than page — dynamically create a card
                console.warn(`Import: No test definition for ${lrId}, creating card dynamically`);
                const dynDef = { id: lrId, name: lr.name || lrId, description: lr.description || '', source: 'local', category: mapped.category };
                const container = document.getElementById(`tests-${mapped.category}`);
                if (container) {
                    const el = createTestElement(dynDef, mapped);
                    container.appendChild(el);
                }
            }

            importedCount++;
        } catch (itemErr) {
            console.error(`Import: Error processing result ${lr?.id}:`, itemErr);
        }
    }

    ilog('Import done: ' + importedCount + ' total, ' + cloudCount + ' cloud tests matched ALL_TESTS');

    // Build the set of imported IDs (used in stale-card loop below)
    const importedIds = new Set(localResults.map(r => String(r.id)));

    // Merge L-EP-02 (scanner probe for browser-blocked endpoints) into the
    // B-EP-01 card so users don't see the "run Local Scanner to verify" note
    // after they've already done exactly that.
    mergeBrowserBlockedEndpointResult();
    reconcileEgressGeoIpAgainstAfdPop();

    // Update summary and badges
    updateSummary(allResults);
    updateCategoryBadges(allResults);

    // Reveal the map (hidden until first test run or import)
    const mapContainer = document.getElementById('connectivity-map');
    if (mapContainer) mapContainer.classList.remove('hidden');

    updateConnectivityMap(allResults);
    updateSatelliteBanner(allResults);
    updateKeyFindings(allResults);
    updateExportButton();
    const info = document.getElementById('info-banner');
    info.classList.remove('hidden');
    const machineName = data.machineName ? bidiIsolateHtml(String(data.machineName)) : '';
    const azureRegion = data.azureRegion ? bidiIsolateHtml(String(data.azureRegion)) : '';
    const scanTime = importedTimestamp ? bidiIsolateHtml(_importedScanTimestamp) : '';
    const importLabel = isCloudPcImport ? `${hostLabelShort()} scan` : 'local scan';
    info.querySelector('.info-text').innerHTML =
        `<strong>Imported ${importedCount} ${importLabel} results.</strong> ` +
        (machineName ? `Machine: ${machineName}. ` : '') +
        (azureRegion ? `Azure Region: ${azureRegion}. ` : '') +
        (scanTime ? `Scanned: ${scanTime}. ` : '') +
        'Combined results are shown below.';

    // Hide download banner if we have local results
    if (importedCount > 0) hideDownloadBanner();

    // Cloud PC section is always visible — just manage the info bar
    const cloudPcSection = document.getElementById('cloudpc-diagnostics-section');
    const hasCloudPcResults = allResults.some(r => r.category === 'cloudpc');
    if (cloudPcSection) {
        const cpcInfoBar = document.getElementById('cloudpc-info-bar');
        if (cpcInfoBar) cpcInfoBar.style.display = hasCloudPcResults ? 'none' : '';
    }

    // Show the extended map with Cloud PC cards if Cloud PC data present
    if (hasCloudPcResults) {
        const mapDiagram = document.querySelector('.map-diagram');
        if (mapDiagram) mapDiagram.classList.add('has-cloudpc');
    }

    // Hide the cloud info bar if we imported any cloud results
    const hasCloudResults = allResults.some(r => r.category === 'cloud' && (r.source === 'local' || r.source === 'cloudpc'));
    if (hasCloudResults) {
        const cloudInfoBar = document.getElementById('cloud-info-bar');
        if (cloudInfoBar) cloudInfoBar.style.display = 'none';
    }

    // Restore any C-* cards that were hidden by a previous stale-card pass
    // (Section is always visible now, so individual card display matters)
    for (const test of ALL_TESTS) {
        if (test.source === 'cloudpc') {
            const el = document.getElementById(`test-${test.id}`);
            if (el) { el.style.display = ''; el.classList.remove('hidden'); }
            continue;
        }
        if (test.source !== 'local') continue;
        // A CPC scan is MERGED additively on top of the existing client/local
        // results — it contains only C-* IDs, so `importedIds` never includes
        // the laptop's own L-* tests. Hiding local-source cards here would wipe
        // every previously-imported local-scanner result (Local Environment,
        // local TCP/UDP probes, etc.) the moment the user merges the cloud side.
        // Only prune stale local cards when THIS import is itself a local scan
        // that legitimately supersedes the prior one.
        if (isCloudPcImport) continue;
        if (importedIds.has(String(test.id))) continue;
        const el = document.getElementById(`test-${test.id}`);
        if (el) el.style.display = 'none';
    }

    // Final pass: ensure all C-* cards are visible (belt-and-suspenders)
    restoreCpcCards();
}

/**
 * Ensure all Cloud PC test cards are visible in the DOM.
 * Called after any operation that could inadvertently hide them.
 */
function restoreCpcCards() {
    for (const test of ALL_TESTS) {
        if (test.source !== 'cloudpc') continue;
        const el = document.getElementById(`test-${test.id}`);
        if (el) { el.style.display = ''; el.classList.remove('hidden'); }
    }
}

// ── Helpers ──
function mapCategoryFromId(id) {
    if (!id) return 'local';
    // Cloud PC tests (C-* prefix)
    if (id.startsWith('C-')) return 'cloudpc';
    if (id.includes('-EP-')) return 'endpoint';
    if (id.includes('-LE-')) return 'local';
    if (id.includes('-TCP-')) return 'tcp';
    if (id.includes('-UDP-')) return 'udp';
    if (id.includes('-CS-')) return 'cloud';
    // WPF Cloud Session test IDs (17, 17b, 17c, 18-24)
    const num = parseInt(id);
    if (num >= 17 && num <= 24) return 'cloud';
    if (id === '17b' || id === '17c') return 'cloud';
    return 'local';
}

// ─── Network address helpers ─────────────────────────────────────────
// IP family detection: presence of ':' is sufficient — IPv4-mapped IPv6
// (::ffff:1.2.3.4) is rare in browser/STUN reflexive context and treating
// it as IPv6 is the right call for dual-stack identification.
function isIpv6(ip) { return typeof ip === 'string' && ip.includes(':'); }
function isIpv4(ip) { return typeof ip === 'string' && /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(ip); }

// RFC 6598 carrier-grade NAT range: 100.64.0.0/10 (100.64.0.0 — 100.127.255.255).
// This is the address space ISPs assign to subscribers WAN-side when CGNAT is
// in use. Subscribers behind CGNAT do NOT see this address externally — their
// HTTP/STUN reflexive IPs are the ISP's shared public IP. The deterministic
// external signal is therefore traceroute hops, NOT the egress IP.
function isCgnRange(ip) {
    if (!isIpv4(ip)) return false;
    const [a, b] = ip.split('.').map(Number);
    return a === 100 && b >= 64 && b <= 127;
}

// Examine traceroute output (L-TCP-10) for hops in 100.64.0.0/10.
// Returns the list of CGN hops found (empty = none).
function findCgnHopsInTraceroute(results) {
    const trace = results.find(x => x.id === 'L-TCP-10');
    if (!trace || !trace.detailedInfo) return [];
    const hops = [];
    // Match lines like "║  2    100.65.4.1   7ms" or "  2    100.65.4.1   7ms"
    const re = /(?:^|\n)[^\n]*?(?:\d+)\s+(100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3})/g;
    let m;
    while ((m = re.exec(trace.detailedInfo)) !== null) {
        if (!hops.includes(m[1])) hops.push(m[1]);
    }
    return hops;
}

// ─── HTTP vs UDP egress-split helpers ────────────────────────────────
// B-UDP-01 probes stun.azure.com (20.202.0.0/16), which is NOT a Windows 365
// range. SWG agents — notably Microsoft Global Secure Access — commonly forward
// it through their tunnel while correctly bypassing the W365 TURN range, so a
// mismatch between its reflexive IP and the HTTP egress describes the SWG
// forwarding profile, not the RDP path. B-UDP-03 (C-UDP-05 when imported from a
// Cloud PC) probes the TURN relay itself and is the RDP-relevant UDP egress.
function extractTurnReflexiveIp(results, ids = ['B-UDP-03', 'C-UDP-05']) {
    const t = results.find(x => ids.includes(x.id) && x.status === 'Passed');
    const m = t?.detailedInfo?.match(/Reflexive address:\s*(\S+):\d+/);
    return m ? m[1] : '';
}

// Only the scanner's structured "agent running" lines are trusted: remediation
// prose elsewhere names vendors as examples ("an SWG (e.g. Global Secure Access,
// Zscaler)"), which would mis-attribute the forwarder.
const SWG_FORWARDING_AGENTS = [
    [/globalsecureaccess|global secure access/i, 'Global Secure Access'],
    [/zscaler|zsatunnel/i, 'Zscaler'],
    [/netskope|stagentsvc/i, 'Netskope'],
    [/warp-svc|cloudflare warp/i, 'Cloudflare WARP'],
    [/acumbrellaagent|cisco umbrella/i, 'Cisco Umbrella'],
    [/forcepoint|fa_scheduler/i, 'Forcepoint'],
    [/\biboss\b/i, 'iboss'],
];
function detectSwgForwardingAgent(results) {
    const ids = new Set(['L-TCP-07', 'C-TCP-07', 'L-UDP-05', 'L-LE-17', 'C-LE-05']);
    const evidence = results
        .filter(x => ids.has(x.id) && x.detailedInfo)
        .flatMap(x => x.detailedInfo.split('\n'))
        .filter(l => /process running:|SWG\/ZTNA agent running|\[running\b/i.test(l));
    for (const line of evidence) {
        const hit = SWG_FORWARDING_AGENTS.find(([re]) => re.test(line));
        if (hit) return hit[1];
    }
    return '';
}

// Both sides of an egress comparison must come from the same GeoIP provider,
// otherwise a name-vs-code (or GPS vs IP) mismatch reads as a different
// country/region. Memoised per IP; failures are not cached.
const _ipGeoCache = new Map();
function lookupIpGeo(ip) {
    if (!ip) return Promise.resolve({});
    if (!_ipGeoCache.has(ip)) {
        _ipGeoCache.set(ip, fetch(`https://ipinfo.io/${ip}/json`, {
            signal: AbortSignal.timeout(5000), cache: 'no-store'
        }).then(r => {
            if (!r.ok) throw new Error(`HTTP ${r.status}`);
            return r.json();
        }).catch(() => {
            _ipGeoCache.delete(ip);
            return {};
        }));
    }
    return _ipGeoCache.get(ip);
}

function formatGeoLabel(city, country) {
    return [city, country].filter(Boolean).join(', ') || 'unknown';
}

// Helper: extract VPN/SWG names from resultValue "VPN detected (Name) — ..." or detailedInfo
function extractVpnNames(tests) {    const names = new Set();
    for (const t of tests) {
        if (!t) continue;
        // Try resultValue first: "VPN/SWG detected (Name1, Name2) — ..."
        const rvMatch = (t.resultValue || '').match(/detected\s*\(([^)]+)\)/i);
        if (rvMatch) {
            rvMatch[1].split(',').map(s => s.trim()).filter(Boolean).forEach(n => names.add(n));
        }
        // Also check detailedInfo for "VPN adapter detected: Name (Desc)" or "SWG process running: Name (PID: ...)"
        if (t.detailedInfo) {
            t.detailedInfo.split('\n')
                .filter(l => /VPN adapter detected:|SWG.*process running:/i.test(l))
                .forEach(l => {
                    const m = l.match(/(?:detected|running):\s*([^\s(]+(?:\s+[^\s(]+)*)/i);
                    if (m) {
                        let name = m[1].trim();
                        name = name.replace(/\s*\(.*$/, '').trim();
                        if (name) names.add(name);
                    }
                });
        }
    }
    return [...names];
}

// Extract the actual interceptor names from test results (for Warning state).
// Looks for: new format "Intercepting RDP traffic (System proxy, ...)" in resultValue,
// or falls back to ⚠ lines in detailedInfo (works with old scanner output).
function extractInterceptorNames(tests) {
    for (const t of tests) {
        if (!t) continue;
        // New scanner format: "Intercepting RDP traffic (System proxy, VPN name)"
        const m = (t.resultValue || '').match(/Intercepting[^(]*\(([^)]+)\)/i);
        if (m) return m[1].trim();
    }
    // Fallback for old scanner: parse ⚠ lines from detailedInfo
    const interceptors = [];
    for (const t of tests) {
        if (!t || !t.detailedInfo) continue;
        for (const line of t.detailedInfo.split('\n')) {
            if (!/⚠|\\u26A0/.test(line)) continue;
            if (/system proxy/i.test(line)) { interceptors.push('System proxy'); continue; }
            if (/WinHTTP/i.test(line)) { interceptors.push('WinHTTP proxy'); continue; }
            if (/routes.*VPN|VPN.*interface/i.test(line)) {
                const vm = line.match(/gateway.*routes via VPN interface\s+(\S+)/i);
                interceptors.push(vm ? `VPN (${vm[1]})` : 'VPN tunnel');
                continue;
            }
            if (/HTTP_PROXY|HTTPS_PROXY|ALL_PROXY/i.test(line)) { interceptors.push('Proxy env var'); continue; }
            if (/routes through VPN/i.test(line)) { interceptors.push('VPN tunnel'); continue; }
        }
    }
    return [...new Set(interceptors)].join(', ') || '';
}

// Extract the precise W365/AVD service ranges a VPN/tunnel is actually capturing
// (i.e. NOT being bypassed), from the scanner's routing-table analysis written
// into detailedInfo by ProbeAvdServiceRanges. Returns labelled, de-duplicated
// strings the user can act on, e.g. "40.64.144.0/20 (via VPN tunnel)".
function extractVpnCapturedRanges(tests) {
    const out = [];
    const seen = new Set();
    const push = (range, via) => {
        const r = (range || '').trim();
        const key = r + '|' + via;
        if (r && !seen.has(key)) { seen.add(key); out.push(`${r} (${via})`); }
    };
    // Split "a/24, b/16 (within X)" into individual CIDRs, dropping trailing prose.
    const splitRanges = (s) => s.split(',')
        .map(x => x.replace(/\s*\u2014.*$/, '').trim())
        .filter(Boolean);
    for (const t of tests) {
        if (!t || !t.detailedInfo) continue;
        for (const raw of t.detailedInfo.split('\n')) {
            const line = raw.trim();
            let m = line.match(/VPN tunnel is carrying W365\/AVD traffic for:\s*(.+)$/i);
            if (m) { splitRanges(m[1]).forEach(r => push(r, 'via VPN tunnel')); continue; }
            m = line.match(/egresses via an UNRECOGNISED non-primary interface for:\s*(.+)$/i);
            if (m) { splitRanges(m[1].split('\u2014')[0]).forEach(r => push(r, 'diverted \u2014 unrecognised interface')); continue; }
            m = line.match(/RDP gateway\s+([\d.]+)\s*\(([^)]+)\)\s*routes via VPN/i);
            if (m) { push(m[2] || m[1], 'RDP gateway via VPN'); continue; }
        }
    }
    return out;
}

// Parse the scanner's per-solution "══ Detected security solutions (N) ══" block
// (written by L-TCP-07 / RunProxyVpnDetection when more than one VPN/SWG is
// present) into structured entries so the dashboard can render EACH VPN/SWG on
// its own row with its own bypass verdict. Returns [{ kind, name, ok, detail[] }].
function extractSecuritySolutions(tests) {
    for (const t of tests) {
        if (!t || !t.detailedInfo) continue;
        const lines = t.detailedInfo.split('\n');
        const start = lines.findIndex(l => /Detected security solutions/i.test(l));
        if (start === -1) continue;
        const solutions = [];
        let cur = null;
        for (let i = start + 1; i < lines.length; i++) {
            const trimmed = lines[i].trim();
            if (!trimmed) continue;            // skip blank lines inside the block
            if (!/^\s/.test(lines[i])) break;  // an un-indented line ends the block
            const hdr = trimmed.match(/^\d+\.\s*(VPN tunnel|SWG\/security agent):\s*(.+)$/i);
            if (hdr) {
                const kind = /VPN/i.test(hdr[1]) ? 'VPN' : 'SWG';
                let name = hdr[2].trim();
                if (kind === 'VPN') name = name.replace(/\s*\(.*$/, '').trim(); // drop "(Description)"
                cur = { kind, name, ok: null, detail: [] };
                solutions.push(cur);
                continue;
            }
            if (!cur) continue;
            if (/^⚠/.test(trimmed)) { cur.ok = false; cur.detail.push(trimmed.replace(/^⚠\s*(ISSUE:)?\s*/, '')); continue; }
            if (/^✓/.test(trimmed)) { if (cur.ok === null) cur.ok = true; cur.detail.push(trimmed.replace(/^✓\s*/, '')); continue; }
            cur.detail.push(trimmed); // continuation / range sub-line
        }
        if (solutions.length) return solutions;
    }
    return [];
}

// ── Export results as a text report ──
// ═══════════════════════════════════════════════════════════════════
//  Key-Findings Summary (used by text, JSON and CSV exports)
// ═══════════════════════════════════════════════════════════════════
// Single source of truth for the "what's wrong at a glance" block that
// appears at the top of every export format. Calls runAnalysisEngine()
// from ai-analysis.js (same engine as the in-app Analysis Panel) and
// shapes the output three ways:
//   .textBlock    — bulleted block for the .txt report header
//   .jsonObject   — structured object for the .json export
//   .csvComments  — '#'-prefixed lines for the CSV header (Excel and
//                   pandas read_csv(comment='#') both skip them)
// Caps: all criticals always included; up to MAX_WARN warnings; up to
// MAX_INFO infos. Overflow is summarised as "+N more — see full results".
function buildKeyFindingsSummary(results) {
    const MAX_WARN = 5;
    const MAX_INFO = 3;
    const empty = {
        textBlock: '',
        jsonObject: { qualityScore: null, qualityLabel: null, criticalCount: 0, warningCount: 0, infoCount: 0, passedCount: 0, findings: [] },
        csvComments: []
    };

    if (!results || results.length === 0) return empty;
    if (typeof runAnalysisEngine !== 'function') return empty;

    let analysis;
    try { analysis = runAnalysisEngine(results); }
    catch (e) { console.warn('Analysis engine failed in export summary:', e); return empty; }

    const findings = Array.isArray(analysis?.findings) ? analysis.findings : [];
    const qs = analysis?.qualityScore;
    const qualityScore = (qs && qs.hasData && typeof qs.score === 'number') ? qs.score : null;
    const qualityLabel = qualityScore == null ? null
        : qualityScore >= 80 ? 'Good'
        : qualityScore >= 50 ? 'Fair' : 'Poor';

    const criticals = findings.filter(f => f.severity === 'critical');
    const warnings  = findings.filter(f => f.severity === 'warning');
    const infos     = findings.filter(f => f.severity === 'info');
    const passed    = results.filter(r => r.status === 'Passed').length;

    // ── Text block ──
    const divider = '─'.repeat(72);
    const lines = [];
    lines.push(divider);
    const header = qualityScore != null
        ? `  KEY FINDINGS                          Quality Score: ${qualityScore} / 100 (${qualityLabel})`
        : '  KEY FINDINGS';
    lines.push(header);
    lines.push(divider);
    const countParts = [];
    if (criticals.length) countParts.push(`${criticals.length} critical`);
    if (warnings.length)  countParts.push(`${warnings.length} warning${warnings.length === 1 ? '' : 's'}`);
    if (infos.length)     countParts.push(`${infos.length} info`);
    countParts.push(`${passed} passed`);
    lines.push(`  ${countParts.join(' · ')}`);
    lines.push('');

    if (findings.length === 0) {
        lines.push('  ✓ All tests passed — no issues detected.');
    } else {
        // Critical: show title + indented detail line for context
        for (const f of criticals) {
            lines.push(`  ● CRITICAL  ${f.title}`);
            if (f.detail) {
                // Wrap detail to ~60 chars indented under the title
                const words = String(f.detail).split(/\s+/);
                let buf = '              ';
                for (const w of words) {
                    if ((buf + ' ' + w).length > 74) { lines.push(buf); buf = '              '; }
                    buf += (buf.endsWith('  ') ? '' : ' ') + w;
                }
                if (buf.trim()) lines.push(buf);
            }
            lines.push('');
        }
        // Warnings: single-line each, capped
        const shownWarnings = warnings.slice(0, MAX_WARN);
        for (const f of shownWarnings) lines.push(`  ⚠ WARNING   ${f.title}`);
        if (warnings.length > MAX_WARN) {
            lines.push(`              +${warnings.length - MAX_WARN} more warning${warnings.length - MAX_WARN === 1 ? '' : 's'} — see full results below`);
        }
        if (shownWarnings.length && infos.length) lines.push('');
        // Infos: single-line each, capped
        const shownInfos = infos.slice(0, MAX_INFO);
        for (const f of shownInfos) lines.push(`  ℹ INFO      ${f.title}`);
        if (infos.length > MAX_INFO) {
            lines.push(`              +${infos.length - MAX_INFO} more info item${infos.length - MAX_INFO === 1 ? '' : 's'} — see full results below`);
        }
        lines.push('');
        lines.push('  See full results below for remediation detail.');
    }

    // ── CSV comment lines ──
    const csvComments = [];
    const qsSuffix = qualityScore != null ? ` — Quality Score: ${qualityScore}/100 (${qualityLabel})` : '';
    csvComments.push(`# W365 Connectivity Diagnostics${qsSuffix}`);
    csvComments.push(`# Summary: ${countParts.join(', ')}`);
    for (const f of criticals) csvComments.push(`# CRITICAL: ${f.title}`);
    const wShown = warnings.slice(0, MAX_WARN);
    for (const f of wShown) csvComments.push(`# WARNING:  ${f.title}`);
    if (warnings.length > MAX_WARN) csvComments.push(`# WARNING:  +${warnings.length - MAX_WARN} more — see rows below`);

    // ── JSON object ──
    const jsonObject = {
        qualityScore,
        qualityLabel,
        criticalCount: criticals.length,
        warningCount:  warnings.length,
        infoCount:     infos.length,
        passedCount:   passed,
        findings: findings.map(f => ({
            severity:    f.severity,
            title:       f.title,
            detail:      f.detail || '',
            remediation: f.remediation || ''
        }))
    };

    return { textBlock: lines.join('\n'), jsonObject, csvComments };
}

async function generateExportText() {
    if (allResults.length === 0) return '';

    const exportResults = dedupeResultsById(allResults);

    // Always fetch fresh location at export time — use shared resolver
    const freshLoc = await fetchUserLocation();

    // Update the B-LE-01 result in allResults with fresh data
    if (freshLoc) {
        const freshLocStr = freshLoc.source === 'browser'
            ? `${freshLoc.city}, ${freshLoc.region}, ${freshLoc.country}`
            : `${freshLoc.region}, ${freshLoc.country}`;
        const freshDetail = `Public IP: ${freshLoc.ip}\nLocation: ${freshLoc.city}, ${freshLoc.region}, ${freshLoc.country}\nCoordinates: ${freshLoc.lat}, ${freshLoc.lon}\nSource: ${freshLoc.source === 'browser' ? 'Browser Geolocation' : 'GeoIP'}`;
        const existing = allResults.find(r => r.id === 'B-LE-01');
        if (existing) {
            existing.resultValue = freshLocStr;
            existing.detailedInfo = freshDetail;
            existing.status = 'Passed';
            updateTestUI('B-LE-01', existing);
        }
    }

    const lines = [];
    const divider = '═'.repeat(72);
    const thinDiv = '─'.repeat(72);

    const env = collectEnvironmentSnapshot();

    lines.push(divider);
    lines.push('  Windows 365 Connectivity Diagnostics — Text Report');
    lines.push(divider);
    lines.push(`  Generated:  ${new Date().toLocaleString()}`);
    if (_importedMachineName) lines.push(`  Device:     ${_importedMachineName}`);
    lines.push(`  Timezone:   ${env.timezone || 'Unknown'} (UTC offset ${-env.timezoneOffsetMinutes / 60}h)`);
    lines.push(`  Locale:     ${env.locale || 'Unknown'}`);
    lines.push(`  Platform:   ${env.platform || 'Unknown'}${env.mobile ? ' (mobile)' : ''}`);
    lines.push(`  User Agent: ${env.userAgent}`);
    if (env.connection) {
        const c = env.connection;
        const bits = [];
        if (c.effectiveType) bits.push(`type=${c.effectiveType}`);
        if (c.downlinkMbps != null) bits.push(`downlink=${c.downlinkMbps}Mbps`);
        if (c.rttMs != null) bits.push(`rtt=${c.rttMs}ms`);
        if (c.saveData) bits.push('saveData=on');
        if (bits.length) lines.push(`  NetInfo:    ${bits.join(', ')}`);
    }
    if (env.cacheVersion) lines.push(`  Build:      v=${env.cacheVersion}`);

    // Current user location — fresh data just fetched above
    if (freshLoc) {
        const locLabel = freshLoc.source === 'browser'
            ? `${freshLoc.city}, ${freshLoc.region}, ${freshLoc.country}`
            : `${freshLoc.region}, ${freshLoc.country}`;
        lines.push(`  Location:   ${locLabel} (${freshLoc.source === 'browser' ? 'GPS/WiFi' : 'GeoIP'})`);
        lines.push(`  Public IP:  ${freshLoc.ip}`);
    } else {
        const userLocResult = allResults.find(r => r.id === 'B-LE-01' && r.status === 'Passed');
        if (userLocResult) {
            lines.push(`  Location:   ${userLocResult.resultValue}`);
            const pubIp = (userLocResult.detailedInfo || '').split('\n')
                .find(l => l.startsWith('Public IP:'));
            if (pubIp) lines.push(`  ${pubIp}`);
        }
    }

    // Note when scanner data was captured (may differ from current location)
    const scannerResults = allResults.filter(r => r.source === 'local');
    if (scannerResults.length > 0 && _importedScanTimestamp) {
        lines.push(`  Scanner data from: ${_importedScanTimestamp}`);
        // Warn if scanner location differs from current fresh location
        if (freshLoc) {
            const currentRegion = freshLoc.region.toLowerCase();
            const test27 = scannerResults.find(r => r.id === '27');
            if (test27 && test27.detailedInfo) {
                const egressLine = test27.detailedInfo.split('\n')
                    .find(l => l.trim().startsWith('Your egress location:'));
                if (egressLine) {
                    const scannerLoc = egressLine.replace(/.*Your egress location:\s*/i, '').trim();
                    if (scannerLoc && !scannerLoc.toLowerCase().includes(currentRegion)) {
                        lines.push(`  ⚠ Scanner was run from: ${scannerLoc}`);
                        lines.push(`    Current location differs — re-run the scanner for accurate results.`);
                    }
                }
            }
        }
    }

    lines.push('');

    // Summary counts
    const passed = allResults.filter(r => r.status === 'Passed').length;
    const warnings = allResults.filter(r => r.status === 'Warning').length;
    const failed = allResults.filter(r => r.status === 'Failed' || r.status === 'Error').length;
    const skipped = allResults.filter(r => r.status === 'Skipped').length;

    lines.push(`  Summary: ${allResults.length} tests — ${passed} passed, ${warnings} warnings, ${failed} failed` +
        (skipped > 0 ? `, ${skipped} skipped` : ''));
    lines.push('');

    // ── Key Findings block (top-of-report highlights) ──
    const keySummary = buildKeyFindingsSummary(allResults);
    if (keySummary.textBlock) {
        lines.push(keySummary.textBlock);
        lines.push('');
    }

    // ── Connectivity Overview (quick-glance summary) ──
    lines.push(divider);
    lines.push('  Connectivity Overview');
    lines.push(divider);
    lines.push('');

    // Helper: find a result by ID
    const r = id => allResults.find(x => x.id === id);

    // 1. User Location
    if (freshLoc) {
        const locLabel = freshLoc.source === 'browser'
            ? `${freshLoc.city}, ${freshLoc.region}, ${freshLoc.country}`
            : `${freshLoc.region}, ${freshLoc.country}`;
        lines.push(`  User Location:     ${locLabel}  (IP: ${freshLoc.ip})`);
    } else {
        const loc = r('B-LE-01');
        lines.push(`  User Location:     ${loc ? loc.resultValue : 'Unknown'}`);
    }

    // 2. RDP Egress Location (prefer test 27, fallback to L-TCP-09 "Your location:")
    const egress27 = r('27');
    if (egress27 && egress27.detailedInfo) {
        const eLine = egress27.detailedInfo.split('\n').find(l => l.trim().startsWith('Your egress location:'));
        const egressVal = eLine ? eLine.replace(/.*Your egress location:\s*/i, '').trim() : egress27.resultValue;
        lines.push(`  RDP Egress:        ${egressVal}`);
        const gpsCoords = freshLoc ? { lat: Number(freshLoc.lat), lon: Number(freshLoc.lon) } : extractCoordinatesFromDetailedInfo(r('B-LE-01')?.detailedInfo);
        const egressCoords = extractCoordinatesFromDetailedInfo(egress27.detailedInfo, ['Egress coordinates:']);
        if (gpsCoords && egressCoords) {
            const distance = haversineDistanceKm(gpsCoords.lat, gpsCoords.lon, egressCoords.lat, egressCoords.lon);
            lines.push(`  User GPS → Egress:${' '.repeat(1)}${formatDistanceKmMi(distance)}`);
        }
    } else {
        // Fallback: L-TCP-09 (Gateway Used) includes the scanner's own GeoIP as "Your location:"
        const gw09f = r('L-TCP-09');
        if (gw09f && gw09f.detailedInfo) {
            const locLine = gw09f.detailedInfo.split('\n').find(l => l.trim().startsWith('Your egress location:') || l.trim().startsWith('Your location:'));
            if (locLine) {
                const egressVal = locLine.replace(/.*Your egress location:\s*/i, '').replace(/.*Your location:\s*/i, '').trim();
                lines.push(`  RDP Egress:        ${egressVal}  (scanner GeoIP)`);
            } else {
                lines.push(`  RDP Egress:        (requires Local Scanner)`);
            }
        } else {
            lines.push(`  RDP Egress:        (requires Local Scanner)`);
        }
    }

    // 3. AFD Location (prefer scanner L-TCP-09, fallback to browser B-TCP-02)
    const gw09 = r('L-TCP-09');
    const afd02 = r('B-TCP-02');
    if (gw09 && gw09.detailedInfo) {
        const popLine = gw09.detailedInfo.split('\n').find(l => l.trim().startsWith('AFD PoP:'));
        if (popLine) {
            lines.push(`  AFD Edge PoP:      ${popLine.replace(/.*AFD PoP:\s*/i, '').trim()}`);
        } else if (afd02) {
            lines.push(`  AFD Edge PoP:      ${afd02.resultValue}`);
        } else {
            lines.push(`  AFD Edge PoP:      Unknown`);
        }
    } else if (afd02) {
        lines.push(`  AFD Edge PoP:      ${afd02.resultValue}`);
    } else {
        lines.push(`  AFD Edge PoP:      (not tested)`);
    }

    // 4. Gateway Location & Latency (from L-TCP-09 + L-TCP-04)
    if (gw09 && gw09.detailedInfo) {
        const regionLine = gw09.detailedInfo.split('\n').find(l => l.trim().startsWith('Azure Region:'));
        const geoLine = gw09.detailedInfo.split('\n').find(l => l.trim().startsWith('GeoIP Location:'));
        const distLine = gw09.detailedInfo.split('\n').find(l => l.trim().startsWith('Distance from egress:') || l.trim().startsWith('Distance from you:'));
        const regionVal = regionLine ? regionLine.replace(/.*Azure Region:\s*/i, '').trim() : '';
        const geoVal = geoLine ? geoLine.replace(/.*GeoIP Location:\s*/i, '').trim() : '';
        let gwSummary = regionVal || geoVal || gw09.resultValue;
        if (geoVal && regionVal) gwSummary = `${regionVal}  (${geoVal})`;
        if (distLine) gwSummary += `  — ${distLine.replace(/.*Distance from egress:\s*/i, '').replace(/.*Distance from you:\s*/i, '').trim()}`;
        // try to find TCP latency from L-TCP-04
        const gw04 = r('L-TCP-04');
        if (gw04 && gw04.detailedInfo) {
            const tcpLine = gw04.detailedInfo.split('\n').find(l => l.includes('[RDP Gateway]'));
            if (tcpLine) {
                const latLine = gw04.detailedInfo.split('\n')
                    .slice(gw04.detailedInfo.split('\n').indexOf(tcpLine))
                    .find(l => l.trim().match(/TCP connected in \d+ms/));
                if (latLine) {
                    const ms = latLine.match(/(\d+)ms/);
                    if (ms) gwSummary += `  — TCP ${ms[1]}ms`;
                }
            }
        }
        lines.push(`  RDP Gateway:       ${gwSummary}`);
    } else {
        lines.push(`  RDP Gateway:       (requires Local Scanner)`);
    }

    // 5. TURN Relay Location & Latency (L-UDP-04 + L-UDP-03)
    const turn04 = r('L-UDP-04');
    if (turn04 && turn04.status !== 'Skipped') {
        let turnSummary = turn04.resultValue || 'Unknown';
        const turn03 = r('L-UDP-03');
        if (turn03 && turn03.status === 'Passed') {
            // Parse latency from L-UDP-03 detailedInfo ("Latency: 12ms") or resultValue ("— 12ms RTT")
            let latMs = '';
            if (turn03.detailedInfo) {
                const latLine = turn03.detailedInfo.split('\n').find(l => l.trim().startsWith('Latency:'));
                if (latLine) latMs = latLine.replace(/.*Latency:\s*/i, '').trim();
            }
            if (!latMs) {
                const rttMatch = (turn03.resultValue || '').match(/(\d+)\s*ms\s*RTT/i);
                if (rttMatch) latMs = `${rttMatch[1]}ms`;
            }
            if (latMs) turnSummary += `  — ${latMs} RTT`;
        }
        lines.push(`  TURN Relay:        ${turnSummary}`);
    } else {
        lines.push(`  TURN Relay:        (requires Local Scanner)`);
    }

    lines.push('');

    // 6. TCP (RDP) Security Report
    // Browser-native proxy detection for the text report
    let reportHttpIp = freshLoc?.ip || '';
    if (!reportHttpIp) {
        const locR = r('B-LE-01');
        if (locR?.detailedInfo) {
            const m = locR.detailedInfo.match(/Public IP:\s*(\S+)/);
            if (m) reportHttpIp = m[1];
        }
    }
    let reportStunIp = '';
    const stunR = r('B-UDP-01');
    if (stunR?.detailedInfo) {
        const m = stunR.detailedInfo.match(/Reflexive IP:\s*(\S+)/);
        if (m) reportStunIp = m[1];
    }

    const tcpTls = r('L-TCP-06');
    const tcpDns = r('L-TCP-08');
    const tcpVpn = r('L-TCP-07');

    // Classify why HTTP and STUN egress IPs differ. Order of evidence:
    //   1. IPv4 vs IPv6                                 → dual-stack (no fault)
    //   2. Traceroute (L-TCP-10) hops in 100.64.0.0/10  → CGNAT confirmed
    //   3. W365 TURN reflexive ≠ stun.azure.com reflexive → SWG forwards non-W365 UDP
    //   4. Different country/region codes on GeoIP      → split-path (informational:
    //      stun.azure.com is not a W365 range)
    //   5. Same country/region, same family, no CGN evidence → different egress paths
    let reportStunCountry = '';
    let reportStunCity = '';
    let reportHttpCountry = '';
    let reportHttpCity = '';
    let reportIsSplitPath = false;
    let reportIsDualStack = false;
    let reportCgnHops = [];
    const reportTurnIp = extractTurnReflexiveIp(allResults, ['B-UDP-03']);
    const reportSwgAgent = detectSwgForwardingAgent(allResults);
    let reportTurnSplit = false;
    if (reportHttpIp && reportStunIp && reportHttpIp !== reportStunIp) {
        const [stunGeo, httpGeo] = await Promise.all([lookupIpGeo(reportStunIp), lookupIpGeo(reportHttpIp)]);
        reportStunCountry = stunGeo.country || '';
        reportStunCity = stunGeo.city || '';
        reportHttpCountry = httpGeo.country || '';
        reportHttpCity = httpGeo.city || '';
        reportTurnSplit = !!reportTurnIp && reportTurnIp !== reportStunIp
            && isIpv6(reportTurnIp) === isIpv6(reportStunIp);
        if (reportStunCountry && reportHttpCountry &&
            reportStunCountry.toUpperCase() !== reportHttpCountry.toUpperCase()) {
            reportIsSplitPath = true;
        }
        // IPv4 vs IPv6 = dual-stack (most common explanation when on UK/EU broadband)
        reportIsDualStack = (isIpv6(reportHttpIp) && isIpv4(reportStunIp))
                         || (isIpv4(reportHttpIp) && isIpv6(reportStunIp));
        // Definitive CGNAT signal: traceroute hops in 100.64.0.0/10
        reportCgnHops = findCgnHopsInTraceroute(allResults);
    }

    if (tcpTls || tcpDns || tcpVpn || (reportHttpIp && reportStunIp)) {
        lines.push(`  TCP-based RDP Path Optimisation:`);
        if (tcpTls) {
            const icon = tcpTls.status === 'Passed' ? '✓' : '⚠';
            lines.push(`    ${icon} TLS Inspection:   ${tcpTls.resultValue}`);
        }
        if (tcpDns) {
            const icon = tcpDns.status === 'Passed' ? '✓' : '⚠';
            lines.push(`    ${icon} DNS Hijacking:    ${tcpDns.resultValue}`);
        }
        if (tcpVpn) {
            // Smart display: prefer showing VPN detection status over raw resultValue
            const turnVpnRef = r('L-UDP-07') || r('C-UDP-07');
            const vpnNamesReport = extractVpnNames([tcpVpn, turnVpnRef]);
            const tcpTimedOutR = /timed out/i.test(tcpVpn.resultValue);
            if (tcpTimedOutR && vpnNamesReport.length > 0) {
                // TCP timed out but VPN detected via UDP — show the VPN name
                lines.push(`    ✓ Proxy/VPN/SWG:    VPN detected (${vpnNamesReport.join(', ')}) — RDP correctly bypassed (split-tunnel)`);
                lines.push(`                        (TCP test timed out — VPN status inferred from UDP test)`);
            } else if (tcpTimedOutR) {
                lines.push(`    ⚠ Proxy/VPN/SWG:    ${tcpVpn.resultValue}`);
            } else if (tcpVpn.status === 'Passed' && vpnNamesReport.length > 0 && !/detected/i.test(tcpVpn.resultValue)) {
                // Passed but resultValue doesn't mention VPN (old scanner) — fill in from detailedInfo
                lines.push(`    ✓ Proxy/VPN/SWG:    VPN detected (${vpnNamesReport.join(', ')}) — RDP correctly bypassed`);
            } else {
                const icon = tcpVpn.status === 'Passed' ? '✓' : '⚠';
                lines.push(`    ${icon} Proxy/VPN/SWG:    ${tcpVpn.resultValue}`);
            }
        }
        if (reportHttpIp && reportStunIp) {
            const httpLabel = formatGeoLabel(reportHttpCity, reportHttpCountry);
            const stunLabel = formatGeoLabel(reportStunCity, reportStunCountry);
            if (reportHttpIp === reportStunIp) {
                lines.push(`    ✓ Split-path:         No proxy / split-path routing detected`);
            } else if (reportIsDualStack) {
                lines.push(`    ✓ Dual-stack:         IPv4 + IPv6 in use (HTTP via one, STUN via the other) — normal`);
                lines.push(`                          HTTP: ${reportHttpIp}  ·  STUN: ${reportStunIp}`);
            } else if (reportCgnHops.length > 0) {
                lines.push(`    ⚠ CGNAT confirmed:    Traceroute shows CGN hop(s): ${reportCgnHops.join(', ')}`);
            } else if (reportTurnSplit) {
                lines.push(`    ℹ Split-path:         stun.azure.com egresses differently from the W365 TURN relay path${reportSwgAgent ? ` (${reportSwgAgent} forwarding)` : ''}`);
                lines.push(`                          HTTP: ${reportHttpIp} [${httpLabel}]  ·  W365 TURN: ${reportTurnIp}  ·  stun.azure.com: ${reportStunIp} [${stunLabel}]`);
                lines.push(`                          stun.azure.com is not a Windows 365 range — the RDP path is unaffected by this split`);
            } else if (reportIsSplitPath) {
                lines.push(`    ℹ Split-path:         HTTP and UDP STUN exit in different countries/regions${reportSwgAgent ? ` (${reportSwgAgent} forwarding likely)` : ''}`);
                lines.push(`                          HTTP: ${reportHttpIp} [${httpLabel}]  ·  STUN: ${reportStunIp} [${stunLabel}]`);
                lines.push(`                          stun.azure.com is not a Windows 365 range — see TURN relay and Proxy/VPN/SWG results for the RDP path`);
            } else {
                lines.push(`    ℹ Different egress:   HTTP and UDP exit via different IPs — no CGN hops or proxy detected`);
                lines.push(`                          HTTP: ${reportHttpIp}  ·  STUN: ${reportStunIp}`);
            }
        }
    } else {
        lines.push(`  TCP-based RDP Path Optimisation:  (requires Local Scanner or STUN test)`);
    }

    lines.push('');

    // 7. TURN (UDP) Security Report
    // CGNAT in this section is keyed off traceroute evidence only — the old
    // "different IPs, same country" heuristic mis-classified dual-stack and
    // multi-egress ISP customers as CGNAT.
    const reportIsCgnat = reportCgnHops.length > 0;

    const turnTls = r('L-UDP-06');
    const turnVpn = r('L-UDP-07');

    // NAT type line for text report — prefer scanner L-UDP-05, fall back to B-UDP-02
    const reportNatSrc = r('L-UDP-05') || r('B-UDP-02');
    let reportNatLine = '';
    if (reportNatSrc) {
        const nv = reportNatSrc.resultValue || '';
        const nlc = nv.toLowerCase();
        const nsrc = r('L-UDP-05') ? 'Scanner' : 'Browser';
        let nIcon, nLabel;
        if (nlc.includes('cone') || nlc.includes('open internet')) {
            nIcon = '✓';
            nLabel = nlc.includes('open internet') ? 'Open Internet (No NAT)' : 'Cone NAT — Shortpath ready';
        } else if (nlc.includes('multiple egress paths') || nlc.includes('split egress')) {
            nIcon = 'ℹ';
            nLabel = 'Multiple egress paths (SWG/ZTNA) — NAT type undetermined, not Symmetric NAT';
        } else if (nlc.includes('symmetric')) {
            nIcon = '✗';
            nLabel = 'Symmetric NAT — STUN hole-punching unlikely';
        } else if (nlc.includes('stun ok')) {
            nIcon = '✓';
            nLabel = 'STUN OK — UDP connectivity confirmed';
        } else if (nlc.includes('blocked') || nlc.includes('failed')) {
            nIcon = '✗';
            nLabel = 'STUN unavailable (typical in enterprise) — TURN relay will be used';
        } else {
            nIcon = '⚠';
            nLabel = nv;
        }
        reportNatLine = `    ${nIcon} NAT Type:         ${nLabel} [${nsrc}]`;
    }

    if (reportNatLine || turnTls || turnVpn || reportIsCgnat) {
        lines.push(`  UDP-based RDP Path Optimisation:`);
        if (reportNatLine) lines.push(reportNatLine);
        if (turnTls) {
            const icon = turnTls.status === 'Passed' ? '✓' : '⚠';
            lines.push(`    ${icon} TLS Inspection:   ${turnTls.resultValue}`);
        }
        if (turnVpn) {
            // Smart display: show VPN name even if resultValue uses old format
            const vpnNamesUdpReport = extractVpnNames([turnVpn]);
            if (turnVpn.status === 'Passed' && vpnNamesUdpReport.length > 0 && !/detected/i.test(turnVpn.resultValue)) {
                lines.push(`    ✓ Proxy/VPN/SWG:    VPN detected (${vpnNamesUdpReport.join(', ')}) — UDP correctly bypassed`);
            } else {
                const icon = turnVpn.status === 'Passed' ? '✓' : '⚠';
                lines.push(`    ${icon} Proxy/VPN/SWG:    ${turnVpn.resultValue}`);
            }
        }
        if (reportIsCgnat) {
            const natR = r('B-UDP-02');
            const natType = natR?.resultValue || '';
            const isSymmetric = natType.toLowerCase().includes('symmetric');
            const cgnEvidence = `Traceroute hops in 100.64.0.0/10: ${reportCgnHops.join(', ')}`;
            if (isSymmetric) {
                lines.push(`    ⚠ CGNAT:              Carrier-Grade NAT confirmed — Symmetric NAT`);
                lines.push(`                          ${cgnEvidence}`);
                lines.push(`                          STUN hole-punching unavailable; RDP Shortpath will use TURN relay`);
            } else if (natR && natR.status === 'Passed') {
                lines.push(`    ✓ CGNAT:              Detected (${cgnEvidence}) but NAT mapping is Cone — STUN should work`);
            } else {
                lines.push(`    ⚠ CGNAT:              Carrier-Grade NAT confirmed — may limit STUN connectivity`);
                lines.push(`                          ${cgnEvidence}`);
                lines.push(`                          RDP Shortpath may fall back to TURN relay`);
            }
        }
    } else {
        lines.push(`  UDP-based RDP Path Optimisation:  (requires Local Scanner or STUN test)`);
    }

    lines.push('');

    // Group by category
    const categoryNames = {
        local: 'Local Environment',
        endpoint: 'Required Endpoints',
        tcp: 'TCP / Transport',
        udp: 'UDP / TURN / STUN',
        cloud: 'Live Connection Diagnostics',
        cloudpc: `${hostLabel()} Diagnostics`
    };
    const categories = ['local', 'endpoint', 'tcp', 'udp', 'cloud', 'cloudpc'];

    for (const cat of categories) {
        const catResults = exportResults.filter(r => r.category === cat);
        if (catResults.length === 0) continue;

        lines.push(divider);
        lines.push(`  ${categoryNames[cat] || cat}`);
        lines.push(divider);
        lines.push('');

        for (const r of catResults) {
            const icon = r.status === 'Passed' ? '✓' :
                         r.status === 'Warning' ? '⚠' :
                         r.status === 'Failed' || r.status === 'Error' ? '✗' :
                         r.status === 'Skipped' ? '—' : '?';
            const dur = r.duration ? ` (test execution time: ${r.duration}ms)` : '';
            const src = r.source === 'cloudpc' ? ` [${hostLabelShort()}]` : r.source === 'local' ? ' [Local Scanner]' : ' [Browser]';

            lines.push(`  ${icon} [${r.status.toUpperCase()}] ${r.id} — ${r.name}${dur}${src}`);
            if (r.resultValue) {
                lines.push(`    Result: ${r.resultValue}`);
            }
            if (r.detailedInfo) {
                const detailLines = r.detailedInfo.split('\n');
                for (const dl of detailLines) {
                    lines.push(`    ${dl}`);
                }
            }
            lines.push('');
        }
    }

    lines.push(thinDiv);
    lines.push('  End of report');
    lines.push(thinDiv);

    return lines.join('\n');
}

async function exportTextReport() {
    const text = await generateExportText();
    if (!text) return;
    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `W365-Diagnostics-${new Date().toISOString().slice(0, 10)}.txt`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
}

// ── Export / share menu ──
function toggleExportMenu(ev) {
    if (ev) ev.stopPropagation();
    const menu = document.getElementById('export-menu');
    const trigger = document.getElementById('btn-export-menu');
    if (!menu || !trigger) return;
    if (trigger.disabled) return;
    const willOpen = menu.hasAttribute('hidden');
    if (willOpen) openExportMenu(); else closeExportMenu();
}
function openExportMenu() {
    const menu = document.getElementById('export-menu');
    const trigger = document.getElementById('btn-export-menu');
    if (!menu || !trigger) return;
    menu.removeAttribute('hidden');
    trigger.setAttribute('aria-expanded', 'true');
    // Bind one-shot dismiss handlers
    setTimeout(() => {
        document.addEventListener('click', _exportMenuOutsideClick, true);
        document.addEventListener('keydown', _exportMenuKey, true);
    }, 0);
}
function closeExportMenu() {
    const menu = document.getElementById('export-menu');
    const trigger = document.getElementById('btn-export-menu');
    if (menu) menu.setAttribute('hidden', '');
    if (trigger) trigger.setAttribute('aria-expanded', 'false');
    document.removeEventListener('click', _exportMenuOutsideClick, true);
    document.removeEventListener('keydown', _exportMenuKey, true);
}
function _exportMenuOutsideClick(e) {
    const wrap = document.getElementById('export-menu')?.parentElement;
    if (wrap && !wrap.contains(e.target)) closeExportMenu();
}
function _exportMenuKey(e) {
    if (e.key === 'Escape') {
        closeExportMenu();
        document.getElementById('btn-export-menu')?.focus();
    }
}

// ── Enable the export button when results are available ──
function updateExportButton() {
    const hasResults = allResults.length > 0;
    const menuBtn = document.getElementById('btn-export-menu');
    if (menuBtn) {
        menuBtn.disabled = !hasResults;
        menuBtn.title = !hasResults ? 'Run tests first' : 'Export or share results';
        if (!hasResults) closeExportMenu();
    }
    const btn = document.getElementById('btn-export-text');
    if (btn) {
        btn.disabled = !hasResults;
        btn.title = !hasResults ? 'Run tests first' : `Export ${allResults.length} results as text`;
    }
    const jsonBtn = document.getElementById('btn-export-json');
    if (jsonBtn) {
        jsonBtn.disabled = !hasResults;
        jsonBtn.title = !hasResults ? 'Run tests first' : `Export ${allResults.length} results as JSON`;
    }
    const linkBtn = document.getElementById('btn-copy-link');
    if (linkBtn) {
        linkBtn.disabled = !hasResults;
        linkBtn.title = !hasResults ? 'Run tests first' : 'Copy shareable link to clipboard';
    }
    const aiBtn = document.getElementById('btn-ai-analysis');
    if (aiBtn) {
        aiBtn.disabled = !hasResults;
        aiBtn.title = !hasResults ? 'Run tests first' : 'Analyze results with Microsoft Copilot';
    }
    const sendItBtn = document.getElementById('btn-send-it');
    if (sendItBtn) {
        sendItBtn.disabled = !hasResults;
        sendItBtn.title = !hasResults ? 'Run tests first' : 'Download results and open email to IT';
    }
    const csvBtn = document.getElementById('btn-export-csv');
    if (csvBtn) {
        csvBtn.disabled = !hasResults;
        csvBtn.title = !hasResults ? 'Run tests first' : `Export ${allResults.length} results as CSV (Excel)`;
    }
    const compareBtn = document.getElementById('btn-compare');
    if (compareBtn) {
        compareBtn.disabled = !hasResults;
        compareBtn.title = !hasResults ? 'Run tests first to enable comparison' : 'Load a baseline JSON file to compare before/after';
    }
    // Show re-test button if there are failed/warned browser tests
    const retestBtn = document.getElementById('btn-retest');
    if (retestBtn) {
        const failedBrowser = allResults.filter(r =>
            r.source === 'browser' && (r.status === 'Failed' || r.status === 'Error' || r.status === 'Warning'));
        if (failedBrowser.length > 0 && !isRunning) {
            retestBtn.style.display = '';
            retestBtn.disabled = false;
            retestBtn.title = `Re-test ${failedBrowser.length} failed/warned browser tests`;
        } else {
            retestBtn.style.display = 'none';
        }
    }
    // Auto-save to history when we have results
    if (hasResults) saveResultsToHistory();
    // Update history bar
    updateHistoryBar();
    // Remediation checklist
    updateRemediationPanel();
    // Filter bar
    updateFilterBar();
}

// ═══════════════════════════════════════════════════════════════════
//  JSON Export
// ═══════════════════════════════════════════════════════════════════
// ═══════════════════════════════════════════════════════════════════
//  Send Results to IT (Web Share API with file attachment, fallback to download + mailto)
// ═══════════════════════════════════════════════════════════════════
function safeFilenameComponent(value, fallback) {
    const text = truncateUnicode(String(value || '')
        .replace(/[\u0000-\u001F<>:"/\\|?*]/g, '_')
        .replace(/[. ]+$/g, ''), 80)
        .replace(/[. ]+$/g, '');
    return text || fallback;
}

function utf8ToBase64(value) {
    const bytes = new TextEncoder().encode(String(value));
    let binary = '';
    const chunkSize = 0x8000;
    for (let i = 0; i < bytes.length; i += chunkSize) {
        binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
    }
    return btoa(binary);
}

function encodeRfc5987Value(value) {
    const wellFormed = new TextDecoder().decode(new TextEncoder().encode(String(value)));
    return encodeURIComponent(wellFormed)
        .replace(/['()*]/g, c => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

async function sendResultsToIT() {
    if (allResults.length === 0) return;

    const exportResults = dedupeResultsById(allResults);

    const critical = exportResults.filter(r => r.status === 'Failed' || r.status === 'Error').length;
    const warnings = exportResults.filter(r => r.status === 'Warning').length;
    const passed   = exportResults.filter(r => r.status === 'Passed').length;
    const total    = exportResults.length;

    const machineName = _importedMachineName || 'Unknown Device';
    const dateStr     = new Date().toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' });
    const filename    = `W365-Diagnostics-${safeFilenameComponent(machineName, 'Unknown_Device')}-${new Date().toISOString().slice(0, 10)}.json`;

    // Build status label for subject line
    let statusLabel = 'All Tests Passed';
    if (critical > 0) statusLabel = `${critical} Critical Issue${critical > 1 ? 's' : ''}`;
    else if (warnings > 0) statusLabel = `${warnings} Warning${warnings > 1 ? 's' : ''}`;

    // Critical/warning details for the body
    const issueLines = exportResults
        .filter(r => r.status === 'Failed' || r.status === 'Error' || r.status === 'Warning')
        .map(r => `  [${r.status.toUpperCase()}] ${r.name}: ${r.resultValue || ''}`.trimEnd())
        .join('\n');

    const titleText = `W365 Connectivity Results \u2014 ${machineName} \u2014 ${statusLabel} \u2014 ${dateStr}`;
    const bodyText =
        `Hi IT Team,\n\n` +
        `A Windows 365 connectivity scan has been completed on this device.\n\n` +
        `Device:   ${machineName}\n` +
        `Date:     ${dateStr}\n` +
        `Results:  ${critical} Critical, ${warnings} Warning, ${passed} Passed (${total} total)\n\n` +
        (issueLines ? `Issues found:\n${issueLines}\n\n` : '') +
        `Please find the full diagnostic JSON report attached (${filename}).\n\n` +
        `To view the results, import the JSON file into the W365 Connectivity Tool web dashboard.\n\n` +
        `Regards`;

    // Build JSON payload
    const output = {
        timestamp: new Date().toISOString(),
        machineName,
        userAgent: navigator.userAgent,
        environment: collectEnvironmentSnapshot(),
        analysisSummary: buildKeyFindingsSummary(allResults).jsonObject,
        scannerTimestamp: _importedScanTimestampRaw || null,
        results: exportResults.map(r => ({
            id: r.id, name: r.name, category: r.category, source: r.source,
            status: r.status, resultValue: r.resultValue || '',
            detailedInfo: r.detailedInfo || '', duration: r.duration || 0,
            remediationUrl: r.remediationUrl || '', remediationText: r.remediationText || ''
        }))
    };
    const jsonBlob = new Blob([JSON.stringify(output, null, 2)], { type: 'application/json;charset=utf-8' });
    const file = new File([jsonBlob], filename, { type: 'application/json;charset=utf-8' });

    // Try Web Share API first (Edge/Chrome on Windows — auto-attaches file to Outlook/Teams/etc)
    if (navigator.canShare && navigator.canShare({ files: [file] })) {
        try {
            await navigator.share({
                title: titleText,
                text: bodyText,
                files: [file]
            });
            return; // Success — user shared via OS share picker
        } catch (e) {
            if (e.name === 'AbortError') return; // User cancelled share picker
            // Other error — fall through to download + mailto
        }
    }

    // Fallback: generate an .eml file the user can open in their default mail
    // client (Outlook / Apple Mail / Thunderbird). Unlike `mailto:`, .eml
    // supports attachments — the JSON travels with the message draft.
    const jsonBase64 = await blobToBase64(jsonBlob);
    const boundary = `----=_W365_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 10)}`;

    // Encode subject as RFC 2047 to allow the en-dash and other non-ASCII chars.
    const subjectHeader = `=?UTF-8?B?${utf8ToBase64(titleText)}?=`;
    const asciiFilename = filename.replace(/[^\x20-\x7E]/g, '_').replace(/["\\]/g, '_');
    const encodedFilename = encodeRfc5987Value(filename);

    // Body: convert LF -> CRLF and use quoted-printable-safe 8bit (UTF-8 declared in headers).
    const bodyCrlf = bodyText.replace(/\r?\n/g, '\r\n');

    // Wrap base64 at 76 chars per RFC 2045.
    const wrappedB64 = jsonBase64.match(/.{1,76}/g).join('\r\n');

    const eml = [
        `Subject: ${subjectHeader}`,
        `X-Unsent: 1`, // Hint to Outlook: open as a draft, not a received message.
        `To: `,
        `MIME-Version: 1.0`,
        `Content-Type: multipart/mixed; boundary="${boundary}"`,
        ``,
        `--${boundary}`,
        `Content-Type: text/plain; charset="UTF-8"`,
        `Content-Transfer-Encoding: 8bit`,
        ``,
        bodyCrlf,
        ``,
        `--${boundary}`,
        `Content-Type: application/json; name="${asciiFilename}"; name*=UTF-8''${encodedFilename}`,
        `Content-Disposition: attachment; filename="${asciiFilename}"; filename*=UTF-8''${encodedFilename}`,
        `Content-Transfer-Encoding: base64`,
        ``,
        wrappedB64,
        ``,
        `--${boundary}--`,
        ``
    ].join('\r\n');

    const emlBlob = new Blob([eml], { type: 'message/rfc822;charset=utf-8' });
    const emlName = filename.replace(/\.json$/, '.eml');
    const url = URL.createObjectURL(emlBlob);
    const a = document.createElement('a');
    a.href = url;
    a.download = emlName;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 4000);

    // Inform the user — opening the downloaded .eml launches their mail client
    // with the JSON already attached as a draft.
    setTimeout(() => {
        alert(
            `Email draft saved as ${emlName}.\n\n` +
            `Open the downloaded file from your browser's downloads bar — it will launch your default mail client (Outlook / Apple Mail / Thunderbird) with the diagnostic JSON already attached.\n\n` +
            `Address it to your IT team and send.`
        );
    }, 250);
}

// Helper: turn a Blob into a base64 string (no data: prefix).
function blobToBase64(blob) {
    return new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => {
            const dataUrl = reader.result;
            resolve(dataUrl.slice(dataUrl.indexOf(',') + 1));
        };
        reader.onerror = () => reject(reader.error);
        reader.readAsDataURL(blob);
    });
}

// ═══════════════════════════════════════════════════════════════════
//  CSV Export
// ═══════════════════════════════════════════════════════════════════
function exportCsvReport() {
    if (allResults.length === 0) return;

    const exportResults = dedupeResultsById(allResults);

    const machineName = _importedMachineName || 'Unknown';
    const scanDate    = _importedScanTimestamp || new Date().toLocaleString();

    // Wrap a value safely for CSV. Excel evaluates formula-leading cells even
    // when quoted, so prefix those values with an apostrophe before escaping.
    const csv = val => {
        let s = String(val ?? '').replace(/[\r\n]+/g, ' ').replace(/"/g, '""');
        if (/^[=+\-@\t]/.test(s)) s = `'${s}`;
        return `"${s}"`;
    };

    const headers = ['Machine', 'Scan Date', 'Test ID', 'Test Name', 'Category', 'Source', 'Status', 'Result', 'Detail', 'Remediation'];
    const rows = exportResults.map(r => [
        csv(machineName),
        csv(scanDate),
        csv(r.id),
        csv(r.name),
        csv(r.category),
        csv(r.source),
        csv(r.status),
        csv(r.resultValue),
        csv(r.detailedInfo),
        csv(r.remediationText)
    ].join(','));

    // Prepend UTF-8 BOM so Excel opens with correct encoding. Pre-pend
    // the key-findings block as '#' comment lines: pandas read_csv skips
    // them via comment='#', Excel shows them as a single-column banner
    // at the top which is readable and doesn't break the data rows.
    const keySummary = buildKeyFindingsSummary(allResults);
    const commentBlock = keySummary.csvComments.length
        ? keySummary.csvComments.join('\r\n') + '\r\n'
        : '';
    const content = '\uFEFF' + commentBlock + [headers.join(','), ...rows].join('\r\n');
    const blob = new Blob([content], { type: 'text/csv;charset=utf-8' });
    const url  = URL.createObjectURL(blob);
    const a    = document.createElement('a');
    a.href     = url;
    a.download = `W365-Diagnostics-${safeFilenameComponent(machineName, 'Unknown')}-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
}

function exportJsonReport() {
    if (allResults.length === 0) return;
    const exportResults = dedupeResultsById(allResults);
    const output = {
        timestamp: new Date().toISOString(),
        machineName: _importedMachineName || null,
        userAgent: navigator.userAgent,
        environment: (typeof collectEnvironmentSnapshot === 'function') ? collectEnvironmentSnapshot() : null,
        analysisSummary: buildKeyFindingsSummary(allResults).jsonObject,
        scannerTimestamp: _importedScanTimestampRaw || null,
        results: exportResults.map(r => ({
            id: r.id,
            name: r.name,
            category: r.category,
            source: r.source,
            status: r.status,
            resultValue: r.resultValue || '',
            detailedInfo: r.detailedInfo || '',
            duration: r.duration || 0,
            remediationUrl: r.remediationUrl || '',
            remediationText: r.remediationText || ''
        }))
    };
    const json = JSON.stringify(output, null, 2);
    const blob = new Blob([json], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    const machinePart = _importedMachineName ? `-${safeFilenameComponent(_importedMachineName, 'Unknown')}` : '';
    a.download = `W365-Diagnostics${machinePart}-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
}

// ═══════════════════════════════════════════════════════════════════
//  Copy Shareable Link
// ═══════════════════════════════════════════════════════════════════
async function copyShareLink() {
    if (allResults.length === 0) return;
    const btn = document.getElementById('btn-copy-link');
    const origHtml = btn.innerHTML;

    try {
        btn.innerHTML = 'Compressing...';
        btn.disabled = true;

        // Status → single char mapping (saves ~6 chars per result)
        const STATUS_MAP = { Passed:'P', Failed:'F', Warning:'W', Info:'I', NotRun:'N', Pending:'E', Error:'X' };

        // Build a compact payload — drop derivable fields (name, category,
        // remediationUrl/Text are in ALL_TESTS), use short keys, skip unrun tests,
        // and cap detailedInfo to keep the URL within browser limits.
        const MAX_DETAIL = 400;  // chars per test
        const compactResults = allResults
            .filter(r => r.status && r.status !== 'NotRun')
            .map(r => {
                const obj = {
                    i: r.id,
                    s: STATUS_MAP[r.status] || r.status,
                    v: r.resultValue || ''
                };
                let d = r.detailedInfo || '';
                if (d.length > MAX_DETAIL) d = truncateUnicode(d, MAX_DETAIL) + '…[truncated]';
                if (d) obj.d = d;
                if (r.duration) obj.t = r.duration;
                return obj;
            });

        const payload = {
            _f: 2,
            ts: _importedScanTimestampRaw || new Date().toISOString(),
            r: compactResults
        };
        if (_importedMachineName) payload.mn = truncateUnicode(_importedMachineName, 120);
        const json = JSON.stringify(payload);

        // Compress with deflate-raw
        const cs = new CompressionStream('deflate-raw');
        const writer = cs.writable.getWriter();
        writer.write(new TextEncoder().encode(json));
        writer.close();

        const reader = cs.readable.getReader();
        const chunks = [];
        while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            chunks.push(value);
        }
        const totalLen = chunks.reduce((s, c) => s + c.length, 0);
        const compressed = new Uint8Array(totalLen);
        let offset = 0;
        for (const chunk of chunks) { compressed.set(chunk, offset); offset += chunk.length; }

        // Base64url encode
        let b64 = btoa(String.fromCharCode(...compressed));
        b64 = b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

        // Keep diagnostics in the fragment. Query strings are sent to the
        // host/proxy and can be rejected with HTTP 414 before the page loads.
        const shareUrl = `${location.origin}${location.pathname}#zresults=${b64}`;

        // Practical browser/clipboard limit
        if (shareUrl.length > 32000) {
            btn.innerHTML = 'Link too large — use Export instead';
            btn.disabled = false;
            setTimeout(() => { btn.innerHTML = origHtml; }, 3000);
            return;
        }

        await navigator.clipboard.writeText(shareUrl);
        btn.innerHTML = '\u2714 Link copied!';
        btn.classList.add('btn-copied');
        setTimeout(() => { btn.innerHTML = origHtml; btn.classList.remove('btn-copied'); btn.disabled = false; }, 2000);
    } catch (e) {
        console.error('Copy link failed:', e);
        btn.innerHTML = 'Failed to copy';
        btn.disabled = false;
        setTimeout(() => { btn.innerHTML = origHtml; }, 2000);
    }
}

// ═══════════════════════════════════════════════════════════════════
//  Re-test Failed Items
// ═══════════════════════════════════════════════════════════════════
async function retestFailedItems() {
    if (isRunning) return;
    isRunning = true;

    const retestBtn = document.getElementById('btn-retest');
    if (retestBtn) { retestBtn.disabled = true; retestBtn.innerHTML = '<span class="btn-icon">\u27F3</span> Re-testing...'; }

    // Find browser tests that failed or warned
    const failedIds = new Set(
        allResults
            .filter(r => r.source === 'browser' && (r.status === 'Failed' || r.status === 'Error' || r.status === 'Warning'))
            .map(r => r.id)
    );

    const testsToRerun = ALL_TESTS.filter(t => t.source === 'browser' && t.run && failedIds.has(t.id));
    if (testsToRerun.length === 0) { isRunning = false; return; }

    const total = testsToRerun.length;
    let completed = 0;

    updateProgress(0, total, testsToRerun[0]?.name);

    for (const test of testsToRerun) {
        setTestRunning(test.id);
        updateProgress(completed, total, test.name);

        // Remove old result
        allResults = allResults.filter(r => r.id !== test.id);

        try {
            const result = await test.run(test);
            result.source = 'browser';
            allResults.push(result);
            updateTestUI(test.id, result);
            updateConnectivityMap(allResults);
            updateSatelliteBanner(allResults);
        } catch (err) {
            const errorResult = {
                id: test.id, name: test.name, category: test.category, source: 'browser',
                status: 'Error', resultValue: `Error: ${err.message}`,
                detailedInfo: err.stack || err.message, duration: 0
            };
            allResults.push(errorResult);
            updateTestUI(test.id, errorResult);
        }
        completed++;
        updateProgress(completed, total);
    }

    hideProgress();
    updateSummary(allResults);
    updateCategoryBadges(allResults);
    updateConnectivityMap(allResults);
    updateSatelliteBanner(allResults);
    updateKeyFindings(allResults);
    updateExportButton();

    if (retestBtn) {
        retestBtn.innerHTML = '<svg width="14" height="14" viewBox="0 0 14 14" fill="none"><path d="M1 7a6 6 0 0111.6-2M13 7a6 6 0 01-11.6 2" stroke="currentColor" stroke-width="1.2" fill="none" stroke-linecap="round"/><path d="M13 1v4h-4M1 13V9h4" stroke="currentColor" stroke-width="1.2" fill="none" stroke-linecap="round"/></svg> Re-test Failed';
    }
    isRunning = false;
}

// ═══════════════════════════════════════════════════════════════════
//  Historical Comparison (localStorage)
// ═══════════════════════════════════════════════════════════════════
const HISTORY_KEY = 'w365-results-history';
const MAX_HISTORY = 10;

// ═══════════════════════════════════════════════════════════════════
//  Before / After Comparison
// ═══════════════════════════════════════════════════════════════════
async function importBaselineResults(event) {
    const file = event.target.files[0];
    if (!file) return;
    try {
        const data = await parseLocalJsonFile(file);
        const baselineResults = Array.isArray(data.results) ? data.results : (Array.isArray(data) ? data : null);
        if (!baselineResults) { alert('Invalid baseline file. Expected a W365 Connectivity JSON export.'); return; }
        const baselineMachine = data.machineName || 'Baseline';
        const baselineDate   = data.timestamp ? new Date(data.timestamp).toLocaleString() : file.name;
        renderComparison(baselineResults, baselineMachine, baselineDate);
    } catch (e) {
        alert(`Error reading baseline file: ${e.message}`);
    }
    event.target.value = '';
}

function renderComparison(baselineResults, baselineMachine, baselineDate) {
    const panel   = document.getElementById('compare-panel');
    const metaEl  = document.getElementById('compare-meta');
    const summaryEl = document.getElementById('compare-summary');
    const gridEl  = document.getElementById('compare-grid');
    if (!panel || !gridEl) return;

    // Status severity rank: lower = better
    const rank = status => ({ Passed: 0, Info: 1, Warning: 2, Failed: 3, Error: 3 }[status] ?? 4);

    const statusIcon = status => ({ Passed: '✓', Warning: '⚠', Failed: '✗', Error: '!', Skipped: '—' }[status] ?? '?');

    // Index current results by test ID
    const currentById = {};
    for (const r of allResults) currentById[r.id] = r;

    // Build comparison rows for tests that appear in both
    let fixed = 0, regressed = 0, unchanged = 0;
    const rows = [];

    for (const before of baselineResults) {
        const after = currentById[before.id];
        if (!after) continue;
        const rBefore = rank(before.status);
        const rAfter  = rank(after.status);
        let change = 'unchanged';
        if (rAfter < rBefore) { change = 'fixed'; fixed++; }
        else if (rAfter > rBefore) { change = 'regressed'; regressed++; }
        else unchanged++;
        rows.push({ before, after, change });
    }

    // Sort: regressions first, then fixed, then unchanged
    const order = { regressed: 0, fixed: 1, unchanged: 2 };
    rows.sort((a, b) => order[a.change] - order[b.change]);

    // Meta line
    const currentMachine = _importedMachineName || 'Current';
    metaEl.innerHTML = `Baseline: ${bidiIsolateHtml(baselineMachine)} (${bidiIsolateHtml(baselineDate)})  →  Current: ${bidiIsolateHtml(currentMachine)}`;

    // Summary chips
    summaryEl.innerHTML = [
        fixed      ? `<span class="compare-stat fixed">✓ ${fixed} Fixed</span>` : '',
        regressed  ? `<span class="compare-stat regressed">↑ ${regressed} Regressed</span>` : '',
        unchanged  ? `<span class="compare-stat unchanged">— ${unchanged} Unchanged</span>` : ''
    ].join('');

    // Table
    const headerRow = `<div class="compare-row compare-head">
        <span class="compare-name">Test</span>
        <span class="compare-val">Before</span>
        <span class="compare-val">After</span>
        <span class="compare-badge">Change</span>
    </div>`;

    const dataRows = rows.map(({ before, after, change }) => {
        const badgeHtml = change === 'fixed'
            ? `<span class="compare-badge fixed">✓ Fixed</span>`
            : change === 'regressed'
                ? `<span class="compare-badge regressed">↑ Worse</span>`
                : `<span class="compare-badge unchanged">—</span>`;
        return `<div class="compare-row row-${change}">
            <span class="compare-name">${bidiIsolateHtml(before.name)}</span>
            <span class="compare-val">${statusIcon(before.status)} ${bidiIsolateHtml(before.resultValue)}</span>
            <span class="compare-val">${statusIcon(after.status)} ${bidiIsolateHtml(after.resultValue)}</span>
            ${badgeHtml}
        </div>`;
    }).join('');

    gridEl.innerHTML = headerRow + dataRows;
    applyAutomaticTextDirection(panel);
    panel.classList.remove('hidden');
    panel.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

function clearComparison() {
    const panel = document.getElementById('compare-panel');
    if (panel) panel.classList.add('hidden');
}

// ═══════════════════════════════════════════════════════════════════
//  Result Filter Bar
// ═══════════════════════════════════════════════════════════════════
function updateFilterBar() {
    const bar = document.getElementById('filter-bar');
    const grid = document.getElementById('test-results');
    if (!bar || !grid) return;

    const hasResults = allResults.some(r => r.status && r.status !== 'NotRun' && r.status !== 'Pending');
    if (!hasResults) { bar.classList.add('hidden'); return; }

    bar.classList.remove('hidden');
    updateFilterCount();
}

function setResultFilter(filter) {
    const grid = document.getElementById('test-results');
    if (!grid) return;

    grid.dataset.filter = filter;

    // The CPC diagnostics and Live diagnostics sections live OUTSIDE
    // #test-results but their tests also carry data-status. Mirror the
    // filter onto them so the SHOW: Warning button actually filters the
    // Cloud PC / AVD Hybrid section too — otherwise clicking Warning
    // silently narrows only the client-side grid (which is hidden in CPC
    // mode anyway), producing the "filter does nothing" bug Jan reported.
    for (const sectionId of ['cloudpc-diagnostics-section', 'live-diagnostics-section']) {
        const section = document.getElementById(sectionId);
        if (section) section.dataset.filter = filter;
    }

    // When narrowing to a status filter, expand every collapsed section so the
    // matching items are actually visible (collapsed sections hide their body).
    if (filter && filter !== 'all') {
        document.querySelectorAll('#test-results .category.collapsed, .live-diagnostics-section.collapsed')
            .forEach(sec => {
                sec.classList.remove('collapsed');
                const hdr = sec.querySelector('.category-header, .live-header');
                if (hdr) hdr.setAttribute('aria-expanded', 'true');
            });
    }

    // Update button active states
    document.querySelectorAll('.filter-btn').forEach(btn => {
        const isActive = btn.dataset.filter === filter;
        btn.classList.toggle('active', isActive);
        btn.setAttribute('aria-pressed', isActive ? 'true' : 'false');
    });

    updateFilterCount();
}

// Click handler for the summary cards (Total / Passed / Warnings / Failed /
// Needs Local Scan). Sets the filter and scrolls the test list into view so
// the user lands on the matching items rather than just seeing the filter
// chip flip silently above the fold.
function filterAndScroll(filter) {
    setResultFilter(filter);
    const target = document.getElementById('filter-bar') || document.getElementById('test-results');
    if (target && !target.classList.contains('hidden')) {
        target.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
}

function updateFilterCount() {
    const countEl = document.getElementById('filter-count');
    if (!countEl) return;
    const grid = document.getElementById('test-results');
    const filter = grid?.dataset.filter || 'all';
    if (filter === 'all') { countEl.textContent = ''; return; }

    const FILTER_STATUSES = {
        failed:  ['failed', 'error'],
        warning: ['warning'],
        passed:  ['passed'],
        pending: ['pending', 'not-run']
    };
    const statuses = FILTER_STATUSES[filter] || [];
    const visible = document.querySelectorAll(`#test-results .test-item`);
    let shown = 0;
    visible.forEach(el => { if (statuses.includes(el.dataset.status)) shown++; });
    countEl.textContent = `${shown} test${shown !== 1 ? 's' : ''}`;
}

// ═══════════════════════════════════════════════════════════════════
//  Remediation Checklist
// ═══════════════════════════════════════════════════════════════════
function updateRemediationPanel() {
    const panel   = document.getElementById('remediation-panel');
    const listEl  = document.getElementById('rem-list');
    const countEl = document.getElementById('rem-count');
    if (!panel || !listEl) return;

    const FAILED = ['Failed', 'Error'];

    // Collect tests that have a problem status AND remediation text
    const actionable = allResults.filter(r =>
        (FAILED.includes(r.status) || r.status === 'Warning') &&
        r.remediationText && r.remediationText.trim()
    );

    if (actionable.length === 0) {
        panel.classList.add('hidden');
        return;
    }

    // Deduplicate by remediation text; keep the worst-severity entry
    const seen = new Map();
    for (const r of actionable) {
        const key = r.remediationText.trim();
        const existing = seen.get(key);
        if (!existing) {
            seen.set(key, r);
        } else if (FAILED.includes(r.status) && !FAILED.includes(existing.status)) {
            seen.set(key, r); // upgrade Warning → Failed
        }
    }

    // Sort: Failed/Error first, then Warning
    const items = [...seen.values()].sort((a, b) =>
        (FAILED.includes(a.status) ? 0 : 1) - (FAILED.includes(b.status) ? 0 : 1)
    );

    const esc = s => String(s || '')
        .replace(/&/g,'&amp;')
        .replace(/</g,'&lt;')
        .replace(/>/g,'&gt;')
        .replace(/"/g,'&quot;')
        .replace(/'/g,'&#39;');

    listEl.innerHTML = items.map(r => {
        const isFailed = FAILED.includes(r.status);
        const badgeCls  = isFailed ? 'rem-badge-fail' : 'rem-badge-warn';
        const badgeText = isFailed ? 'Failed' : 'Warning';
        const idSafe    = esc(r.id);
        return `<li class="rem-item" role="button" tabindex="0" data-anchor="test-${idSafe}" title="Click to jump to test">
            <span class="rem-badge ${badgeCls}">${badgeText}</span>
            <span class="rem-test-id">${idSafe}</span>
            <div class="rem-body">
                <span class="rem-test-name">${bidiIsolateHtml(r.name || r.id)}</span>
                <span class="rem-text">${bidiIsolateHtml(r.remediationText)}</span>
            </div>
            <span class="rem-arrow">→</span>
        </li>`;
    }).join('');
    applyAutomaticTextDirection(panel);

    // Wire click + keyboard activation via addEventListener so the raw test id
    // never enters an inline JS string context (which would be an XSS foothold
    // if r.id came from imported scanner JSON or a share link).
    listEl.querySelectorAll('.rem-item').forEach(li => {
        const anchor = li.dataset.anchor;
        const go = () => {
            const target = document.getElementById(anchor);
            if (target) target.scrollIntoView({ behavior: 'smooth', block: 'center' });
        };
        li.addEventListener('click', go);
        li.addEventListener('keydown', e => {
            if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); }
        });
    });

    const failCount = items.filter(r => FAILED.includes(r.status)).length;
    const warnCount = items.length - failCount;
    const parts = [];
    if (failCount) parts.push(`${failCount} failed`);
    if (warnCount) parts.push(`${warnCount} warning${warnCount > 1 ? 's' : ''}`);
    countEl.textContent = parts.join(', ');
    panel.classList.remove('hidden');
}

function saveResultsToHistory() {
    if (allResults.length === 0) return;
    try {
        const history = JSON.parse(localStorage.getItem(HISTORY_KEY) || '[]');
        const entry = {
            timestamp: new Date().toISOString(),
            scannerTimestamp: _importedScanTimestamp || null,
            summary: {
                total: allResults.length,
                passed: allResults.filter(r => r.status === 'Passed').length,
                warnings: allResults.filter(r => r.status === 'Warning').length,
                failed: allResults.filter(r => r.status === 'Failed' || r.status === 'Error').length,
            },
            // Store key metrics for comparison (not full results to save space)
            metrics: extractKeyMetrics(allResults)
        };

        // Don't save duplicate if last entry has same metric fingerprint
        if (history.length > 0) {
            const last = history[0];
            if (JSON.stringify(last.metrics) === JSON.stringify(entry.metrics)) return;
        }

        history.unshift(entry);
        if (history.length > MAX_HISTORY) history.length = MAX_HISTORY;
        localStorage.setItem(HISTORY_KEY, JSON.stringify(history));
    } catch (e) {
        console.warn('Failed to save history:', e);
    }
}

function extractKeyMetrics(results) {
    const r = id => results.find(x => x.id === id);
    const metrics = {};

    // WiFi signal
    const wifi = r('L-LE-04');
    if (wifi && wifi.status !== 'Skipped') {
        const m = (wifi.resultValue || '').match(/(\d+)%/);
        if (m) metrics.wifiSignal = parseInt(m[1]);
    }

    // Gateway latency
    const gw = r('L-LE-05');
    if (gw) {
        const m = (gw.resultValue || '').match(/([\d.]+)\s*ms/i);
        if (m) metrics.gatewayLatency = parseFloat(m[1]);
    }

    // Bandwidth
    const bw = r('L-LE-07') || r('B-LE-03');
    if (bw) {
        const m = (bw.resultValue || '').match(/([\d.]+)\s*Mbps/i);
        if (m) metrics.bandwidth = parseFloat(m[1]);
    }

    // Session latency
    const session = r('18');
    if (session) {
        const m = (session.resultValue || '').match(/([\d.]+)\s*ms/i);
        if (m) metrics.sessionLatency = parseFloat(m[1]);
    }

    // Jitter
    const jitter = r('20');
    if (jitter) {
        const m = (jitter.resultValue || '').match(/([\d.]+)\s*ms/i);
        if (m) metrics.jitter = parseFloat(m[1]);
    }

    // Packet loss
    const loss = r('21');
    if (loss) {
        const m = (loss.resultValue || '').match(/([\d.]+)%/);
        if (m) metrics.packetLoss = parseFloat(m[1]);
    }

    // NAT type
    const nat = r('L-UDP-05') || r('B-UDP-02');
    if (nat) metrics.natType = nat.resultValue || '';

    // Transport
    const transport = r('17b');
    if (transport) metrics.transport = transport.resultValue || '';

    // Pass/fail counts
    metrics.passed = results.filter(r => r.status === 'Passed').length;
    metrics.failed = results.filter(r => r.status === 'Failed' || r.status === 'Error').length;
    metrics.warnings = results.filter(r => r.status === 'Warning').length;

    return metrics;
}

function updateHistoryBar() {
    const bar = document.getElementById('history-bar');
    const select = document.getElementById('history-select');
    if (!bar || !select) return;

    try {
        const history = JSON.parse(localStorage.getItem(HISTORY_KEY) || '[]');
        if (history.length < 2) { bar.classList.add('hidden'); return; }

        // Show bar and populate dropdown (skip first entry = current)
        bar.classList.remove('hidden');
        select.innerHTML = '<option value="">Compare with previous scan...</option>';
        for (let i = 1; i < history.length; i++) {
            const h = history[i];
            const date = new Date(h.timestamp).toLocaleString();
            const summary = `${h.summary.passed}P / ${h.summary.warnings}W / ${h.summary.failed}F`;
            const opt = document.createElement('option');
            opt.value = i;
            opt.textContent = `${date} — ${summary}`;
            select.appendChild(opt);
        }
    } catch (e) {
        bar.classList.add('hidden');
    }
}

function loadHistoryEntry(index) {
    const diffEl = document.getElementById('history-diff');
    if (!diffEl || !index) { if (diffEl) diffEl.classList.add('hidden'); return; }

    try {
        const history = JSON.parse(localStorage.getItem(HISTORY_KEY) || '[]');
        const current = history[0];
        const previous = history[parseInt(index)];
        if (!current || !previous) return;

        const diffs = [];
        const cm = current.metrics;
        const pm = previous.metrics;

        function compareStat(label, currVal, prevVal, unit, lowerIsBetter) {
            if (currVal == null || prevVal == null) return;
            const delta = currVal - prevVal;
            if (Math.abs(delta) < 0.1) return;
            const improved = lowerIsBetter ? delta < 0 : delta > 0;
            const arrow = improved ? '\u2193' : '\u2191';
            const cls = improved ? 'diff-improved' : 'diff-degraded';
            const sign = delta > 0 ? '+' : '';
            diffs.push(`<div class="diff-item ${cls}"><span class="diff-arrow">${arrow}</span>${label}: ${prevVal}${unit} \u2192 ${currVal}${unit} <span class="diff-delta">(${sign}${delta.toFixed(1)}${unit})</span></div>`);
        }

        compareStat('WiFi Signal', cm.wifiSignal, pm.wifiSignal, '%', false);
        compareStat('Gateway Latency', cm.gatewayLatency, pm.gatewayLatency, ' ms', true);
        compareStat('Bandwidth', cm.bandwidth, pm.bandwidth, ' Mbps', false);
        compareStat('Session Latency', cm.sessionLatency, pm.sessionLatency, ' ms', true);
        compareStat('Jitter', cm.jitter, pm.jitter, ' ms', true);
        compareStat('Packet Loss', cm.packetLoss, pm.packetLoss, '%', true);

        // Pass/fail counts
        if (cm.passed !== pm.passed || cm.failed !== pm.failed || cm.warnings !== pm.warnings) {
            diffs.push(`<div class="diff-item diff-neutral">Overall: ${pm.passed}P/${pm.warnings}W/${pm.failed}F \u2192 ${cm.passed}P/${cm.warnings}W/${cm.failed}F</div>`);
        }

        if (diffs.length === 0) {
            diffEl.innerHTML = '<div class="diff-item diff-neutral">No significant changes detected.</div>';
        } else {
            diffEl.innerHTML = diffs.join('');
        }
        diffEl.classList.remove('hidden');
    } catch (e) {
        diffEl.classList.add('hidden');
    }
}

function clearHistory() {
    localStorage.removeItem(HISTORY_KEY);
    const bar = document.getElementById('history-bar');
    if (bar) bar.classList.add('hidden');
}

// ── Satellite / Aircraft WiFi banner ──
function updateSatelliteBanner(results) {
    const banner = document.getElementById('satellite-banner');
    if (!banner) return;
    // Re-show if previously auto-hidden (don't override manual dismiss)
    if (typeof detectSatelliteConnection !== 'function') return;
    if (detectSatelliteConnection(results)) {
        // Populate the detail line with ISP name
        const ispResult = results.find(r => r.id === 'B-LE-02' || r.id === 'C-LE-02');
        const ispName = ispResult ? ispResult.resultValue.replace(/^AS\d+\s*/i, '') : '';
        const wifiResult = results.find(r => r.id === 'L-LE-04');
        const ssidMatch = wifiResult ? (wifiResult.resultValue || '').match(/SSID:\s*([^,]+)/i) : null;
        const ssid = ssidMatch ? ssidMatch[1].trim() : '';
        const detail = document.getElementById('satellite-banner-detail');
        if (detail) {
            const parts = [];
            if (ssid) parts.push(`SSID: ${ssid}`);
            if (ispName) parts.push(`ISP: ${ispName}`);
            detail.textContent = parts.length
                ? parts.join('  ·  ') + ' — results contextualised below.'
                : 'Some results will differ from normal broadband — this is expected.';
        }
        banner.classList.remove('hidden');
    } else {
        banner.classList.add('hidden');
    }
}

// ── Key Findings panel (prominent at-a-glance RDP optimization summary) ──
async function updateKeyFindings(results) {
    const panel = document.getElementById('key-findings');
    const content = document.getElementById('kf-content');
    if (!panel || !content) return;

    const r = id => results.find(x => x.id === id);
    const esc = s => s ? bidiIsolateHtml(s) : '';
    const hasAny = results.some(x => x.status && x.status !== 'NotRun' && x.status !== 'Pending');
    if (!hasAny) return;

    const rows = [];
    let issues = 0, warnings = 0;

    function flagImg(locationStr) {
        const cc = typeof resolveCountryCode === 'function' ? resolveCountryCode(locationStr || '') : '';
        if (!cc) return '';
        return `<img src="https://flagcdn.com/20x15/${cc}.png" alt="${cc.toUpperCase()}" width="20" height="15" class="country-flag" onerror="this.style.display='none'"> `;
    }
    function tag(cls, text) {
        return `<span class="kf-tag kf-tag-${cls}">${text}</span>`;
    }
    function add(cls, label, value, sub) {
        rows.push({ cls, label, value, sub: sub || '' });
        if (cls === 'kf-error') issues++;
        else if (cls === 'kf-issue') warnings++;
    }

    // ── 1. Your Location ──
    const loc = r('B-LE-01') || r('C-LE-01');
    if (loc && loc.status === 'Passed' && loc.resultValue && !loc.resultValue.includes('Unknown')) {
        const ip = extractLine(loc.detailedInfo, 'Public IP:');
        add('kf-info', 'Your Location',
            flagImg(loc.resultValue) + esc(loc.resultValue) + (ip ? ` · <span class="kf-sub">${esc(ip)}</span>` : ''));
    }

    // ── 1b. Host Type (Cloud PC vs AVD vs AVD Hybrid — only when running on session host) ──
    if (cloudPcMode) {
        const imds = r('C-NET-01');
        const label = hostType === 'avd-arc' ? 'AVD Hybrid Session Host (Arc-onboarded)'
                    : hostType === 'avd' ? 'AVD Session Host'
                    : 'Cloud PC (Windows 365)';
        let detail = '';
        if (imds && imds.detailedInfo) {
            const vmSize = extractLine(imds.detailedInfo, 'VM Size:');
            const region = extractLine(imds.detailedInfo, 'Azure Region:');
            const image = extractLine(imds.detailedInfo, 'Image:');
            const parts = [];
            if (region) parts.push(region);
            if (vmSize) parts.push(vmSize);
            if (image) parts.push(`<span class="kf-sub">${esc(image)}</span>`);
            detail = parts.join(' · ');
        }
        add('kf-info', 'Host Type', label + (detail ? ` · ${detail}` : ''));
    }

    // ── 1c. Host placement vs user location (latency optimisation advice) ──
    // When the Cloud PC / session host sits in a region geographically distant
    // from the user's PHYSICAL location, RDP round-trip latency is dominated by
    // propagation delay that no network tuning can remove — only relocating the
    // host closer can. We advise the appropriate remediation per host type.
    if (cloudPcMode) {
        const imds = r('C-NET-01');
        const userLoc = r('B-LE-01');
        // Must be the user's genuine on-device fix (GPS/WiFi), NOT an IP-derived
        // centroid — otherwise on a VPN we'd measure to the egress, not the user,
        // and could advise moving the host toward the wrong place.
        const userSrc = userLoc ? extractLine(userLoc.detailedInfo, 'Source:') : '';
        const genuineFix = /^Browser/i.test((userSrc || '').trim());
        const userCoords = genuineFix ? extractCoordinatesFromDetailedInfo(userLoc?.detailedInfo) : null;
        let regionCode = '';
        if (imds && imds.detailedInfo) {
            const m = (extractLine(imds.detailedInfo, 'Azure Region:') || '').match(/\(([a-z0-9-]+)\)/i);
            if (m) regionCode = m[1].toLowerCase();
        }
        const cpcRegion = (typeof AZURE_REGIONS !== 'undefined' && regionCode)
            ? AZURE_REGIONS.find(x => x.code === regionCode) : null;
        if (userCoords && cpcRegion && typeof haversineDistanceKm === 'function'
            && typeof inferAzureRegion === 'function') {
            const distCpc = haversineDistanceKm(userCoords.lat, userCoords.lon, cpcRegion.lat, cpcRegion.lon);
            const nearest = inferAzureRegion(userCoords.lat, userCoords.lon);
            const distNear = nearest ? haversineDistanceKm(userCoords.lat, userCoords.lon, nearest.lat, nearest.lon) : distCpc;
            // Conservative great-circle round-trip estimate: ~1 ms RTT per 100 km.
            // Real-world routed latency is typically higher, so this is a floor.
            const saveMs = Math.round((distCpc - distNear) / 100 / 5) * 5;
            const meaningfullyCloser = nearest && nearest.code !== cpcRegion.code && (distCpc - distNear) > 1500;
            if (meaningfullyCloser && saveMs >= 20) {
                const isAvd = hostType === 'avd';
                const advice = isAvd
                    ? `Redeploy the session host pool closer to you (${nearest.name}) — est. ≥~${saveMs}ms lower RTT`
                    : `Use Windows 365 Cloud PC region move to relocate it closer to you (${nearest.name}) — est. ≥~${saveMs}ms lower RTT`;
                const cls = saveMs >= 40 ? 'kf-issue' : 'kf-info';
                add(cls,
                    isAvd ? 'Session Host Placement' : 'Cloud PC Placement',
                    `${flagImg(cpcRegion.name)}${esc(cpcRegion.name)} · ~${formatDistanceKmMi(distCpc)} from you ` + tag('warn', `~${saveMs}ms over optimal`),
                    advice);
            }
        }
    }

    // ── 2. RDP Egress ──
    const egress27 = r('27');
    const gw09 = r('L-TCP-09') || r('C-TCP-09');
    if (egress27 && egress27.detailedInfo) {
        const eLine = egress27.detailedInfo.split('\n').find(l => l.trim().startsWith('Your egress location:'));
        const val = eLine ? eLine.replace(/.*Your egress location:\s*/i, '').trim() : egress27.resultValue;
        const gpsCoords = extractCoordinatesFromDetailedInfo(loc?.detailedInfo);
        const egressCoords = extractCoordinatesFromDetailedInfo(egress27.detailedInfo, ['Egress coordinates:']);
        const sub = gpsCoords && egressCoords
            ? `Device GPS → egress ${formatDistanceKmMi(haversineDistanceKm(gpsCoords.lat, gpsCoords.lon, egressCoords.lat, egressCoords.lon))}`
            : '';
        if (val) add('kf-info', 'RDP Egress', flagImg(val) + esc(val), sub);
    } else if (gw09 && gw09.detailedInfo) {
        const locLine = gw09.detailedInfo.split('\n').find(l => l.trim().startsWith('Your egress location:') || l.trim().startsWith('Your location:'));
        if (locLine) {
            const val = locLine.replace(/.*Your egress location:\s*/i, '').replace(/.*Your location:\s*/i, '').trim();
            add('kf-info', 'RDP Egress', flagImg(val) + esc(val));
        }
    }

    // ── 3. AFD Edge PoP ──
    const afd = r('B-TCP-02');
    let afdPop = '';
    let afdLat = '';
    if (gw09 && gw09.detailedInfo) {
        const popLine = gw09.detailedInfo.split('\n').find(l => l.trim().startsWith('AFD PoP:'));
        if (popLine) afdPop = popLine.replace(/.*AFD PoP:\s*/i, '').trim();
    }
    if (!afdPop && afd) {
        if (afd.detailedInfo) {
            const popLine = afd.detailedInfo.split('\n').find(l => l.trim().startsWith('AFD PoP:'));
            if (popLine) afdPop = popLine.replace(/.*AFD PoP:\s*/i, '').trim();
        }
        if (!afdPop) afdPop = (afd.resultValue || '').replace(/^[✓✗⚠]\s*/, '').replace(/\s*[—–-]\s*\d+ms$/, '').trim();
    }
    if (afd && afd.detailedInfo) {
        const latLine = afd.detailedInfo.split('\n').find(l => l.trim().startsWith('Latency:'));
        if (latLine) { const m = latLine.match(/avg\s+(\d+)ms/); if (m) afdLat = m[1] + 'ms'; }
    }
    if (afdPop || (afd && afd.status !== 'NotRun' && afd.status !== 'Pending')) {
        if (!afd || afd.status === 'Passed' || afd.status === 'Warning') {
            const latPart = afdLat ? ` · ${afdLat}` : '';
            add('kf-pass', 'AFD Edge', flagImg(afdPop) + esc(afdPop || 'Connected') + latPart);
        } else {
            add('kf-error', 'AFD Edge', 'Unreachable — TCP 443 to Azure Front Door failed');
        }
    }

    // ── 4. RDP Gateway ──
    if (gw09 && gw09.detailedInfo) {
        const regionVal = extractLine(gw09.detailedInfo, 'Azure Region:');
        const geoVal = extractLine(gw09.detailedInfo, 'GeoIP Location:');
        const distVal = extractLine(gw09.detailedInfo, 'Distance from egress:') || extractLine(gw09.detailedInfo, 'Distance from you:');
        let gwStr = regionVal || geoVal || gw09.resultValue || '';
        if (geoVal && regionVal) gwStr = `${regionVal} (${geoVal})`;
        // TCP latency
        const gw04 = r('L-TCP-04');
        let latMs = '';
        if (gw04 && gw04.detailedInfo) {
            const lines = gw04.detailedInfo.split('\n');
            const gwIdx = lines.findIndex(l => l.includes('[RDP Gateway]'));
            if (gwIdx >= 0) {
                const tcpLine = lines.slice(gwIdx).find(l => l.trim().match(/TCP connected in \d+ms/));
                if (tcpLine) { const m = tcpLine.match(/(\d+)ms/); if (m) latMs = m[1] + 'ms TCP'; }
            }
        }
        const parts = [flagImg(geoVal || regionVal) + esc(gwStr)];
        if (latMs) parts[0] += ` · ${latMs}`;
        // Proximity indicator
        if (distVal) {
            const isNearby = distVal.includes('✔') || distVal.toLowerCase().includes('nearby');
            const isFar = distVal.includes('⚠') || distVal.toLowerCase().includes('far');
            if (isNearby) parts[0] += ' ' + tag('pass', '✔ Nearby');
            else if (isFar) parts[0] += ' ' + tag('warn', '⚠ Far');
        }
        add('kf-pass', 'RDP Gateway', parts[0], distVal && !distVal.includes('✔') && !distVal.includes('⚠') ? esc(distVal) : '');
    }

    // ── 5. TURN Relay ──
    // In live Cloud PC mode the browser NAT test (B-UDP-02) is stored under
    // C-UDP-04, so only a genuine relay-location result may populate this row.
    const isBrowserNatResult = t => /NAT Type/i.test(t?.name || '');
    const turn04 = [r('L-UDP-04'), r('C-UDP-04')].find(t => t && !isBrowserNatResult(t));
    const turnProbe = r('B-UDP-03') || r('C-UDP-05');
    if (!(turn04 && turn04.status !== 'Skipped' && turn04.resultValue)
        && turnProbe && ['Passed', 'Warning', 'Failed', 'Error'].includes(turnProbe.status)) {
        if (turnProbe.status === 'Passed') {
            add('kf-pass', 'TURN Relay', 'UDP 3478 reachable');
        } else {
            add('kf-issue', 'TURN Relay', 'No response on UDP 3478 — confirm with the Local Scanner');
        }
    }
    if (turn04 && turn04.status !== 'Skipped' && turn04.resultValue) {
        const turnLoc = turn04.resultValue;
        const turn03 = r('L-UDP-03') || r('C-UDP-03');
        let lat = '';
        if (turn03 && turn03.status === 'Passed') {
            if (turn03.detailedInfo) {
                const latLine = turn03.detailedInfo.split('\n').find(l => l.trim().startsWith('Latency:'));
                if (latLine) lat = latLine.replace(/.*Latency:\s*/i, '').trim();
            }
            if (!lat) { const m = (turn03.resultValue || '').match(/(\d+)\s*ms/); if (m) lat = m[1] + 'ms'; }
        }
        const latPart = lat ? ` · ${esc(lat)}` : '';
        if (turn03 && (turn03.status === 'Failed' || turn03.status === 'Error')) {
            add('kf-error', 'TURN Relay', 'Unreachable — UDP 3478 blocked (Shortpath will not work)');
        } else {
            add('kf-pass', 'TURN Relay', flagImg(turnLoc) + esc(turnLoc) + latPart);
        }
    }

    // ── 6. NAT Type & Shortpath ──
    const natType = r('L-UDP-05') || r('B-UDP-02') || [r('C-UDP-04')].find(t => t && isBrowserNatResult(t));
    if (natType && natType.status !== 'NotRun' && natType.status !== 'Pending') {
        const val = (natType.resultValue || '').toLowerCase();
        const src = r('L-UDP-05') ? 'Scanner' : 'Browser';
        if (val.includes('cone') || val.includes('open internet')) {
            const label = val.includes('open internet') ? 'Open Internet (No NAT)' : 'Cone NAT';
            add('kf-pass', 'NAT Type', label + ' ' + tag('pass', 'Shortpath Ready'), `Source: ${src}`);
        } else if (val.includes('symmetric')) {
            // Symmetric NAT is the enterprise standard and is NOT a fault: W365
            // uses the TURN relay for UDP in this case. Only flag it when the TURN
            // relay is ALSO unreachable (no UDP path at all) — otherwise it passes.
            const turnRelay = r('L-UDP-03') || r('C-UDP-03');
            const turnOk = turnRelay && turnRelay.status === 'Passed';
            if (turnOk) {
                add('kf-pass', 'NAT Type', 'Symmetric NAT ' + tag('pass', 'TURN Relay'),
                    `Enterprise standard — UDP Shortpath via TURN relay (confirmed healthy) · Source: ${src}`);
            } else {
                add('kf-error', 'NAT Type', 'Symmetric NAT ' + tag('warn', 'No UDP path'),
                    `STUN hole-punching unlikely and TURN relay is unreachable — UDP Shortpath unavailable · Source: ${src}`);
            }
        } else if (val.includes('blocked') || val.includes('failed')) {
            add('kf-info', 'NAT Type', 'STUN unavailable ' + tag('info', 'TURN relay used'), `Source: ${src}`);
        } else if (val.includes('stun ok') || val.includes('partial')) {
            add('kf-pass', 'NAT Type', esc(natType.resultValue || 'STUN OK'), `Source: ${src}`);
        } else {
            add('kf-info', 'NAT Type', esc(natType.resultValue || 'Unknown'), `Source: ${src}`);
        }
    }

    // ── 6b. Split-path Routing (HTTP TCP egress vs STUN UDP egress) ──
    {
        let httpEgressIp = '', httpCountry = '', httpCity = '';
        // Pair HTTP and STUN from the same machine: B-* is this browser, C-* is the
        // Cloud PC (imported B-* entries are remapped to C-*). The scanner's own
        // C-UDP-03 is the TURN probe and carries no "Reflexive IP:" line.
        const sourcePairs = [
            [r('B-LE-01'), r('B-UDP-01'), 'B-UDP-03'],
            [r('C-LE-01'), results.find(x => x.id === 'C-UDP-03' && x.detailedInfo?.includes('Reflexive IP:')), 'C-UDP-05']
        ];
        const [locResult, stunResult, turnId] = sourcePairs.find(([l, s]) => l?.detailedInfo && s?.detailedInfo)
            || [r('B-LE-01') || r('C-LE-01'), null, ''];
        if (locResult?.detailedInfo) {
            const mIp = locResult.detailedInfo.match(/Public IP:\s*(\S+)/);
            if (mIp) httpEgressIp = mIp[1];
            // Fallback only — ipinfo is preferred below so both sides share a provider.
            // C-LE-01 with IMDS reads "Poland Central (Warsaw, PL)": use the parenthesised part.
            const rv = (locResult.resultValue || '').replace(/^[^(]*\(([^)]*)\).*$/, '$1');
            const rvParts = rv.split(',').map(s => s.trim());
            if (rvParts.length >= 2) httpCountry = rvParts[rvParts.length - 1];
            if (rvParts.length >= 3) httpCity = rvParts[0];
        }
        let stunReflexiveIp = '';
        if (stunResult?.detailedInfo) {
            const m = stunResult.detailedInfo.match(/Reflexive IP:\s*(\S+)/);
            if (m) stunReflexiveIp = m[1];
        }
        if (httpEgressIp && stunReflexiveIp) {
            if (httpEgressIp === stunReflexiveIp) {
                // Same IP — no split-path (don't show, it's noise when everything is fine)
            } else {
                // IPs differ — GeoIP both IPs from the same provider so country/region codes are comparable
                const [stunGeo, httpGeo] = await Promise.all([
                    lookupIpGeo(stunReflexiveIp), lookupIpGeo(httpEgressIp)
                ]);
                const stunCountry = stunGeo.country || '';
                const stunCity = stunGeo.city || '';
                const stunOrg = stunGeo.org || '';
                const httpOrg = httpGeo.org || '';
                if (httpGeo.country) {
                    httpCountry = httpGeo.country;
                    httpCity = httpGeo.city || '';
                }
                const httpLoc = formatGeoLabel(httpCity, httpCountry);
                const stunLoc = formatGeoLabel(stunCity, stunCountry);

                const stunOrgLower = stunOrg.toLowerCase();
                const httpOrgLower = httpOrg.toLowerCase();

                // Known security / tunnel providers
                const knownProviders = {
                    'microsoft': 'Microsoft',
                    'azure':     'Microsoft Azure',
                    'zscaler':   'Zscaler',
                    'netskope':  'Netskope',
                    'cloudflare':'Cloudflare',
                    'palo alto': 'Palo Alto Networks',
                    'fortinet':  'Fortinet',
                    'akamai':    'Akamai',
                    'menlo':     'Menlo Security',
                    'iboss':     'iboss',
                    'symantec':  'Symantec / Broadcom',
                };

                function matchProvider(orgLower, otherOrgLower) {
                    for (const [keyword, name] of Object.entries(knownProviders)) {
                        if (orgLower.includes(keyword) && !otherOrgLower.includes(keyword)) return name;
                    }
                    return null;
                }

                let httpProvider = matchProvider(httpOrgLower, stunOrgLower);
                let stunProvider = matchProvider(stunOrgLower, httpOrgLower);

                // If running on an Azure VM (IMDS), STUN through Microsoft/Azure
                // is just the VM's direct egress — not a tunnel
                const isAzureHost = !!r('C-NET-01');
                if (isAzureHost && stunProvider && stunProvider.startsWith('Microsoft')) {
                    stunProvider = null;
                }

                const cgnHops = findCgnHopsInTraceroute(results);
                const dualStack = (isIpv6(httpEgressIp) && isIpv4(stunReflexiveIp))
                               || (isIpv4(httpEgressIp) && isIpv6(stunReflexiveIp));
                const turnReflexiveIp = extractTurnReflexiveIp(results, [turnId]);
                const turnSplit = !!turnReflexiveIp && turnReflexiveIp !== stunReflexiveIp
                    && isIpv6(turnReflexiveIp) === isIpv6(stunReflexiveIp);
                const swgAgent = detectSwgForwardingAgent(results);
                const stunNote = 'stun.azure.com is not a Windows 365 range — RDP/TURN routing is assessed by the TURN Relay and Proxy/VPN/SWG checks.';

                // Order of evidence, strongest first. B-UDP-01 probes stun.azure.com, which
                // RDP does not use, so no branch here is a session-quality issue on its own:
                //   1. Traceroute hops in 100.64.0.0/10 → CGNAT confirmed
                //   2. IPv4 vs IPv6 → dual-stack
                //   3. W365 TURN reflexive ≠ stun.azure.com reflexive → SWG forwards non-W365 UDP
                //   4. Known proxy/SWG org or running agent → attribute the split
                //   5. Same / different country/region → neutral "different egress paths"
                if (cgnHops.length > 0) {
                    const natVal = (natType?.resultValue || '').toLowerCase();
                    if (natVal.includes('symmetric')) {
                        add('kf-issue', 'CGNAT', 'Carrier-Grade NAT confirmed — Symmetric NAT',
                            `Traceroute shows CGN hop(s): ${esc(cgnHops.join(', '))}. STUN hole-punching unavailable; RDP Shortpath will use TURN relay.`);
                    } else {
                        add('kf-info', 'CGNAT', 'Carrier-Grade NAT detected — NAT traversal still possible',
                            `Traceroute shows CGN hop(s): ${esc(cgnHops.join(', '))}. NAT mapping is Cone — Shortpath should work.`);
                    }
                } else if (dualStack) {
                    // The most common cause of "different IPs" — browser used IPv6 for HTTP,
                    // STUN used IPv4 for UDP. Not CGNAT, not a problem.
                    add('kf-pass', 'Dual-stack network', 'IPv4 + IPv6 in use ' + tag('pass', 'Normal'),
                        `HTTP: ${esc(httpEgressIp)} (${esc(httpOrg) || 'IPv6'}) · UDP: ${esc(stunReflexiveIp)} (${esc(stunOrg) || 'IPv4'})`);
                } else if (turnSplit) {
                    const rdpUdpDirect = turnReflexiveIp === httpEgressIp;
                    add('kf-info', 'Split Routing',
                        (swgAgent
                            ? `${esc(swgAgent)} forwards stun.azure.com — W365 TURN path bypasses it`
                            : 'stun.azure.com takes a different path from the W365 TURN relay')
                        + (rdpUdpDirect ? ' ' + tag('pass', 'RDP UDP unaffected') : ''),
                        `HTTP: ${esc(httpEgressIp)} [${esc(httpLoc)}] · W365 TURN: ${esc(turnReflexiveIp)} · stun.azure.com: ${esc(stunReflexiveIp)} [${esc(stunLoc)}] (${esc(stunOrg || 'unknown org')}). stun.azure.com is not a Windows 365 range.`);
                } else if (httpProvider && !stunProvider) {
                    // SWG proxies HTTP only — UDP goes direct. Good for RDP Shortpath.
                    add('kf-pass', 'Split Routing',
                        `${esc(httpProvider)} proxies HTTP — UDP bypasses proxy ` + tag('pass', 'RDP Shortpath OK'),
                        `HTTP: ${esc(httpEgressIp)} (${esc(httpOrg)}) · UDP: ${esc(stunReflexiveIp)} (${esc(stunOrg)})`);
                } else if (swgAgent || stunProvider) {
                    add('kf-info', 'Split Routing',
                        swgAgent
                            ? `HTTP and UDP STUN exit via different paths — ${esc(swgAgent)} forwarding likely`
                            : `UDP STUN routed via ${esc(stunProvider)}`,
                        `HTTP: ${esc(httpEgressIp)} [${esc(httpLoc)}] (${esc(httpOrg || 'direct')}) · STUN: ${esc(stunReflexiveIp)} [${esc(stunLoc)}] (${esc(stunOrg || 'unknown org')}). ${stunNote}`);
                } else if (stunCountry && httpCountry &&
                           stunCountry.toUpperCase() === httpCountry.toUpperCase()) {
                    // Same country/region, same family, no CGN hops, no SWG vendor.
                    // Most often: separate v4 egress points within one network, or a
                    // load-balanced dual-WAN setup. NOT enough evidence to call this CGNAT.
                    add('kf-info', 'Different egress paths',
                        'HTTP and UDP traffic exit via different IPs in the same country or region',
                        `HTTP: ${esc(httpEgressIp)} · UDP: ${esc(stunReflexiveIp)}. No CGN hops in traceroute and no proxy/SWG vendor identified — likely two egress paths within the same network. Not CGNAT.`);
                } else if (stunCountry && httpCountry) {
                    add('kf-info', 'Different egress paths',
                        'HTTP and UDP STUN exit in different countries/regions',
                        `HTTP: ${esc(httpEgressIp)} [${esc(httpLoc)}] · STUN: ${esc(stunReflexiveIp)} [${esc(stunLoc)}]. A proxy, SWG or VPN is likely steering one of them. ${stunNote}`);
                } else {
                    // GeoIP incomplete — report what we know without CGNAT speculation
                    const orgHint = stunOrg ? ` (${esc(stunOrg)})` : '';
                    add('kf-info', 'Different egress IPs',
                        'HTTP and UDP traffic exit via different IPs (GeoIP incomplete)',
                        `HTTP: ${esc(httpEgressIp)} · STUN: ${esc(stunReflexiveIp)}${orgHint}`);
                }
            }
        }
    }

    // ── 7. VPN / Proxy / SWG ──
    const rdpOptLink = '<a href="https://learn.microsoft.com/en-us/windows-365/enterprise/optimization-of-rdp" target="_blank" rel="noopener">RDP optimization guide</a>';
    const vpnTcp = r('L-TCP-07') || r('C-TCP-07');
    const vpnUdp = r('L-UDP-07') || r('C-UDP-07');

    if (vpnTcp && vpnTcp.status !== 'NotRun' && vpnTcp.status !== 'Pending') {
        const contradictoryDirectRoute = typeof vpnWarningContradictsDirectRoute === 'function'
            && vpnWarningContradictsDirectRoute(vpnTcp, results);
        // When the scanner detected more than one VPN/SWG it emits a per-solution
        // verdict block. Render each solution on its own row so the user can see,
        // for every VPN/SWG independently, whether RDP is bypassing it correctly.
        const solutions = extractSecuritySolutions([vpnTcp, vpnUdp]);
        if (solutions.length > 0 && !contradictoryDirectRoute) {
        for (const s of solutions) {
            const detail = s.detail.map(d => esc(d)).join('<br>');
            if (s.ok === false) {
                add('kf-error', `${esc(s.kind)}: ${esc(s.name)}`,
                    '🔺 Intercepting W365/RDP traffic — add the W365/AVD ranges to its bypass/exclude list',
                    (detail ? detail + '<br>' : '') + `See ${rdpOptLink}`);
            } else {
                add('kf-pass', `${esc(s.kind)}: ${esc(s.name)}`,
                    '✓ RDP correctly bypassed (split-tunnel)',
                    (detail ? detail + '<br>' : '') + `See ${rdpOptLink}`);
            }
        }
        } else {
        const tcpPass = vpnTcp.status === 'Passed' || contradictoryDirectRoute;
        const udpPass = !vpnUdp || vpnUdp.status === 'Passed' || contradictoryDirectRoute;
        const tcpTimedOut = !tcpPass && /timed out/i.test(vpnTcp.resultValue);
        const udpTimedOut = vpnUdp && vpnUdp.status !== 'Passed' && /timed out/i.test(vpnUdp.resultValue);
        const vpnNames = extractVpnNames([vpnTcp, vpnUdp]);
        const vpnNameStr = vpnNames.length ? vpnNames.map(n => esc(n)).join(', ') : '';
        // If VPN names were found in any test data (resultValue or detailedInfo) and tests passed,
        // the VPN is present but RDP is being correctly bypassed (otherwise status would be Warning).
        const vpnDetectedAnywhere = vpnNames.length > 0;
        if (tcpTimedOut && udpPass) {
            // TCP test timed out but UDP is clean — infer VPN status from UDP
            const udpBypassed = vpnDetectedAnywhere ||
                (vpnUdp && /bypassed|split-tunnel/i.test(vpnUdp.resultValue));
            if (udpBypassed) {
                add('kf-pass', 'VPN / Proxy',
                    `✓ ${vpnNameStr ? vpnNameStr + ' — ' : ''}RDP correctly bypassed (split-tunnel)`,
                    (vpnNameStr ? `VPN detected: ${vpnNameStr}<br>` : '') +
                    'TCP test timed out (slow WPAD auto-discovery) — UDP path confirmed split-tunnel<br>' + `See ${rdpOptLink}`);
            } else {
                add('kf-pass', 'VPN / Proxy', 'None detected — direct routing',
                    'Note: TCP test timed out (slow WPAD auto-discovery) — UDP path confirmed clean');
            }
        } else if (tcpPass && udpPass) {
            // Check if VPN/SWG was detected but RDP correctly bypasses it
            const bypassed = vpnDetectedAnywhere ||
                /bypassed|split-tunnel/i.test(vpnTcp.resultValue) ||
                             (vpnUdp && /bypassed|split-tunnel/i.test(vpnUdp.resultValue));
            if (bypassed) {
                add('kf-pass', 'VPN / Proxy',
                    `✓ ${vpnNameStr ? vpnNameStr + ' — ' : ''}RDP correctly bypassed (split-tunnel)`,
                    (vpnNameStr ? `VPN/SWG detected: ${vpnNameStr}<br>` : '') +
                    `Both TCP and UDP paths bypass VPN — split-tunnel working correctly<br>See ${rdpOptLink}`);
            } else {
                add('kf-pass', 'VPN / Proxy', 'None detected — direct routing');
            }
        } else {
            // Extract the actual interceptor (works with both old and new scanner output)
            const interceptorStr = extractInterceptorNames([vpnTcp, vpnUdp]);
            // Pull the precise W365/AVD ranges the tunnel is capturing so the user
            // can see exactly what is NOT being bypassed (and what to add to the
            // VPN/SWG exclude list).
            const capturedRanges = extractVpnCapturedRanges([vpnTcp, vpnUdp]);
            const vpnDetail = [
                interceptorStr ? `Interceptor: ${esc(interceptorStr)}` : '',
                capturedRanges.length ? `Caught by tunnel: ${esc(capturedRanges.join(', '))}` : ''
            ].filter(Boolean).join('<br>');
            // If both tests timed out (not a proxy/VPN issue — just slow checks)
            if (tcpTimedOut && udpTimedOut) {
                add('kf-pass', 'VPN / Proxy', '⚠ Tests timed out — could not determine',
                    'Both TCP and UDP VPN/proxy detection tests timed out. This typically indicates slow WPAD auto-discovery or firewall rule enumeration.<br>' + `See ${rdpOptLink}`);
            } else {
                // Check if one path is bypassed but the other isn't
                const tcpBypassed = tcpPass && /bypassed|split-tunnel/i.test(vpnTcp.resultValue);
                const udpBypassed = vpnUdp && vpnUdp.status === 'Passed' && /bypassed|split-tunnel/i.test(vpnUdp.resultValue);
                const which = [];
                if (!tcpPass && !tcpTimedOut) which.push('TCP' + (udpBypassed ? ' (UDP bypassed ✓)' : ''));
                if (vpnUdp && vpnUdp.status !== 'Passed' && !udpTimedOut) which.push('UDP' + (tcpBypassed ? ' (TCP bypassed ✓)' : ''));
                if (which.length > 0) {
                    add('kf-error', 'VPN / Proxy',
                        `🔺 Intercepting ${which.join(' & ')} path — causes higher latency, reduced performance &amp; reliability`,
                        (vpnDetail ? vpnDetail + '<br>' : '') + `See ${rdpOptLink}`);
                } else {
                    // One timed out but the other has real issues — show generic warning
                    add('kf-error', 'VPN / Proxy',
                        '⚠ Proxy/VPN/SWG issues detected',
                        (vpnDetail ? vpnDetail + '<br>' : '') + `See ${rdpOptLink}`);
                }
            }
        }
        }
    }

    // ── 8. TLS Inspection ──
    const tlsTcp = r('L-TCP-06');
    const tlsUdp = r('L-UDP-06');
    if (tlsTcp && tlsTcp.status !== 'NotRun' && tlsTcp.status !== 'Pending') {
        const tcpClean = tlsTcp.status === 'Passed';
        const udpClean = !tlsUdp || tlsUdp.status === 'Passed' || tlsUdp.status === 'NotRun';
        if (tcpClean && udpClean) {
            add('kf-pass', 'TLS Inspection', 'None — certificates direct from Microsoft');
        } else {
            const paths = [];
            if (!tcpClean) paths.push('TCP');
            if (tlsUdp && tlsUdp.status !== 'Passed' && tlsUdp.status !== 'NotRun') paths.push('UDP');
            add('kf-error', 'TLS Inspection',
                `🔺 Detected on ${paths.join(' & ')} — decrypting/re-encrypting adds latency and degrades reliability`,
                `See ${rdpOptLink}`);
        }
    }

    // ── 9. DNS ──
    const dns03 = r('B-TCP-03');
    const dnsHijack = r('L-TCP-08');
    if (dns03 && dns03.status !== 'NotRun' && dns03.status !== 'Pending') {
        let dnsLatMs = null;
        // Parse the average from resultValue ("Avg 1702ms (DNS+TCP+TLS) across 3 endpoints").
        // Do NOT fall back to scanning detailedInfo for "(\d+)ms" — that picks up the
        // first per-endpoint timing (often the slowest one listed first), producing a
        // Key-Findings number that disagrees with the test card's own avg.
        if (dns03.resultValue) {
            const m = dns03.resultValue.match(/avg\s+(\d+)\s*ms/i);
            if (m) dnsLatMs = parseInt(m[1]);
        }
        const hijacked = dnsHijack && dnsHijack.status !== 'Passed' && dnsHijack.status !== 'NotRun' && dnsHijack.status !== 'Pending';
        // B-TCP-03 measures DNS + TCP + TLS combined, so timings of 150-300ms
        // over the public internet (e.g. a home Cloudflare connection) are
        // completely normal. Only flag as "slow" when the test itself decided
        // it crossed its own threshold (>500ms → Warning, >1000ms → Failed),
        // not on a stricter Key-Findings re-threshold that contradicts the
        // test result the user already sees.
        if (hijacked) {
            add('kf-error', 'DNS', 'Hijacking detected — responses being altered');
        } else if (dns03.status === 'Passed') {
            add('kf-pass', 'DNS', `Healthy${dnsLatMs != null ? ` · ${dnsLatMs}ms` : ''}`);
        } else if (dnsLatMs != null && dnsLatMs > 500) {
            add('kf-issue', 'DNS', `Slow — ${dnsLatMs}ms avg (delays connection setup)`);
        } else {
            add('kf-issue', 'DNS', esc(dns03.resultValue || 'Issues detected'));
        }
    }

    // ── 10. Local Network ──
    const gw05 = r('L-LE-05');
    const wifi = r('L-LE-04');
    const wifiCh = r('L-LE-12');
    const localParts = [];
    let localCls = 'kf-pass';
    if (gw05 && gw05.status !== 'NotRun' && gw05.status !== 'Pending') {
        let gwMs = null;
        if (gw05.resultValue) { const m = gw05.resultValue.match(/(\d+)\s*ms/); if (m) gwMs = parseInt(m[1]); }
        if (gwMs != null) {
            if (gwMs >= 50) { localParts.push(`${gwMs}ms to gateway (high)`); localCls = 'kf-issue'; }
            else localParts.push(`${gwMs}ms to gateway`);
        }
    }
    if (wifi && wifi.status === 'Warning') {
        localParts.push('Weak WiFi signal');
        localCls = 'kf-issue';
    } else if (wifi && wifi.status === 'Passed') {
        localParts.push('WiFi OK');
    }
    if (wifiCh && wifiCh.status === 'Warning') {
        localParts.push('WiFi congestion');
        localCls = 'kf-issue';
    }
    if (localParts.length > 0) {
        add(localCls, 'Local Network', localParts.join(' · '));
    }

    // ── 11. Required Endpoints (host-type-aware label) ──
    const ep02 = r('C-EP-02');
    if (ep02 && ep02.status !== 'NotRun' && ep02.status !== 'Pending') {
        // Use the scanner-detected host type so the label matches the rest of
        // the report ("Cloud PC" for W365, "Session Host" for AVD).
        const ep02Label = hostType === 'avd-arc' ? 'Hybrid Session Host Endpoints'
                        : hostType === 'avd' ? 'Session Host Endpoints'
                        : 'Cloud PC Endpoints';
        if (ep02.status === 'Passed') {
            add('kf-pass', ep02Label, esc(ep02.resultValue));
        } else if (ep02.status === 'Warning') {
            const routeUnverified = /inconclusive|fallback result/i.test(ep02.resultValue || '');
            add('kf-issue', ep02Label, esc(ep02.resultValue),
                routeUnverified
                    ? 'Service route could not be fully verified; fallback failures are not confirmed blocks'
                    : 'Some non-critical endpoints unreachable — check detailed results');
        } else {
            // Extract failed endpoint names from detailedInfo
            const failedLines = (ep02.detailedInfo || '').split('\n')
                .filter(l => l.includes('\u2718') || l.includes('✘'))
                .map(l => l.replace(/.*[✘\u2718]\s*/, '').replace(/\s*—.*/, '').trim())
                .slice(0, 5);
            const failedSummary = failedLines.length > 0 ? failedLines.join(', ') : '';
            add('kf-error', ep02Label, esc(ep02.resultValue),
                failedSummary ? `Blocked: ${esc(failedSummary)}` : 'Multiple required endpoints unreachable');
        }
    }

    // ── 12. Certificate revocation endpoints ──
    const pki = r('C-PKI-01');
    if (pki && pki.status !== 'NotRun' && pki.status !== 'Pending' && pki.status !== 'Skipped') {
        if (pki.status === 'Passed') {
            add('kf-pass', 'Certificate Revocation', esc(pki.resultValue));
        } else if (pki.status === 'Warning') {
            add('kf-issue', 'Certificate Revocation', esc(pki.resultValue),
                'Allow the listed revocation hosts on TCP 80 \u2014 use Proxy Block Log Triage below to check other blocked hosts');
        } else if (pki.status === 'Info') {
            add('kf-info', 'Certificate Revocation', esc(pki.resultValue));
        }
    }

    // ── 12b. Arc / AVD agent download path ──
    const arcDownload = r('C-ARC-02');
    if (arcDownload && arcDownload.status !== 'NotRun' && arcDownload.status !== 'Pending' && arcDownload.status !== 'Skipped') {
        if (arcDownload.status === 'Passed') {
            add('kf-pass', 'Agent Downloads', esc(arcDownload.resultValue));
        } else if (arcDownload.status === 'Warning') {
            const routeUnverified = /inconclusive|service route could not be verified/i.test(arcDownload.resultValue || '');
            add('kf-issue', 'Agent Downloads', esc(arcDownload.resultValue),
                routeUnverified
                    ? 'Service-context route unavailable; user-proxy fallback failures are not confirmed blocks'
                    : 'Payloads downloaded, but TLS inspection or prior extension errors were detected');
        } else {
            add('kf-error', 'Agent Downloads', esc(arcDownload.resultValue),
                'Proxy, TLS trust, redirect, or payload filtering is preventing agent delivery');
        }
    }

    // ── 13. RDP Client Version ──
    const rdpClient = r('L-LE-13');
    if (rdpClient && rdpClient.status !== 'NotRun' && rdpClient.status !== 'Pending') {
        if (rdpClient.status === 'Passed') {
            add('kf-pass', 'RDP Client', esc(rdpClient.resultValue));
        } else if (rdpClient.status === 'Warning') {
            add('kf-issue', 'RDP Client', esc(rdpClient.resultValue));
        } else {
            add('kf-error', 'RDP Client', esc(rdpClient.resultValue));
        }
    }

    // ── 13. DNS Server Identification ──
    const dnsId = r('L-LE-14');
    if (dnsId && dnsId.status !== 'NotRun' && dnsId.status !== 'Pending') {
        if (dnsId.status === 'Passed') {
            add('kf-pass', 'DNS Resolver', esc(dnsId.resultValue));
        } else if (dnsId.status === 'Warning') {
            add('kf-issue', 'DNS Resolver', esc(dnsId.resultValue));
        } else {
            add('kf-error', 'DNS Resolver', esc(dnsId.resultValue));
        }
    }

    // ── 14. Path MTU ──
    const mtu = r('L-LE-15');
    if (mtu && mtu.status !== 'NotRun' && mtu.status !== 'Pending') {
        if (mtu.status === 'Passed') {
            add('kf-pass', 'Path MTU', esc(mtu.resultValue));
        } else if (mtu.status === 'Warning') {
            add('kf-issue', 'Path MTU', esc(mtu.resultValue));
        } else {
            add('kf-error', 'Path MTU', esc(mtu.resultValue));
        }
    }

    // ── 15. Shortpath Managed Config ──
    const shortpath = r('C-LE-04');
    if (shortpath && shortpath.status !== 'NotRun' && shortpath.status !== 'Pending') {
        if (shortpath.status === 'Passed') {
            add('kf-pass', 'Shortpath Config', esc(shortpath.resultValue));
        } else if (shortpath.status === 'Warning') {
            add('kf-issue', 'Shortpath Config', esc(shortpath.resultValue));
        } else {
            add('kf-error', 'Shortpath Config', esc(shortpath.resultValue));
        }
    }

    // ── 16. Connection Type Warning ──
    const ispResult = r('B-LE-02');
    if (ispResult && ispResult.status === 'Warning') {
        add('kf-issue', 'Connection Type', esc(ispResult.resultValue));
    } else if (ispResult && ispResult.status === 'Failed') {
        add('kf-error', 'Connection Type', esc(ispResult.resultValue),
            'This network is not suitable for interactive Cloud PC sessions');
    }

    // ── Render (triage layout) ──
    // Issues/warnings surface as prominent "needs attention" cards; everything
    // confirmed correct collapses into an expandable evidence list.
    if (rows.length === 0) return;

    const attention = rows.filter(it => it.cls === 'kf-error' || it.cls === 'kf-issue');
    const confirmed = rows.filter(it => it.cls === 'kf-pass' || it.cls === 'kf-info');
    const okCount = confirmed.length;

    // Header: badge, headline + sub-line, tally pills.
    let badgeCls, badgeIcon, headline, subline;
    if (issues > 0) {
        badgeCls = 'fail'; badgeIcon = '⚠️';
        headline = `Session quality at risk — ${issues} issue${issues > 1 ? 's' : ''} to fix`;
        subline = warnings > 0
            ? `Plus ${warnings} item${warnings > 1 ? 's' : ''} to keep an eye on. Everything else matches the expected Windows 365 pattern.`
            : 'Everything else matches the expected Windows 365 pattern.';
    } else if (warnings > 0) {
        badgeCls = 'warn'; badgeIcon = '⚠️';
        headline = `${warnings} item${warnings > 1 ? 's' : ''} to review`;
        subline = 'No blocking issues — the points below may affect session quality.';
    } else {
        badgeCls = 'ok'; badgeIcon = '✓';
        headline = 'Configuration is as expected';
        subline = `All ${okCount} check${okCount > 1 ? 's' : ''} match the expected Windows 365 pattern. A smooth session is expected.`;
    }

    const tally = [
        issues > 0 ? `<span class="kf-pill fail"><span class="n">${issues}</span>issue${issues > 1 ? 's' : ''}</span>` : '',
        warnings > 0 ? `<span class="kf-pill warn"><span class="n">${warnings}</span>watch</span>` : '',
        okCount > 0 ? `<span class="kf-pill ok"><span class="n">${okCount}</span>ok</span>` : ''
    ].filter(Boolean).join('');

    const topHtml =
        `<div class="kf-top">` +
            `<div class="kf-badge ${badgeCls}">${badgeIcon}</div>` +
            `<div class="kf-headline"><h2>${headline}</h2><p>${subline}</p></div>` +
            `<div class="kf-tally">${tally}</div>` +
        `</div>`;

    // Attention band: either the issue/warn cards or an all-clear note.
    let bandHtml;
    if (attention.length > 0) {
        const items = attention.map(it => {
            const sev = it.cls === 'kf-error' ? 'fail' : 'warn';
            const state = sev === 'fail' ? 'Issue' : 'Watch';
            return `<div class="kf-item ${sev}">` +
                `<div class="kf-bar"></div>` +
                `<div class="kf-body">` +
                    `<div class="kf-line1"><span class="kf-name">${it.label}</span>` +
                    `<span class="kf-state">${state}</span></div>` +
                    `<div class="kf-desc">${it.value}</div>` +
                    (it.sub ? `<div class="kf-fix">${it.sub}</div>` : '') +
                `</div>` +
            `</div>`;
        }).join('');
        bandHtml =
            `<div class="kf-band">` +
                `<div class="kf-band-title"><span class="ico">🛠️</span>Needs attention</div>` +
                items +
            `</div>`;
    } else {
        bandHtml =
            `<div class="kf-band"><div class="kf-allclear">` +
                `<span class="big">✅</span>` +
                `<span class="txt"><b>Nothing to fix.</b>` +
                `<span>Every check matches the expected Windows 365 pattern. Expand the details below for the full evidence.</span></span>` +
            `</div></div>`;
    }

    // Confirmed-correct disclosure (collapsed by default).
    let confirmedHtml = '';
    if (confirmed.length > 0) {
        const metaPreview = confirmed.slice(0, 8).map(c => c.label).join(' · ');
        const rowsHtml = confirmed.map(it =>
            `<div class="kf-row ${it.cls}">` +
                `<span class="kf-dot"></span>` +
                `<span class="kf-row-label">${it.label}</span>` +
                `<span class="kf-row-val">${it.value}${it.sub ? `<span class="kf-sub">${it.sub}</span>` : ''}</span>` +
            `</div>`
        ).join('');
        // Auto-expand when there is nothing demanding attention, so the all-clear
        // state still shows evidence without an extra click.
        const startOpen = false;
        confirmedHtml =
            `<div class="kf-confirmed">` +
                `<button class="kf-disclose" aria-expanded="${startOpen}" ` +
                `onclick="this.setAttribute('aria-expanded', this.getAttribute('aria-expanded')==='true'?'false':'true'); this.parentElement.querySelector('.kf-rows').classList.toggle('open');">` +
                    `<span class="chev">▶</span><span class="ddot"></span>` +
                    `<span class="lbl">${okCount} check${okCount > 1 ? 's' : ''} confirmed correct &amp; expected</span>` +
                    `<span class="meta">${metaPreview}${confirmed.length > 8 ? ' …' : ''}</span>` +
                `</button>` +
                `<div class="kf-rows${startOpen ? ' open' : ''}">${rowsHtml}</div>` +
            `</div>`;
    }

    content.innerHTML = topHtml + bandHtml + confirmedHtml;
    applyAutomaticTextDirection(panel);
    panel.classList.remove('hidden');
}
