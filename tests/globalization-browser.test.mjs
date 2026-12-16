import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import vm from 'node:vm';

const appUrls = [
    new URL('../docs/js/app.js', import.meta.url),
    new URL('../docs/hybrid/js/app.js', import.meta.url)
];

const sample = {
    timestamp: '2025-01-02T03:04:05.000Z',
    machineName: 'جهاز-中文-😀-e\u0301',
    results: [
        {
            id: 'globalization',
            status: 'Passed',
            resultValue: 'أنا اختبار إدخال النص في لغات مختلفة 01 لأحد منتجات Microsoft',
            detailedInfo: '中文 日本語 한국어 हिन्दी עברית\nEmoji 😀 𠀋 👩🏽‍💻\nCombining e\u0301'
        }
    ]
};

function section(source, startMarker, endMarker) {
    const start = source.indexOf(startMarker);
    const end = source.indexOf(endMarker, start);
    assert.notEqual(start, -1, `Missing start marker: ${startMarker}`);
    assert.notEqual(end, -1, `Missing end marker: ${endMarker}`);
    return source.slice(start, end);
}

async function loadWatchComparison() {
    const source = await readFile(new URL('../docs/js/watch.js', import.meta.url), 'utf8');
    return vm.runInNewContext(`(${section(source, 'function compareVendorFlows', 'function renderVerdict')})`);
}

test('Watch requires same machine, time, PID and Gateway tuple for a potential vendor match', async () => {
    const compare = await loadWatchComparison();
    const timestamp = '2026-01-01T12:00:00Z';
    const flow = { timestamp, product: 'GlobalProtect', action: 'Tunnel', protocol: 'TCP', pid: 5, local: '10.0.0.1:1234', remote: '40.64.144.1:443' };
    const output = { machineName: 'test', timestamp, endTimestamp: '2026-01-01T12:01:00Z',
        samples: [{ timestamp, windowsPath: { live: [{ ...flow, kind: 'Gateway' }] } }] };
    assert.throws(() => compare(output, { machineName: 'other', flows: [flow] }), /machineName/);
    const flows = [flow, { ...flow, action: 'Bypass' }, { ...flow, pid: 4 }, { ...flow, remote: '40.64.144.2:443' },
        { ...flow, local: '10.0.0.1:1235' }, { ...flow, timestamp: '2026-01-01T12:00:04Z' }];
    const result = compare(output, { machineName: 'test', flows });
    assert.match(result, /1 potential match.*4 unmatched/);
    assert.match(result, /Conflicting actions/);
});

test('Watch UDP comparison requires a concrete binding and relay range, never a selected TURN claim', async () => {
    const compare = await loadWatchComparison();
    const timestamp = '2026-01-01T12:00:00Z';
    const flow = { timestamp, product: 'Zscaler', action: 'Bypass', protocol: 'UDP', pid: 5, local: '10.0.0.1:1234', remote: '51.5.0.1:3478' };
    const wildcard = { ...flow, local: '0.0.0.0:1234' };
    const output = { machineName: 'test', timestamp, endTimestamp: timestamp,
        samples: [{ timestamp, windowsPath: { udpBindings: [flow, wildcard] } }] };
    const result = compare(output, { machineName: 'test', flows: [flow, wildcard, { ...flow, remote: '51.6.0.1:3478' }] });
    assert.match(result, /1 potential match.*2 unmatched/);
    assert.match(result, /local binding only/);
});

async function loadProductionHelpers(url) {
    const source = await readFile(url, 'utf8');
    const decoderCode = section(
        source,
        '// ── Decode compressed hash',
        '// ── Shared import logic'
    );
    const truncationCode = section(
        source,
        'function truncateUnicode',
        'async function parseLocalJsonFile'
    );
    const filenameCode = section(
        source,
        'function safeFilenameComponent',
        'async function sendResultsToIT'
    );
    const shareLinkCode = section(
        source,
        'async function copyShareLink',
        '//  Historical Comparison'
    );
    const context = vm.createContext({
        atob,
        btoa,
        DecompressionStream,
        Intl,
        TextDecoder,
        TextEncoder,
        Uint8Array,
        clearTimeout,
        console: { log() {} },
        ilog() {},
        setTimeout
    });

    vm.runInContext(
        `${decoderCode}\n${truncationCode}\n${filenameCode}\n`
        + 'this.helpers = { decodeCompressedHash, decodeUncompressedHash, '
        + 'truncateUnicode, safeFilenameComponent, utf8ToBase64, encodeRfc5987Value };',
        context
    );

    return {
        source,
        decoderCode,
        truncationCode,
        filenameCode,
        shareLinkCode,
        ...context.helpers
    };
}

async function createShareUrl(url, results = sample.results, scanOrigins = {}) {
    const { shareLinkCode, source } = await loadProductionHelpers(url);
    const scope = source.includes('function reportScope()')
        ? section(source, 'function isHostResult', 'function processImportedData') : '';
    let copiedUrl = '';
    const button = {
        innerHTML: 'Copy Share Link',
        disabled: false,
        classList: { add() {}, remove() {} }
    };
    const context = vm.createContext({
        allResults: results,
        scanOrigins, hostType: 'avd',
        _importedScanTimestampRaw: sample.timestamp,
        _importedMachineName: sample.machineName,
        btoa,
        CompressionStream,
        console,
        document: { getElementById: () => button },
        location: {
            origin: 'https://example.test',
            pathname: '/W365ConnectivityTool/'
        },
        navigator: {
            clipboard: {
                writeText: async value => { copiedUrl = value; }
            }
        },
        setTimeout() {},
        TextEncoder,
        Uint8Array,
        truncateUnicode(value, maxCodeUnits) {
            return value.length <= maxCodeUnits ? value : value.slice(0, maxCodeUnits);
        }
    });

    vm.runInContext(`${scope}\n${shareLinkCode}\nthis.copyShareLink = copyShareLink;`, context);
    await context.copyShareLink();
    return copiedUrl;
}

async function deflateRawBase64Url(value) {
    const stream = new CompressionStream('deflate-raw');
    const writer = stream.writable.getWriter();
    await writer.write(new TextEncoder().encode(value));
    await writer.close();

    const reader = stream.readable.getReader();
    const chunks = [];
    let length = 0;
    while (true) {
        const { done, value: chunk } = await reader.read();
        if (done) break;
        chunks.push(chunk);
        length += chunk.length;
    }
    const bytes = new Uint8Array(length);
    let offset = 0;
    for (const chunk of chunks) {
        bytes.set(chunk, offset);
        offset += chunk.length;
    }
    return Buffer.from(bytes).toString('base64url');
}

test('standard and hybrid globalization helpers stay synchronized', async () => {
    const [standard, hybrid] = await Promise.all(appUrls.map(loadProductionHelpers));
    // Main also records source, per-side metadata and per-transport evidence.
    assert.equal(standard.decoderCode.replace(/^ +(?:pathEvidence: c\.p|source: c\.o|scanOrigins: parsed\.origins|hostType: parsed\.ht),\r?\n/gm, ''), hybrid.decoderCode);
    assert.equal(standard.truncationCode, hybrid.truncationCode);
    assert.equal(standard.filenameCode, hybrid.filenameCode);
    assert.equal(standard.shareLinkCode.replace(/^ +(?:if \(r\.pathEvidence\) obj\.p = .*;|o: r.source,|const scope = reportScope\(\);|sm: scope.scanMode, origins: scope.scanOrigins, ht: scope.hostType,)\r?\n/gm, ''), hybrid.shareLinkCode);
});

test('main: same-status scans expose adapter, proxy, endpoint, latency and provider differences', async () => {
    const helpers = await loadProductionHelpers(appUrls[0]);
    const context = vm.createContext({ truncateUnicode: helpers.truncateUnicode });
    vm.runInContext(section(helpers.source, 'function sanitizePathEvidence', 'function sanitizeImportedResult')
        + section(helpers.source, 'function pathFields', 'function renderComparison'), context);
    const scan = (adapter, endpoint, rttMs, proxy, organization) => ({
        id: 'L-TCP-07', status: 'Passed', pathEvidence: context.sanitizePathEvidence({
            verdict: 'Appears direct', routes: [{ adapter, destination: endpoint, kind: 'Physical' }],
            endpoint, rttMs, proxy, https: { organization }
        })
    });
    const a = scan('Wi-Fi', '40.64.144.1', 0, 'Direct', 'Example ISP');
    const b = scan('Ethernet', '40.64.144.2', 22, 'proxy', 'Example SWG');
    const changes = context.routingChanges(a, b);
    assert.deepEqual(Array.from(changes, x => x.to), ['Ethernet', 'Ethernet (Physical)', '40.64.144.2', '22 ms', 'proxy', 'Example SWG']);
    assert.equal(context.routingChanges(a, a).length, 0);
    assert.equal(context.routingChanges(a, { ...b, id: 'C-TCP-07' }).length, 0);
    const changed = context.sanitizePathEvidence({
        ...a.pathEvidence, verdict: 'Unknown', autoProxy: 'Direct', connectOutcome: 'Forbidden (403)',
        ipCoverage: 'IPv6 only: route not assessed.', dnsCheck: { addresses: ['::1'], indicator: 'GSA' },
        tlsCheck: { issuer: 'Example CA', assessment: 'Certificate needs review' }
    });
    const evidenceChanges = context.routingChanges(a, { ...a, pathEvidence: changed });
    for (const value of ['403', 'IPv6', 'GSA', 'Example CA', '::1', 'Direct'])
        assert.ok(evidenceChanges.some(change => change.to.includes(value)), value);
});

test('combined links retain separate client and host origins and browser results', async () => {
    const helpers = await loadProductionHelpers(appUrls[0]);
    const origins = { client: { machineName: 'device' }, host: { machineName: 'host' } };
    const results = ['B-LE-01', 'C-LE-01'].map((id, i) => ({
        id, source: i ? 'cloudpc' : 'browser', status: 'Passed'
    }));
    const link = new URL(await createShareUrl(appUrls[0], results, origins));
    const decoded = await helpers.decodeCompressedHash(link.hash.slice('#zresults='.length));
    assert.equal(decoded.scanMode, 'combined');
    assert.equal(decoded.hostType, 'avd');
    assert.deepEqual(JSON.parse(JSON.stringify(decoded.scanOrigins)), origins);
    assert.deepEqual(Array.from(decoded.results, r => r.source), ['browser', 'cloudpc']);
});

test('main share link preserves routing verdicts without embedding raw socket objects', async () => {
    const helpers = await loadProductionHelpers(appUrls[0]);
    const pathEvidence = { verdict: 'Unknown', route: 'Physical', live: [{ pid: 123 }] };
    const link = new URL(await createShareUrl(appUrls[0], [{ ...sample.results[0], pathEvidence }]));
    const decoded = await helpers.decodeCompressedHash(link.hash.slice('#zresults='.length));
    assert.deepEqual({ ...decoded.results[0].pathEvidence }, { verdict: 'Unknown', route: 'Physical' });
    const context = vm.createContext({ truncateUnicode: helpers.truncateUnicode });
    vm.runInContext(section(helpers.source, 'function sanitizePathEvidence', 'function sanitizeImportedResult'), context);
    assert.equal(context.sanitizePathEvidence({ verdict: 'Verified direct' }), undefined);
    assert.equal(context.sanitizePathEvidence(decoded.results[0].pathEvidence).live.length, 0);
    assert.equal(context.sanitizePathEvidence(pathEvidence).live[0].pid, 123);
});

for (const url of appUrls) {
    test(`${url.pathname} preserves Unicode in legacy and compressed links`, async () => {
        const helpers = await loadProductionHelpers(url);
        const json = JSON.stringify(sample);
        const legacy = Buffer.from(json, 'utf8').toString('base64url');
        const compressed = await deflateRawBase64Url(json);

        assert.equal(
            JSON.stringify(helpers.decodeUncompressedHash(legacy)),
            json
        );
        assert.equal(
            JSON.stringify(await helpers.decodeCompressedHash(compressed)),
            json
        );

        const compact = {
            _f: 2,
            ts: sample.timestamp,
            mn: sample.machineName,
            sm: 3,
            ar: 'شرق آسيا',
            r: sample.results.map(result => ({
                i: result.id,
                s: 'P',
                v: result.resultValue,
                d: result.detailedInfo,
                t: 17
            }))
        };
        const decodedCompact = await helpers.decodeCompressedHash(
            await deflateRawBase64Url(JSON.stringify(compact))
        );
        assert.equal(decodedCompact.machineName, sample.machineName);
        assert.equal(decodedCompact.azureRegion, compact.ar);
        assert.equal(decodedCompact.results[0].resultValue, sample.results[0].resultValue);
        assert.equal(decodedCompact.results[0].detailedInfo, sample.results[0].detailedInfo);
    });

    test(`${url.pathname} truncates only at grapheme boundaries`, async () => {
        const helpers = await loadProductionHelpers(url);
        assert.equal(helpers.truncateUnicode('abc😀def', 4), 'abc');
        assert.equal(helpers.truncateUnicode('Ae\u0301B', 2), 'A');
        assert.equal(helpers.truncateUnicode('X👩🏽‍💻Y', 7), 'X');
        assert.equal(helpers.truncateUnicode('X👩🏽‍💻Y', 8), 'X👩🏽‍💻');
    });

    test(`${url.pathname} preserves Unicode filenames and MIME encodings`, async () => {
        const helpers = await loadProductionHelpers(url);
        const name = 'جهاز-中文-😀-e\u0301';
        assert.equal(helpers.safeFilenameComponent(`${name}:bad/name`, 'Unknown'), `${name}_bad_name`);
        assert.equal(Buffer.from(helpers.utf8ToBase64(name), 'base64').toString('utf8'), name);
        assert.equal(decodeURIComponent(helpers.encodeRfc5987Value(name)), name);
        assert.equal(decodeURIComponent(helpers.encodeRfc5987Value('\uD800')), '\uFFFD');
    });

    test(`${url.pathname} keeps copied diagnostics out of the request URI`, async () => {
        const helpers = await loadProductionHelpers(url);
        const shareUrl = await createShareUrl(url);
        const parsedUrl = new URL(shareUrl);

        assert.equal(parsedUrl.search, '');
        assert.ok(parsedUrl.hash.startsWith('#zresults='));

        const decoded = await helpers.decodeCompressedHash(
            parsedUrl.hash.slice('#zresults='.length)
        );
        assert.equal(decoded.machineName, sample.machineName);
        assert.equal(decoded.results[0].resultValue, sample.results[0].resultValue);
    });
}
