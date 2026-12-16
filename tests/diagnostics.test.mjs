import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import vm from 'node:vm';

const browser = await readFile(new URL('../docs/js/browser-tests.js', import.meta.url), 'utf8');
const app = await readFile(new URL('../docs/js/app.js', import.meta.url), 'utf8');

function load(source, name, globals) {
    const start = source.search(new RegExp(`^(?:async )?function ${name}\\(`, 'm'));
    assert.notEqual(start, -1);
    return vm.runInNewContext(`(${source.slice(start, source.indexOf('\n}', start) + 2)})`, globals);
}

function measure(name, samples, connection) {
    let time = 0;
    return load(browser, name, {
        AbortSignal, navigator: { connection }, performance: { now: () => time },
        EndpointConfig: { docs: {} },
        makeResult: (_, status, value, detail) => ({ status, value, detail }),
        fetch: async () => {
            const [ms, size] = samples.shift();
            time += ms;
            if (size == null) throw new Error('offline');
            return { ok: true, blob: async () => ({ size }) };
        }
    })({});
}

test('empty, failed and zero-duration downloads are not bandwidth measurements', async () => {
    const unavailable = await measure('testConnectionSpeed', [[80, 0], [100], [0, 5000]]);
    assert.equal(unavailable.status, 'Info');
    assert.doesNotMatch(unavailable.value, /Mbps/);
    const slow = await measure('testConnectionSpeed', [[1000, 100000], [50], [80, 0]]);
    assert.equal(slow.status, 'Warning');
    assert.match(slow.value, /^0\.8 Mbps/);
    assert.equal((await measure('testConnectionSpeed', [], { saveData: true })).status, 'Skipped');
});

test('failed HTTPS probes use their own start time', async () => {
    const result = await measure('testDnsPerformance', [[2000, 0], [50], [20, 0]]);
    assert.equal(result.status, 'Warning');
    assert.match(result.detail, /rdweb\.wvd\.microsoft\.com: 50ms \(Error\)/);
});

test('location is rounded before lookup and caching, and hosts never request device location', async () => {
    for (const cloudPcMode of [false, true]) {
        const requests = [];
        let prompts = 0;
        const locate = load(browser, 'fetchUserLocation', {
            cloudPcMode, AbortSignal, _userLocCache: null,
            fetchGeoIp: async () => ({ lat: 1, lon: 2 }),
            navigator: { geolocation: { getCurrentPosition(resolve) {
                prompts++;
                resolve({ coords: { latitude: 51.52345, longitude: -0.12678, accuracy: 10 } });
            } } },
            fetch: async url => { requests.push(url); return { ok: false }; }
        });
        const location = await locate();
        assert.equal(prompts, cloudPcMode ? 0 : 1);
        assert.equal(requests.length, prompts);
        if (!cloudPcMode) assert.match(requests[0], /lat=51\.52&lon=-0\.13&/);
        assert.deepEqual([location.lat, location.lon], cloudPcMode ? [1, 2] : [51.52, -0.13]);
    }
});

test('only pairs of measured outcomes count as improvements or regressions', () => {
    const summary = {};
    const panel = { classList: { remove() {} }, scrollIntoView() {} };
    const allResults = [];
    const compare = load(app, 'renderComparison', {
        allResults, _importedMachineName: '', routingChanges: () => [],
        bidiIsolateHtml: String, applyAutomaticTextDirection() {},
        document: { getElementById: id => id === 'compare-summary' ? summary : panel }
    });
    const measured = ['Passed', 'Warning', 'Failed'];
    const statuses = [...measured, 'NotRun', 'Skipped', 'Pending', 'Error', 'Info'];
    for (const before of statuses) for (const after of statuses) {
        allResults[0] = { id: 'test', status: after };
        compare([{ id: 'test', status: before }]);
        const a = measured.indexOf(before), b = measured.indexOf(after);
        const expected = a < 0 || b < 0 ? 'Not comparable' :
            a === b ? 'Unchanged' : a > b ? 'Improved' : 'Regressed';
        assert.ok(summary.innerHTML.includes(`1 ${expected}`), `${before} -> ${after}`);
    }
});
