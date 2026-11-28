import { test } from 'node:test';
import assert from 'node:assert/strict';
import { pbkdf2 } from 'node:crypto';
import { once } from 'node:events';
import { createRequire } from 'node:module';
import { inspect } from 'node:util';

const { read, readSync, watchSync } = createRequire(import.meta.url)('../proxy-watch.node');

const env = {
  https_proxy: 'http://user:pass@proxy.example:3128',
  no_proxy: 'internal.example',
};

test('bypass sends what it lists direct and refuses an entry that does not parse', () => {
  const snapshot = readSync({ env: { https_proxy: 'http://proxy.example:3128' }, precedence: 'before-system' });
  const steps = (url, bypass) => snapshot.route(url, { bypass }).steps;
  assert.deepEqual(steps('https://api.corp.example/', '.corp.example'), ['direct']);
  assert.deepEqual(steps('https://10.1.2.3/', '10.0.0.0/8'), ['direct']);
  assert.deepEqual(steps('https://a.example/', '.corp.example'), ['http://proxy.example:3128/']);
  assert.throws(() => snapshot.route('https://a.example/', { bypass: '[::1' }), { code: 'ERR_INVALID_ARG_VALUE' });
});

test("precedence 'only' answers from env alone, with no OS source", async () => {
  const env = { https_proxy: 'http://p.example:3128', no_proxy: '<local>,.corp.example' };
  for (const snapshot of [readSync({ env, precedence: 'only' }), await read({ env, precedence: 'only' })]) {
    const steps = (url) => snapshot.route(url).steps;
    assert.deepEqual(steps('https://a.example/'), ['http://p.example:3128/']);
    for (const url of ['https://intranet/', 'https://x.corp.example/', 'https://localhost/']) {
      assert.deepEqual(steps(url), ['direct'], url);
    }
    assert.deepEqual(steps('http://a.example/'), ['direct']);
    assert.deepEqual(snapshot.diagnostics(), { osReadable: false, sources: ['env'], unreadable: [], rejected: [] });
  }
  assert.deepEqual(readSync({ env: {}, precedence: 'only' }).route('https://a.example/').steps, ['direct']);
  assert.throws(
    () => readSync({ env: { https_proxy: 'http://[bad' }, precedence: 'only' }).route('https://a.example/'),
    { code: 'ERR_PROXY_ENTRY_UNUSABLE' },
  );
});

test("autoConfig under 'only' is the caller's PAC configuration", () => {
  const script = 'function FindProxyForURL(url, host) { return "PROXY pac.example:8080"; }';
  const inline = readSync({ precedence: 'only', autoConfig: { script } });
  assert.deepEqual({ ...inline.route('https://a.example/') }, { kind: 'pac-inline', engine: 'none', script });
  assert.deepEqual(inline.diagnostics().sources, ['caller']);
  assert.equal(inline.diagnostics().osReadable, false);
  const fromUrl = readSync({ precedence: 'only', autoConfig: { url: 'http://wpad.example/proxy.pac' } });
  assert.deepEqual(
    { ...fromUrl.route('https://a.example/') },
    { kind: 'pac', engine: 'none', pacUrl: 'http://wpad.example/proxy.pac' },
  );
});

test('autoConfig is refused outside only, beside env, and when malformed', () => {
  const script = 'function FindProxyForURL() { return "DIRECT"; }';
  const refused = [
    [{ autoConfig: { script } }, 'ERR_INVALID_ARG_VALUE'],
    [{ precedence: 'ignore', autoConfig: { script } }, 'ERR_INVALID_ARG_VALUE'],
    [{ precedence: 'only', env: {}, autoConfig: { script } }, 'ERR_INVALID_ARG_VALUE'],
    [{ precedence: 'only', autoConfig: {} }, 'ERR_INVALID_ARG_VALUE'],
    [{ precedence: 'only', autoConfig: { script, url: 'http://w.example/p' } }, 'ERR_INVALID_ARG_VALUE'],
    [{ precedence: 'only', autoConfig: { url: 'not a url' } }, 'ERR_INVALID_URL'],
    [{ precedence: 'only', autoConfig: { url: 'ftp://w.example/p' } }, 'ERR_INVALID_ARG_VALUE'],
    [{ precedence: 'only', autoConfig: { script: ' '.repeat(2 ** 20 + 1) } }, 'ERR_INVALID_ARG_VALUE'],
  ];
  for (const [options, code] of refused) {
    assert.throws(() => readSync(options), { code }, JSON.stringify(options).slice(0, 120));
    assert.throws(() => read(options), { code }, JSON.stringify(options).slice(0, 120));
  }
});

test('an env that is not a plain object is refused', () => {
  for (const env of ['https_proxy=http://p.example:1', 5, ['https_proxy'], true]) {
    assert.throws(() => readSync({ env }), { code: 'ObjectExpected' }, JSON.stringify(env));
    assert.throws(() => watchSync(() => {}, { env }), { code: 'ObjectExpected' }, JSON.stringify(env));
  }
  for (const env of [new Map([['https_proxy', 'http://p.example:1']]), new Date()]) {
    assert.throws(() => readSync({ env }), { code: 'ObjectExpected' }, String(env));
  }
});

test('an env reads the variables it inherits', () => {
  const env = Object.create({ https_proxy: 'http://p.example:1' });
  const snapshot = readSync({ env, precedence: 'before-system' });
  assert.deepEqual(snapshot.route('https://a.example/').steps, ['http://p.example:1/']);
});

test('a CGI environment holding http_proxy is refused, as the core refuses it', () => {
  const env = { REQUEST_METHOD: 'GET', http_proxy: 'http://attacker.example:1' };
  assert.throws(() => readSync({ env }), { code: 'ERR_CGI_HTTP_PROXY' });
  assert.throws(() => watchSync(() => {}, { env }), { code: 'ERR_CGI_HTTP_PROXY' });
});

test('process.env itself and an undefined value are accepted; a non-string value is refused', () => {
  assert.doesNotThrow(() => readSync({ env: process.env }));
  assert.deepEqual(
    readSync({ env: { https_proxy: 'http://p.example:1', http_proxy: undefined } })
      .route('https://a.example/').steps,
    ['http://p.example:1/'],
  );
  for (const value of [null, 5]) {
    assert.throws(() => readSync({ env: { https_proxy: value } }), { code: 'StringExpected' }, String(value));
  }
});

test('diagnostics list a dropped value without its password', () => {
  const snapshot = readSync({ env: { https_proxy: 'http://user:hunter2@proxy.example:99999' } });
  const { rejected } = snapshot.diagnostics();
  assert.equal(rejected.length, 1, JSON.stringify(rejected));
  const { value, ...named } = rejected[0];
  assert.deepEqual(named, { kind: 'invalid-proxy-endpoint', source: 'environment-variable', key: 'https_proxy' });
  assert.match(value, /proxy\.example:99999/);
  assert.doesNotMatch(value, /hunter2/);
  assert.deepEqual(snapshot.toJSON().rejected, rejected);
  assert.deepEqual(readSync({ env }).diagnostics().rejected, []);
});

test('a snapshot inspects as its configuration with the password masked', () => {
  const shown = inspect(readSync({ env }));
  assert.match(shown, /^Snapshot \{ osReadable: \w+, config: ProxyConfig/);
  assert.match(shown, /proxy\.example/);
  assert.doesNotMatch(shown, /\bpass\b/);
});

test('toJSON holds the configuration with its password', () => {
  const snapshot = readSync({ env });
  const { effective, sources, osReadable } = snapshot.toJSON();
  assert.equal(typeof osReadable, 'boolean');
  assert.equal(effective, 'manual');
  assert.equal(sources[0].effective, 'manual');
  const { manual } = sources[0].settings;
  assert.deepEqual(manual.proxies.https, {
    kind: 'use',
    scheme: 'http',
    host: 'proxy.example',
    port: 3128,
    username: 'user',
    password: 'pass',
    passwordState: 'present',
  });
  assert.deepEqual(manual.bypass.patterns, ['internal.example']);
  assert.deepEqual(JSON.parse(JSON.stringify(snapshot)), snapshot.toJSON());
});

test('the environment outranks the OS by default', async () => {
  const snapshot = await read({ env });
  assert.deepEqual(
    { ...snapshot.route('https://a.example/') },
    { kind: 'steps', steps: ['http://user:pass@proxy.example:3128/'], engine: 'none' },
  );
  assert.deepEqual(snapshot.route('https://internal.example/').steps, ['direct']);
  assert.equal(snapshot.diagnostics().sources[0], 'env');
  assert.deepEqual(
    { ...readSync({ env }).route('https://a.example/') },
    { ...snapshot.route('https://a.example/') },
  );
});

function saturate() {
  const size = Number(process.env.UV_THREADPOOL_SIZE) || 4;
  return Promise.all(
    Array.from(
      { length: size },
      () => new Promise((resolve) => pbkdf2('x', 'y', 100_000, 32, 'sha256', resolve)),
    ),
  );
}

test('read() takes process.env when called', async () => {
  const saved = process.env.https_proxy;
  try {
    const busy = saturate();
    process.env.https_proxy = 'http://at-call.example:3128';
    const pending = read();
    process.env.https_proxy = 'http://after-call.example:3128';
    assert.deepEqual((await pending).route('https://a.example/').steps, [
      'http://at-call.example:3128/',
    ]);
    await busy;
  } finally {
    if (saved === undefined) delete process.env.https_proxy;
    else process.env.https_proxy = saved;
  }
});

test("a worker thread's own process.env is read when env is left out", async () => {
  const { Worker } = await import('node:worker_threads');
  const addon = createRequire(import.meta.url).resolve('../proxy-watch.node');
  const script = `
    const { parentPort, workerData } = require('node:worker_threads');
    const { read, readSync, watchSync } = require(workerData);
    process.env.https_proxy = 'http://in-worker.example:3128';
    const steps = (snapshot) => snapshot.route('https://a.example/').steps;
    const watcher = watchSync(() => {}, { precedence: 'before-system' });
    const watched = steps(watcher.current());
    watcher.close();
    read().then((snapshot) => parentPort.postMessage([steps(readSync()), steps(snapshot), watched]));
  `;
  const worker = new Worker(script, { eval: true, workerData: addon });
  const [message] = await once(worker, 'message');
  await worker.terminate();
  assert.deepEqual(message, Array(3).fill(['http://in-worker.example:3128/']));
});

test('a process.env that cannot be read is named in the error', async () => {
  const { Worker } = await import('node:worker_threads');
  const addon = createRequire(import.meta.url).resolve('../proxy-watch.node');
  const script = `
    const { parentPort, workerData } = require('node:worker_threads');
    const { readSync } = require(workerData);
    process.env = new Map();
    try { readSync(); parentPort.postMessage(null); }
    catch (error) { parentPort.postMessage([error.code, error.message]); }
  `;
  const worker = new Worker(script, { eval: true, workerData: addon });
  const [message] = await once(worker, 'message');
  await worker.terminate();
  assert.equal(message[0], 'ERR_PROXY_WATCH');
  assert.match(message[1], /process.env/);
});

test('failures carry a code', async () => {
  const snapshot = readSync({ env });
  assert.throws(() => snapshot.route('not a url'), { code: 'ERR_INVALID_URL' });
  assert.throws(() => read({ precedence: 'sideways' }), { code: 'ERR_INVALID_ARG_VALUE' });
  assert.throws(() => readSync({ precedence: 'sideways' }), { code: 'ERR_INVALID_ARG_VALUE' });
});

test('a pac option leaves a route with no PAC to run as it was', () => {
  const snapshot = readSync({ env });
  for (const pac of ['native', 'quickjs', 'auto']) {
    assert.deepEqual(
      { ...snapshot.route('https://a.example/', { pac }) },
      { kind: 'steps', steps: ['http://user:pass@proxy.example:3128/'], engine: 'none' },
      pac,
    );
  }
});

test('pac options with nothing to run them, or out of range, are refused', () => {
  const snapshot = readSync({ env });
  for (const options of [
    { pac: 'v8' },
    { script: 'function FindProxyForURL(u, h) { return "DIRECT"; }' },
    { wpad: true },
    { pac: 'quickjs', wpad: true },
    { pac: 'quickjs', script: ' '.repeat((1 << 20) + 1) },
    { pac: 'quickjs', policy: { timeoutMs: 0 } },
    { pac: 'quickjs', policy: { timeoutMs: 60_001 } },
    { pac: 'quickjs', policy: { myIpAddress: 'corp.example' } },
    { pac: 'quickjs', policy: { utcOffsetSeconds: 86_400 } },
    { pac: 'quickjs', policy: { timeoutMs: 2 ** 32 + 1000 } },
    { pac: 'quickjs', policy: { timeoutMs: -1 } },
    { pac: 'quickjs', policy: { timeoutMs: Infinity } },
    { pac: 'quickjs', policy: { timeoutMs: NaN } },
    { pac: 'quickjs', policy: { utcOffsetSeconds: 2 ** 32 + 3600 } },
    { pac: 'quickjs', policy: { utcOffsetSeconds: -(2 ** 32) + 3600 } },
  ]) {
    const name = JSON.stringify(options).slice(0, 80);
    assert.throws(() => snapshot.route('https://a.example/', options), { code: 'ERR_INVALID_ARG_VALUE' }, name);
    assert.throws(() => snapshot.routeAsync('https://a.example/', options), { code: 'ERR_INVALID_ARG_VALUE' }, name);
  }
});

test('an out-of-range policy value is named as given', () => {
  const snapshot = readSync({ env });
  const refused = (policy, shown) =>
    assert.throws(
      () => snapshot.route('https://a.example/', { pac: 'quickjs', policy }),
      (error) => error.code === 'ERR_INVALID_ARG_VALUE' && error.message.includes(` ${shown} `),
      shown,
    );
  refused({ timeoutMs: -1 }, '-1');
  refused({ timeoutMs: 0.5 }, '0.5');
  refused({ timeoutMs: 1e300 }, '1e300');
  refused({ utcOffsetSeconds: 2 ** 32 + 3600 }, '4294970896');
  refused({ utcOffsetSeconds: -86_400.5 }, '-86400.5');
});

test('a policy value at each bound is taken', () => {
  const snapshot = readSync({ env });
  for (const policy of [{ timeoutMs: 60_000 }, { timeoutMs: 60_000.9 }, { utcOffsetSeconds: 86_399.9 }, { utcOffsetSeconds: -86_399.9 }]) {
    assert.doesNotThrow(() => snapshot.route('https://a.example/', { pac: 'quickjs', policy }), JSON.stringify(policy));
  }
});

test('routeAsync answers as route does, with the same codes', async () => {
  const snapshot = readSync({ env });
  const expected = { kind: 'steps', steps: ['http://user:pass@proxy.example:3128/'], engine: 'none' };
  assert.deepEqual({ ...(await snapshot.routeAsync('https://a.example/', { pac: 'native' })) }, expected);
  assert.deepEqual({ ...(await snapshot.routeAsync('https://a.example/', { pac: 'auto' })) }, expected);
  assert.deepEqual({ ...(await snapshot.routeAsync('https://a.example/')) }, expected);
  await assert.rejects(snapshot.routeAsync('not a url'), { code: 'ERR_INVALID_URL' });
});

test('ignoring the environment answers from the OS alone', async () => {
  const snapshot = await read({ env, precedence: 'ignore' });
  assert.ok(!snapshot.diagnostics().sources.includes('env'));
});
