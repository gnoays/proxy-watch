# proxy-watch

The operating system's proxy settings for Node.js, layered with `http_proxy`,
`https_proxy`, `all_proxy` and `no_proxy`, and the route each URL takes under them.
Windows, macOS and Linux (GNOME, KDE) settings are read directly, not through a
helper command.

```sh
npm install proxy-watch
```

```js
const { readSync } = require('proxy-watch');

const snapshot = readSync(); // or `await read()`, which reads the OS on a libuv worker
const route = snapshot.route('https://example.com/');
if (route.kind === 'steps') {
  console.log(route.steps); // ['direct'] or proxy URLs, credentials included
} else {
  console.log(route.kind);  // 'pac', 'pac-inline' or 'wpad': the caller runs the script
}
```

`snapshot.toJSON()` gives the whole configuration as plain objects: every source's
settings with each proxy's host, port and credentials and the bypass rules, and which
setting is in effect (`effective`). Where a script or auto-detect is in effect,
`sources[].settings.manual` still holds the static proxies the store names (Windows, macOS,
iOS); on Windows they are what a client that runs no PAC can fall back to.

## PAC

`route(url, { pac })` and `routeAsync(url, { pac })` choose who runs a PAC configuration:

| `pac` | Engine |
|---|---|
| `'none'` (default) | No engine: the route names the PAC URL, script or WPAD |
| `'native'` | The OS's engine (WinHTTP, CFNetwork), with real DNS |
| `'quickjs'` | QuickJS in this process, under `policy` |
| `'auto'` | The OS's engine where it has one for the setting in effect, else QuickJS |

`script` runs a PAC body you fetched yourself, and `wpad: true` lets the OS discover one
(Windows, macOS). `route.engine` says which engine answered. QuickJS's default policy
answers as if off every network (`myIpAddress()` is `127.0.0.1` and `dnsResolve` answers
`null`), so a script that picks a proxy by network needs a `policy` that says where the
machine is. `routeAsync` runs on a libuv worker, so a download or a slow script does not
block the event loop.

`bypass: 'localhost,127.0.0.1,.corp.example'` sends those destinations direct on top of the
settings, in `no_proxy`'s grammar, before any PAC script runs. GNOME and KDE settings do
not exclude loopback, so an application that talks to a local server lists it here.

## Settings of your own

`precedence: 'only'` reads no OS settings, so a test answers the same on every machine and
an application can route by its own configuration:

```js
const manual = readSync({
  precedence: 'only',
  env: { https_proxy: 'http://proxy.corp.example:8080', no_proxy: '<local>,.corp.example' },
});
const pac = readSync({ precedence: 'only', autoConfig: { script: 'function FindProxyForURL(u, h) { … }' } });
pac.route('https://example.com/', { pac: 'quickjs' });
```

`env` takes the same variables as the environment: `http_proxy`, `https_proxy`,
`ftp_proxy`, `all_proxy` (`socks5h://…` for SOCKS) and `no_proxy`, where `<local>` sends a
name without a dot direct and `<-loopback>` stops sending loopback direct. `autoConfig`
takes a PAC script's `url` (`http:`, `https:` or `file:`) or the `script` itself. QuickJS
runs either the same way everywhere; the OS's engine runs a URL on Windows and macOS and a
script on macOS only.

## Watching

```js
const { watchSync } = require('proxy-watch');

const watcher = watchSync((err, snapshot) => {
  if (err) console.error(err.code);
  else console.log(snapshot.route('https://example.com/').kind);
});
// later
watcher.close();
```

The watch does not keep the process alive.

## Platforms

Prebuilt for Linux x64 and arm64 (glibc 2.17 and later, and musl), Linux arm (ARMv7,
glibc 2.17 and later), macOS x64 and arm64, and Windows x64 and arm64. The loader picks the
package that matches the machine.

## License

MIT OR Apache-2.0. Each platform package carries `THIRD-PARTY-LICENSES.txt` for the Rust
crates, the C sources and the Rust standard library linked into it.
