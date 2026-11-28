# proxy-watch

Read and watch the operating system's proxy settings on Windows, macOS and Linux (GNOME,
KDE), layered with `http_proxy`, `https_proxy`, `all_proxy` and `no_proxy`, and resolve
which route a URL takes under them (including PAC).

```sh
npm install proxy-watch
```

## Usage

### Read once

```js
const { readSync } = require('proxy-watch');

const snapshot = readSync(); // or `await read()`, which reads on a libuv worker
const route = snapshot.route('https://example.com/');
if (route.kind === 'steps') {
  console.log(route.steps); // ['direct'] or proxy URLs, credentials included
} else {
  console.log(route.kind);  // 'pac', 'pac-inline' or 'wpad': a PAC script decides
}
```

`snapshot.toJSON()` gives the whole configuration as plain objects.

### Watch changes

```js
const { watchSync } = require('proxy-watch');

const watcher = watchSync((err, snapshot) => {
  if (err) console.error(err.code);
  else console.log(snapshot.route('https://example.com/').kind);
});
watcher.close();
```

The watch does not keep the process alive.

### PAC

```js
const route = await snapshot.routeAsync('https://example.com/', { pac: 'auto' });
```

`pac: 'native'` runs the OS's engine (WinHTTP, CFNetwork), `'quickjs'` runs QuickJS in this
process, and `'auto'` takes the OS's where it has one. QuickJS answers as if off every
network until `policy` says where the machine is (`myIpAddress`, `resolveDns`).

### Settings of your own

```js
const snapshot = readSync({
  precedence: 'only', // no OS settings: the same answer on every machine
  env: { https_proxy: 'http://proxy.corp.example:8080', no_proxy: '.corp.example' },
});
snapshot.route('http://localhost:3000/', { bypass: 'localhost,127.0.0.1' });
```

`bypass` sends destinations direct on top of any configuration; GNOME and KDE settings do
not exclude loopback.

## Platforms

Linux x64 and arm64 (glibc 2.17+ and musl) and arm (ARMv7, glibc 2.17+), macOS x64 and
arm64, and Windows x64 and arm64.

## License

MIT OR Apache-2.0. Each platform package carries `THIRD-PARTY-LICENSES.txt` for the code
linked into it.
