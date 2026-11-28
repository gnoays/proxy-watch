# proxy-watch

The operating system's proxy settings for Python, layered with `http_proxy`,
`https_proxy`, `all_proxy` and `no_proxy`, and the route each URL takes under them.
Windows, macOS and Linux (GNOME, KDE) settings are read directly, not through a
helper command.

```sh
pip install proxy-watch
```

```python
import proxy_watch

snapshot = proxy_watch.read()
route = snapshot.route("https://example.com/")
if route.kind == "steps":
    print(route.steps)  # ["direct"] or proxy URLs, credentials included
else:
    print(route.kind)   # "pac", "pac-inline" or "wpad": the caller runs the script
```

`snapshot.to_dict()` gives the whole configuration as dicts and lists: every source's
settings with each proxy's host, port and credentials and the bypass rules, and which
setting is in effect (`effective`). Where a script or auto-detect is in effect,
`sources[i]["settings"]["manual"]` still holds the static proxies the store names (Windows,
macOS, iOS); on Windows they are what a client that runs no PAC can fall back to.

## PAC

`route(url, pac=...)` chooses who runs a PAC configuration:

| `pac` | Engine |
|---|---|
| `"none"` (default) | No engine: the route names the PAC URL, script or WPAD |
| `"native"` | The OS's engine (WinHTTP, CFNetwork), with real DNS |
| `"quickjs"` | QuickJS in this process, under a `PacPolicy` |
| `"auto"` | The OS's engine where it has one for the setting in effect, else QuickJS |

`script=` runs a PAC body you fetched yourself in place of the configuration's PAC; under a
configuration that is not PAC or WPAD it is not run (a script of your program's own goes in
`auto_config` with `precedence="only"`). `wpad=True` lets the OS discover one
(Windows, macOS). `route.engine` says which engine answered. QuickJS's default policy
answers as if off every network (`myIpAddress()` is `127.0.0.1` and `dnsResolve` answers
`None`), so a script that picks a proxy by network needs a `PacPolicy` that says where the
machine is.

`bypass="localhost,127.0.0.1,.corp.example"` sends those destinations direct on top of the
settings, in `no_proxy`'s grammar, before any PAC script runs. GNOME and KDE settings do
not exclude loopback, so an application that talks to a local server lists it here.

## Settings of your own

`precedence="only"` reads no OS settings, so a test answers the same on every machine and
an application can route by its own configuration:

```python
manual = proxy_watch.read(
    precedence="only",
    env={"https_proxy": "http://proxy.corp.example:8080", "no_proxy": "<local>,.corp.example"},
)
pac = proxy_watch.read(precedence="only", auto_config={"script": "function FindProxyForURL(u, h) { … }"})
pac.route("https://example.com/", pac="quickjs")
```

`env` takes the same variables as the environment: `http_proxy`, `https_proxy`,
`ftp_proxy`, `all_proxy` (`socks5h://…` for SOCKS) and `no_proxy`, where `<local>` sends a
name without a dot direct and `<-loopback>` stops sending loopback direct. `auto_config`
takes a PAC script's `url` (`http:`, `https:` or `file:`) or the `script` itself. QuickJS
runs either the same way everywhere; the OS's engine runs a URL on Windows and macOS and a
script on macOS only.

## Watching

```python
def on_change(err, snapshot):
    if err:
        print(err)
    else:
        print(snapshot.route("https://example.com/").kind)

with proxy_watch.watch(on_change) as watcher:
    ...
```

`on_change` runs on the watch's own thread after each change.

On GNOME, do not let `multiprocessing` fork a process that has called `read()` or
`watch()`: a child forked in the moment after a read can wait for good on a GLib lock. Use
the `spawn` or `forkserver` start method, which is the default from Python 3.14.

## Wheels

One `abi3` wheel per platform serves CPython 3.10 and later: Linux x86-64 and AArch64
(manylinux2014 and musllinux 1.2), Linux ARMv7 (manylinux2014), macOS x86-64 and arm64,
Windows x86-64 and ARM64. QuickJS is built into each of them.

The free-threaded build has no stable ABI before 3.15, so CPython 3.14t takes a wheel of its
own on each of those platforms. The module runs without the GIL: importing it leaves
`sys._is_gil_enabled()` false. 3.13t is not supported.

With `env` omitted, `read()` and `watch()` copy `os.environ`, unless `precedence="ignore"`.
Outside Windows they also copy `os.environb`, `env` or not, for the Linux desktop checks. They
never read the C library's `environ`, so a thread writing `os.environ` meanwhile
does not race them, the free-threaded build included. A variable set by C code or by
`os.putenv()` alone, which `os.environ` does not show, is not seen. Code outside this package
still reads the C library's environment: GLib, which on a GNOME read looks up its own
variables the first time and `CHARSET` each time, and the C library's local time behind
QuickJS's `Date`, which on glibc reads `TZ` as the interpreter starts and then only at
`time.tzset()` (call it after changing `TZ`).

## Types

The type aliases (`SourceName`, `PasswordState` and the others) and the `TypedDict`s exist
only in the stub. Import them under `if TYPE_CHECKING:`.

## License

MIT OR Apache-2.0. Each wheel carries `THIRD-PARTY-LICENSES.txt` for the Rust crates, the C
sources and the Rust standard library linked into it.
