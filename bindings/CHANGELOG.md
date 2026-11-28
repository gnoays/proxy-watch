# Changelog

Notable changes to the Node (`proxy-watch` on npm), Python (`proxy-watch` on PyPI) and C
bindings, newest first. The three are released together under one `bindings-vX.Y.Z` tag
and one version. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the version numbers follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Each binding is built from the `proxy-watch` crate in the same tree, so its version moves
independently of the crate's. An entry names the crate version it is built from; how a
route is answered is the crate's, and `CHANGELOG.md` at the repository root lists those
changes.

## [Unreleased]

### Changed (breaking)

- A bypass list's view (Node `BypassJson`, Python `BypassDict`) no longer carries
  `require_explicit_port`, `ipv4_mapped_as_ipv4` or `strip_trailing_dot`; which store the
  list came from decides them.
- The diagnostics key `fallbacks` is `unreadable`: the stores that failed to read and are
  missing from `sources`. On Windows, a per-user read that answered from the LAN values is
  the source `registry-lan` in `sources`, and `unreadable` does not list it.
  - Node: `snapshot.diagnostics().unreadable`, `snapshot.toJSON().unreadable`.
  - Python: `Diagnostics.unreadable`, `snapshot.to_dict()["unreadable"]`.
  - C: in `pw_describe`'s text.
- The whole-configuration view (Node `snapshot.toJSON()`, Python `snapshot.to_dict()`)
  holds each setting once. `mode` is gone, at the top and in each source. Each source
  carries `settings`, every setting it holds (`auto_detect`, `pac`, `manual`), `effective`,
  the name of the one a client that tries one thing uses (`direct`, `manual`, `pac` or
  `auto-detect`), and `rejected`, the values it dropped outside its bypass list. The
  top-level `effective` is the first source's, or `direct` where there is none. Where a
  script or auto-detect is in effect, `settings.manual` still holds the static proxies the
  store names (Windows, macOS, iOS); on Windows they are what a client that runs no PAC can
  take where `route()` answers `pac` or `wpad`. A setup script that cannot be
  followed is `effective` `pac` with `settings.pac` of kind `unusable`, its `rejected` the
  cause. The C binding is unchanged: `pw_describe`'s text shows each source's settings.

  | Before | Now |
  | --- | --- |
  | `mode.kind` | `effective` (`wpad` is `auto-detect`; `pac` and `pac-inline` are `pac`) |
  | `mode.kind` `manual` with every entry `unusable` (a setup script that cannot be followed) | `effective` `pac`, with `settings.pac` of kind `unusable` |
  | `mode.kind` `manual` holding no proxy (only `disabled` entries, or a macOS or iOS dictionary whose only content is a dropped value that names no scheme) | `effective` `direct`; `route()` answers as before |
  | `mode.proxies`, `mode.bypass` | `sources[0].settings.manual.proxies`, `.bypass` |
  | `mode.url`, `mode.script` | `sources[0].settings.pac.url`, `.script` (`kind` `url` or `inline`) |
  | `mode.rejected` | `sources[0].rejected` |
  | `sources[i].mode` | `sources[i].effective` and `sources[i].settings` |

- In the whole-configuration view, a `use` entry's `scheme` is a string for every entry:
  `http` where the value names no scheme, except in a `socks` slot. It was `null` there.
  The C binding's step kinds and `route()`'s answers do not change.
- The error code `ERR_INVALID_PROXY_URL` is gone: no call raised it. A PAC URL that does
  not parse is a `pac` setting of kind `unusable`, and `route()` fails with
  `ERR_PROXY_ENTRY_UNUSABLE`, whose message reads "the configured proxy auto-config
  setting could not be used". The C constant `PW_ERR_INVALID_PROXY_URL` keeps its number 6
  in the header and no function returns it.
- macOS, iOS, GNOME and KDE: a switched-off scheme or a blank host has no entry in
  `"proxies"`, where it was an entry of kind `disabled`. A SOCKS proxy the store applies to
  every scheme appears under each scheme that has no entry of its own. Routing answers do
  not change.
- Every name the diagnostics and the whole-configuration view give is kebab-case: the
  sources in `sources` and `unreadable` and in each source's `source`, `password_state`
  (Node `passwordState`) and the bypass list's `implicit`.

  | Before | Now |
  | --- | --- |
  | `Env`, `Registry`, `GroupPolicy`, `Portal`, ... | `env`, `registry`, `group-policy`, `portal`, ... |
  | `GSettings`, `WinHttpDefault`, `CfNetworkSystemSettings` | `gsettings`, `winhttp-default`, `cfnetwork-system-settings` |
  | `Present`, `Absent`, `NotRead`, `InKeychain` | `present`, `absent`, `not-read`, `in-keychain` |
  | `Broad`, `WinInet`, `CfNetwork`, `Empty` | `broad`, `wininet`, `cfnetwork`, `empty` |

- `rejected` holds objects, `{kind, source, key, value}`, where it held text: in the
  diagnostics, at the top of the whole-configuration view and in each source, in a bypass
  list, and in an entry or PAC setting of kind `unusable`. `key` is the variable or store
  key (`https_proxy`), `null` (Python `None`) for `proxy-server` and `bypass-list`;
  `value` has its credentials masked. Python's `Diagnostics.rejected` is a list of
  `Rejected`, which compares and hashes by value; `to_dict()` holds plain dicts.

  | Before | Now |
  | --- | --- |
  | `'InvalidProxyEndpoint from EnvironmentVariable("https_proxy"): http://h:-1'` | `{ kind: 'invalid-proxy-endpoint', source: 'environment-variable', key: 'https_proxy', value: 'http://h:-1' }` |

  C: `pw_rejected_text` gives the same fields as text, `"invalid-proxy-endpoint from
  environment-variable https_proxy: http://h:-1"`.
- Python: `ERR_INVALID_ARG_VALUE` raises `InvalidArgValueError`, a subclass of both
  `ProxyWatchError` and `ValueError`. A `poll_interval` that is negative or not finite
  raises it, where it raised a plain `ValueError`; `except ValueError` still catches it.
- Node: `WatchOptions` has no `autoConfig`, and its `precedence` no `'only'`, in the type
  declarations; `watch()` refused both at run time already.
- Node: `Snapshot.routeNative(url)` is removed. Call
  `snapshot.routeAsync(url, { pac: 'native' })`, which answers the same.
- Android: the bypass description (Node `snapshot.toJSON()`, Python `snapshot.to_dict()`)
  gives `implicit` as `"empty"`, where it was `"broad"`, and its `patterns` no longer start
  with `"<-loopback>"`. The destinations it matches are unchanged.

### Added

- `health()` on a watcher: `degraded`, the stores whose change notification could not be
  set up or was lost, so that a change there arrives only by the poll interval;
  `hasLiveNotifications` (Python `has_live_notifications`); and the poll interval as given
  (Node `pollIntervalMs`, Python `poll_interval` in seconds), `null` without one. It
  throws as `current()` does: `ERR_WATCHER_CLOSED` after `close()`, `ERR_PROXY_WATCH`
  after the watch stops on its own.
- `rejected` in the diagnostics lists a value dropped from a setting other than the one in
  effect, and a value no setting can carry: a KDE `ProxyType` KDE does not know, and a Windows
  `AutoConfigURL` beside auto-detect that is not a URL. On Windows with auto-detect on and a
  malformed `ProxyServer`, the list was empty.
- `bypass`: destinations in `no_proxy`'s grammar sent direct before the configuration is
  consulted, so that a caller can add exclusions to the OS settings without replacing
  them. An entry that does not parse is `ERR_INVALID_ARG_VALUE`.
  - Node: `route()` and `routeAsync()` take `bypass`. A `proxy-watch` before this release
    ignores the option.
  - Python: `Snapshot.route(..., bypass=...)`.
  - C: `struct pw_route_options` gains `const char *bypass` at its end. A caller built
    against the earlier header passes that header's `size` and is read without it; any
    `size` other than that one or this header's or larger is `PW_ERR_INVALID_ARGUMENT`.
- `precedence: "only"` reads no OS settings: the configuration is `env`'s alone (the
  process environment when `env` is absent), `osReadable` is `false`, and the answer is the
  same on every machine, for tests and for an application routing by its own settings. A
  `*_proxy` that does not parse fails its scheme with `ERR_PROXY_ENTRY_UNUSABLE`, as it
  does under the other precedences wherever the variables answer. A watch refuses it with
  `ERR_INVALID_ARG_VALUE`.
  - With `"only"` alone and no `env`, a PAC configuration of the caller's: its URL
    (`http:`, `https:` or `file:`) or its body (up to 1 MiB), with the source `caller`.
    Node: `autoConfig: { url }` or `autoConfig: { script }`. Python:
    `auto_config={"url": ...}` or `auto_config={"script": ...}`.
  - Not in the C binding yet.

### Changed

- A `*_proxy` variable that does not parse (`http_proxy=http://proxy.corp:808O`) takes
  precedence as a valid one would under `before-system`, and under `after-system` where
  the OS has no configuration: `route()` for that scheme fails with
  `ERR_PROXY_ENTRY_UNUSABLE`, and the schemes no variable names go direct. With every
  `*_proxy` value malformed, the OS settings answered. A `no_proxy` whose every entry is
  malformed also takes precedence and answers direct.
- Python: with `env` omitted, `read()` and `watch()` read `os.environ` (and `os.environb`
  for the desktop checks), as the docs say, rather than the C library's environment. A
  variable set by C code or by `os.putenv()` alone, which `os.environ` does not show, is
  no longer seen.
- Node: the C library reads `TZ` as the addon loads, on the JavaScript thread. On glibc,
  QuickJS's `Date` then reads no environment on a libuv thread, where a `process.env` write
  raced its first local-time call. A `TZ` set later through `process.env.TZ` still takes
  effect, as Node calls `tzset` then. (CPython calls `tzset` as it starts, so Python had no
  such first read.)
- A finite poll interval past the longest wait the OS's timer takes is that wait (Node
  `pollIntervalMs`, Python `poll_interval`). One too large for a duration, such as
  `1e300`, raised `ERR_INVALID_ARG_VALUE` or `ValueError`, which only a negative or
  non-finite value does now.
- Python: the wheel's `License-Expression` covers the code it bundles,
  `(MIT OR Apache-2.0) AND Unicode-3.0 AND Zlib AND ISC AND CC0-1.0`, where it named only
  the bindings' own `MIT OR Apache-2.0`. `THIRD-PARTY-LICENSES.txt` in the wheel lists
  which crate carries which.

### Fixed

- Python, free-threaded build: `read()` or `watch()` while another thread writes
  `os.environ` no longer crashes the process. The copy of the C library's `environ` read
  an array that `putenv` replaced under it (a segmentation fault within seconds on glibc
  2.39).
- Node: a `policy.timeoutMs` or `utcOffsetSeconds` past 32 bits throws
  `ERR_INVALID_ARG_VALUE`, and the message names the value given. They were read modulo
  2^32, so `timeoutMs: 2 ** 32 + 1000` ran with a 1000 ms budget and `-1` was refused as
  4294967295 ms.
- C: a rejected value holding a NUL byte reads with the NUL written as `\0`. The whole
  read failed with `PW_ERR_EMBEDDED_NUL`.
- A watch that stops on its own answers `current()` with `ERR_PROXY_WATCH`
  (`PW_ERR_PROXY_WATCH`) inside its last `on_change` too, and calls that last `on_change`
  when it stops while starting.

## [0.2.1] - 2026-10-13

Built from crate 0.3.1, which changes some routing answers (a PAC result split at ASCII
whitespace only and kept to its first 64 steps, Android's duplicate steps kept once, and
macOS's PAC engine answering an HTTP proxy for an `https:` URL) and escapes a `%` in a step's user name or password as `%25`.

### Changed

- Node: `read()`, `readSync()`, `watch()` and `watchSync()` without `env` read `*_proxy`
  from the calling thread's `process.env`, not the process environment. On the main
  thread under Node the two hold the same; a worker thread's own copy is read now, and
  under Bun, whose `process.env` writes do not reach the process environment, so is a
  variable set at run time. A `process.env` that is missing or not an object of strings
  now throws `ERR_PROXY_WATCH`.

### Fixed

- Python: `repr()` of a `Route` masks a password in its `pac_url` as `***`, as it does a
  step's.
- Node: `Watcher.close()` removes the watch's cleanup hook and frees what it held. Each
  watch opened and closed kept about 500 bytes until its thread's environment ended, so
  a process that opens and closes watches in a loop grew without bound.

## [0.2.0] - 2026-10-09

Built from crate 0.3.0, which changes some routing answers (macOS with an empty bypass
list, KDE's `ReversedException`, link-local destinations under `no_proxy`).

### Added

- Node `Snapshot.toJSON()` and Python `Snapshot.to_dict()`: the whole configuration as
  plain data, with the mode in effect, each source's mode, the fallbacks, the masked
  rejected values and whether the OS settings were readable. A manual mode carries each
  scheme's proxy, its user name and password, why a password is missing, and the bypass
  rules. Not in the C binding yet.
- Python: `Route` and `Diagnostics` compare and hash by value, `PacPolicy` compares by
  value, and every class has a `repr()`; `Route`'s masks a step's password.
- Node: `Snapshot` and `Watcher` have `toString()` and a `util.inspect` form.
- ARMv7 Linux with glibc: the npm package `proxy-watch-linux-arm-gnueabihf` and a
  `manylinux2014_armv7l` wheel, with QuickJS. The C archive is not built for it.
- A CPython 3.14t (free-threaded) wheel beside the abi3 one on every platform.

### Changed

- Python: the type stub's explanations are docstrings, so editors show them, and the stub
  declares `PacPolicy` unhashable, as it is at run time.

## [0.1.1]

Built from crate 0.2.0. The first version on npm; npm and PyPI carry the same version from
here on.

## [0.1.0]

The first version. Reached PyPI only: the npm publish stopped before it published.
