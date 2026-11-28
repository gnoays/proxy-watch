export interface ReadOptions {
  /** The variables to read `*_proxy` from; the calling thread's `process.env` when absent,
   * which on a worker thread is its own copy, and under Bun holds writes that the process
   * environment does not. Anything `Object.prototype.toString` does not tag
   * `[object Object]` (a `Map` included) throws
   * `ObjectExpected`. Enumerable string keys are read, inherited ones included; an
   * `undefined` value is skipped and any other non-string value throws. A `process.env`
   * replaced by something unreadable throws `ERR_PROXY_WATCH`, or what its own getter or
   * Proxy trap throws. */
  env?: Record<string, string | undefined>;
  /** `before-system` (the default) lets any `*_proxy` or `no_proxy` outrank the OS,
   * `after-system` uses them only where the OS has no configuration, `ignore` skips them.
   * `only` reads no OS settings: the configuration is `env`'s alone (`process.env` when
   * absent), or `autoConfig`'s, `osReadable` is `false`, and the result is the same on every
   * machine. A `*_proxy` that does not parse is in `rejected`, and its scheme throws
   * `ERR_PROXY_ENTRY_UNUSABLE` rather than going direct. `watch()` refuses it with
   * `ERR_INVALID_ARG_VALUE`: there is nothing to watch. */
  precedence?: 'before-system' | 'after-system' | 'ignore' | 'only';
  /** With `precedence: 'only'` alone, and not beside `env`: a PAC configuration, the
   * script's URL (`http:`, `https:` or `file:`) or the script itself (up to 1 MiB), exactly
   * one of the two. Its source is `caller`. `route()` answers it as it answers a PAC the OS
   * holds: `pac: 'quickjs'` runs a script, `pac: 'native'` runs a URL on Windows, macOS and
   * iOS and a script on macOS and iOS, and `pac: 'none'` hands it back. Anything else
   * throws `ERR_INVALID_ARG_VALUE`, or `ERR_INVALID_URL` for a URL that does not parse. */
  autoConfig?: { url: string; script?: never } | { script: string; url?: never };
}

/** Two engines can answer one script differently. */
export type Engine = 'none' | 'native' | 'quickjs';

/** Where a request goes. A step is `"direct"` or a proxy URL, credentials included. A
 * `pac`, `pac-inline` or `wpad` route is the caller's to run; its `engine` is `'none'`. */
export type Route =
  | { kind: 'steps'; engine: Engine; steps: string[] }
  | { kind: 'pac'; engine: 'none'; pacUrl: string }
  | { kind: 'pac-inline'; engine: 'none'; script: string }
  | { kind: 'wpad'; engine: 'none' };

export type SourceName =
  | 'registry'
  | 'registry-lan'
  | 'group-policy'
  | 'winhttp-default'
  | 'system-configuration-setup'
  | 'system-configuration-state'
  | 'cfnetwork-system-settings'
  | 'gsettings'
  | 'kioslaverc'
  | 'kioslaverc-env'
  | 'portal'
  | 'connectivity-manager'
  | 'env'
  | 'caller';

/** A store whose change notification a watcher could not set up or lost. */
export type StoreName =
  | 'registry'
  | 'group-policy'
  | 'winhttp-default'
  | 'system-configuration'
  | 'gsettings'
  | 'kioslaverc'
  | 'connectivity-manager';

/** One value a store held that a snapshot dropped. */
export interface Rejected {
  kind:
    | 'invalid-proxy-endpoint'
    | 'invalid-bypass-pattern'
    | 'unknown-proxy-scheme'
    | 'unsupported-mapping';
  /** What the value was read as. */
  source:
    | 'proxy-server'
    | 'bypass-list'
    | 'environment-variable'
    | 'kioslaverc'
    | 'gsettings'
    | 'system-configuration'
    | 'proxy-info'
    | 'internet-settings';
  /** The variable or key, such as `https_proxy`; `null` for `proxy-server` and
   * `bypass-list`. */
  key: string | null;
  value: string;
}

export interface Diagnostics {
  /** `false` where the OS has no proxy settings to read, such as a Linux server. */
  osReadable: boolean;
  sources: SourceName[];
  unreadable: SourceName[];
  /** Values the stores held but the snapshot dropped (settings that silently stopped
   * applying): from every source, from the settings beside the one in effect,
   * and values no setting can carry, such as a KDE `ProxyType` KDE does not know. */
  rejected: Rejected[];
}

/** What QuickJS runs a script under; each field left out keeps its default. The defaults
 * answer a script that asks where it runs as if off every network (`myIpAddress()` is
 * `127.0.0.1`, `dnsResolve` answers `null`, local time is UTC), so a script that chooses a
 * proxy by network goes direct unless these say where the machine is. A field out of range
 * throws `ERR_INVALID_ARG_VALUE`. The OS's engine runs with the machine's own values and
 * takes none of these. */
export interface PacPolicy {
  /** What `myIpAddress()` returns; an IPv4 or IPv6 address. */
  myIpAddress?: string;
  /** Whether `dnsResolve`, `isResolvable` and `isInNet` query DNS. Default `false`. */
  resolveDns?: boolean;
  /** Whether DNS answers in internal space (RFC 1918, loopback, …) reach the script.
   * Default `false`. */
  allowInternalAddresses?: boolean;
  /** Seconds east of UTC that the date and time functions take as local, within a day.
   * Default `0`. */
  utcOffsetSeconds?: number;
  /** The budget for one evaluation, 1 to 60000. Default 5000. */
  timeoutMs?: number;
}

export interface RouteOptions {
  /** Who runs a PAC configuration. `'none'` (the default): nobody, and the route is `pac`,
   * `pac-inline` or `wpad`. `'native'`: the OS's engine (WinHTTP, CFNetwork, Android's PAC
   * service), with real DNS; it downloads a PAC URL, runs a body only on macOS and iOS,
   * and runs WPAD only with `wpad` on Windows, macOS and iOS. `'quickjs'`: QuickJS in this
   * process under `policy`, for a body (the configuration's own or `script`); built for
   * x64 and arm64 Windows, Linux and macOS and for arm (ARMv7) Linux with glibc,
   * `ERR_PAC_ENGINE_UNAVAILABLE` elsewhere.
   * `'auto'`: the OS's engine where it has one for the setting in effect, else QuickJS, else
   * the caller's route; chosen before anything runs, so an engine's failure is thrown, not
   * retried on the other. A PAC setting no chosen engine runs stays the caller's route. A
   * URL with no host (`mailto:`, `file:`, `data:`) is `['direct']` under every choice. */
  pac?: 'none' | 'native' | 'quickjs' | 'auto';
  /** A PAC body the caller fetched (for a PAC URL, or after its own WPAD discovery) run in
   * place of the configuration's. Up to 1 MiB. Under a configuration that is not PAC or
   * WPAD it is not run, and the configuration answers; a script of the program's own goes
   * in `autoConfig` instead. A `script` that no engine here can run throws
   * `ERR_PAC_ENGINE_UNAVAILABLE`. `'native'` does not hand it to QuickJS. With `pac: 'none'`
   * it throws `ERR_INVALID_ARG_VALUE` whatever the configuration. */
  script?: string;
  /** Let the OS discover a script by WPAD (Windows, macOS, iOS). Off by default; with
   * `'none'` or `'quickjs'` it throws `ERR_INVALID_ARG_VALUE`. Discovery answers whatever
   * the network offers, and WinHTTP remembers a miss for the life of the process, answering
   * direct until it restarts. */
  wpad?: boolean;
  policy?: PacPolicy;
  /** Destinations sent direct whatever the configuration says, checked before it, so a
   * bypassed destination runs no PAC script: `no_proxy`'s grammar and matching
   * (`.corp.example`, `10.0.0.0/8`, `host:port`, `*`), with no implicit set, so `localhost`
   * goes direct only when listed. It adds exclusions; it cannot send through a proxy what
   * the configuration sends direct. An entry that does not parse throws
   * `ERR_INVALID_ARG_VALUE`. */
  bypass?: string;
}

export declare class Snapshot {
  private constructor();
  /** Throws with an `ERR_*` `code` (`ERR_INVALID_URL`, for one, or `ERR_PROXY_ENTRY_UNUSABLE`
   * when the entry for the URL's scheme was dropped, or when the PAC setting in force is
   * `unusable`: the request goes nowhere rather than direct). Blocks while an engine downloads or runs a script; `routeAsync()` does not. */
  route(url: string, options?: RouteOptions): Route;
  /** `route()` on a libuv worker thread. Bad options throw before any promise exists; the
   * promise rejects with `route()`'s other codes. QuickJS's `Date` takes local time from the
   * C library there. glibc reads `TZ` as this module loads and not on that thread; another C
   * library can read it there, so the caveat on `read()` applies to a script that reads
   * local time. A script runs until it returns or `policy.timeoutMs` ends it: a worker
   * thread's `terminate()` waits that long for one still running, and `process.exit()`
   * does not. */
  routeAsync(url: string, options?: RouteOptions): Promise<Route>;
  diagnostics(): Diagnostics;
  /** The configuration on one line; also what `util.inspect` shows. */
  toString(): string;
  /** The whole configuration as plain data, which `JSON.stringify` also takes. */
  toJSON(): SnapshotJson;
}

/** The setting a client that tries one thing uses, as a name: its contents are in the
 * source's `settings` under the same name (`autoDetect`, `pac`, `manual`). `pac` with
 * `settings.pac.kind` `'unusable'` fails every request through the source. `direct` can
 * come with a `settings.manual` that names no proxy, such as one holding only exclusions. */
export type EffectiveJson = 'direct' | 'manual' | 'pac' | 'auto-detect';

/** Every setting a source holds, in effect or not. */
export interface SettingsJson {
  autoDetect: boolean;
  /** `unusable` is a script the source named that could not be read; `rejected` says why. */
  pac:
    | { kind: 'url'; url: string }
    | { kind: 'inline'; script: string }
    | { kind: 'unusable'; rejected: Rejected }
    | null;
  /** The static proxies, also where a script or auto-detect is in effect: a client that
   * runs no script can take them. */
  manual: { proxies: Record<string, EntryJson>; bypass: BypassJson } | null;
}

/** `not-read` is GNOME's stored password, which is not read; `in-keychain` is macOS's. */
export type PasswordState = 'present' | 'absent' | 'not-read' | 'in-keychain';

/** Keyed by `http`, `https`, `ftp`, `socks` or `all`. `unusable` is a proxy the source
 * named that could not be read; `rejected` says why. */
export type EntryJson =
  | {
      kind: 'use';
      /** The protocol spoken to the proxy: `http` where the value names none, except in a
       * `socks` slot. */
      scheme: 'http' | 'https' | 'socks4' | 'socks4a' | 'socks5' | 'socks5h';
      host: string;
      port: number;
      username: string | null;
      password: string | null;
      /** `null` without a username. */
      passwordState: PasswordState | null;
    }
  | { kind: 'disabled' }
  | { kind: 'unusable'; rejected: Rejected };

export interface BypassJson {
  /** Each rule as text. A bare name from a Windows, macOS or Android list matches that host
   * alone; given back as `route()`'s `bypass` it also matches the host's subdomains. */
  patterns: string[];
  implicit: 'broad' | 'wininet' | 'cfnetwork' | 'empty';
  excludeSimpleHostnames: boolean;
  reversedExceptions: boolean;
  rejected: Rejected[];
}

export interface SnapshotJson {
  /** The first source's `effective`; `'direct'` where there is no source. */
  effective: EffectiveJson;
  /** Every source read, highest precedence first, with every setting it holds, the one in
   * effect, and the values it dropped outside its bypass list (those are in
   * `settings.manual.bypass.rejected`). */
  sources: {
    source: SourceName;
    settings: SettingsJson;
    effective: EffectiveJson;
    rejected: Rejected[];
  }[];
  unreadable: SourceName[];
  /** Every source's drops, bypass lists included, as in `diagnostics()`. */
  rejected: Rejected[];
  osReadable: boolean;
}

/**
 * One read of the OS settings and the environment. The environment is copied when this is
 * called; the OS read runs on a libuv worker thread. Throws before any promise exists for
 * bad options (`ERR_INVALID_ARG_VALUE`, `ERR_INVALID_URL` for `autoConfig.url`, or
 * `ObjectExpected` for `env`) and with `ERR_CGI_HTTP_PROXY` when the environment is a CGI
 * request's (a non-empty `REQUEST_METHOD`) holding `http_proxy`, which the request's `Proxy`
 * header can set. `precedence: 'ignore'` does not layer the environment, but on Linux a KDE
 * setting that names environment variables (`ProxyType=4`) still reads the process's own:
 * there the promise rejects with `ERR_CGI_HTTP_PROXY`.
 *
 * On Linux, GLib reads variables of its own on that worker. Writing `process.env` while the
 * promise is pending races those reads on glibc before 2.41; use `readSync()` there. On a
 * worker thread the copy of the C library's environment that every call takes races the
 * main thread's `process.env` writes the same way.
 */
export declare function read(options?: ReadOptions): Promise<Snapshot>;

/** `read()` on the calling thread, blocking it until the OS answers. */
export declare function readSync(options?: ReadOptions): Snapshot;

export interface WatchOptions extends Omit<ReadOptions, 'precedence' | 'autoConfig'> {
  /** As for `read()`; `only` is not watchable. */
  precedence?: Exclude<ReadOptions['precedence'], 'only'>;
  /** Also re-read on this interval. Without it, where the OS gives no change notification,
   * a watch fails to start (iOS, Android below API 26 or where in-memory code loading is
   * refused) or starts and keeps the first settings it reads (a Flatpak or Snap sandbox,
   * a Linux process that cannot open the D-Bus session bus). On GNOME the
   * interval helps that process only while its `XDG_RUNTIME_DIR` is the desktop session's:
   * with another one, or none, dconf keeps answering with the values the process first
   * read. Anything under 200, zero included, is raised to 200, and anything past the
   * longest wait the OS's timer takes is that wait; leaving it out turns the timer off. A
   * negative or non-finite value throws `ERR_INVALID_ARG_VALUE`. */
  pollIntervalMs?: number;
}

export interface Health {
  /** Stores whose change notification could not be set up or was lost. A change there
   * arrives only by `pollIntervalMs`. Entries are added, not removed. */
  degraded: StoreName[];
  /** At least one OS change notification is live. Once `false`, it stays `false`. */
  hasLiveNotifications: boolean;
  /** `pollIntervalMs` as given to `watch()`, before it is raised to 200; `null` without
   * one. */
  pollIntervalMs: number | null;
}

export declare class Watcher {
  private constructor();
  /** The latest configuration, layered with the environment captured when the watch
   * started. Throws with `code` `ERR_WATCHER_CLOSED` after `close()`, and
   * `ERR_PROXY_WATCH` once the OS watch has stopped on its own. */
  current(): Snapshot;
  /** How changes reach this watcher. Throws as `current()` does. */
  health(): Health;
  /** Stop watching. Safe to call more than once. Once it returns, `onChange` is not
   * called again. */
  close(): void;
  /** `Watcher { open: <boolean> }`; also what `util.inspect` shows. */
  toString(): string;
}

/**
 * Watch the OS settings and call `onChange` after each change: with a new snapshot, or
 * with an error when a re-read failed (the watch goes on). Not called for the starting
 * configuration, which `current()` answers. A watch that stops on its own calls it a last
 * time with `ERR_PROXY_WATCH`. The first call can come before the promise `watch()`
 * returns has settled; `watchSync()` returns first. What `onChange` throws becomes an
 * `uncaughtException`, as a throwing event listener's does; the watch goes on.
 *
 * The watch does not keep the process alive, and it keeps running while unreferenced until
 * `close()` or until its thread's environment shuts down. Where the OS has no settings to
 * read, such as a Linux server, it answers from the environment and does not call back.
 *
 * The environment is copied when this is called, and the watcher starts on a libuv worker
 * thread, as `read()` does; bad options throw before any promise exists. The glibc caveat
 * on `read()` applies to that start too.
 */
export declare function watch(
  onChange: (err: Error | null, snapshot?: Snapshot) => void,
  options?: WatchOptions,
): Promise<Watcher>;

/** `watch()` on the calling thread, blocking it while the watcher starts. */
export declare function watchSync(
  onChange: (err: Error | null, snapshot?: Snapshot) => void,
  options?: WatchOptions,
): Watcher;
