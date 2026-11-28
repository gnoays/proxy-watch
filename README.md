# proxy-watch

[![crates.io](https://img.shields.io/crates/v/proxy-watch.svg)](https://crates.io/crates/proxy-watch)
[![docs.rs](https://img.shields.io/docsrs/proxy-watch)](https://docs.rs/proxy-watch)
[![CI](https://github.com/gnoays/proxy-watch/actions/workflows/ci.yml/badge.svg)](https://github.com/gnoays/proxy-watch/actions/workflows/ci.yml)
[![Audit](https://github.com/gnoays/proxy-watch/actions/workflows/audit.yml/badge.svg)](https://github.com/gnoays/proxy-watch/actions/workflows/audit.yml)

Read and watch the operating system's proxy configuration on Windows, macOS, Linux,
Android and iOS, and resolve which route a URL takes under it (including PAC/WPAD with a
`pac-*` feature).

```rust,no_run
use proxy_watch::{read, resolve, Url};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = read()?;
    println!("proxy: {:?}", config.effective());
    let steps = resolve(&config, &Url::parse("https://example.com/")?)?;
    println!("route: {steps:?}");
    Ok(())
}
```

## Install

```sh
cargo add proxy-watch
```

## Other languages

- **Node.js**: [`proxy-watch`](bindings/node/README.md) on npm [![npm](https://img.shields.io/npm/v/proxy-watch.svg)](https://www.npmjs.com/package/proxy-watch)
- **Python**: [`proxy-watch`](bindings/python/README.md) on PyPI [![PyPI](https://img.shields.io/pypi/v/proxy-watch.svg)](https://pypi.org/project/proxy-watch/)
- **C**: [header and libraries](bindings/c/README.md) on GitHub Releases (`bindings-v*` tags)

## Usage

Runnable examples are in [`examples/`](examples/).

### Read once

```rust,no_run
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = proxy_watch::read()?;
    println!("effective: {:?}", config.effective());
    Ok(())
}
```

Layer the proxy environment variables on top with
`.with_env(&ProxyEnv::from_env()?, EnvPrecedence::BeforeSystem)` (or `AfterSystem`). On a
Linux host with no desktop store, `read()` returns `Error::Unsupported`; use `ProxyEnv`
alone there.

### Watch changes

`ProxyWatcher` is a `futures_core::Stream` backed by OS threads (no async runtime
required; enable the `tokio` feature for `watch_channel()`).

```rust,no_run
use futures_util::StreamExt;
use proxy_watch::{ProxyWatcher, WatchEvent};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut watcher = ProxyWatcher::new()?;
    while let Some(event) = futures_executor::block_on(watcher.next()) {
        match event {
            WatchEvent::Snapshot { state, .. } => {
                let live = state.health.is_fully_live();
                println!("-> {:?} (live: {live})", state.config.effective());
            }
            WatchEvent::Error { error, .. } => eprintln!("-> error: {error}"),
            _ => {}
        }
    }
    Ok(())
}
```

### Resolve a URL

```rust,no_run
use proxy_watch::{read, resolve, Url};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = read()?;
    for step in resolve(&config, &Url::parse("https://example.com/")?)? {
        match step.endpoint() {
            Some(endpoint) => println!("via {endpoint}"),
            None => println!("DIRECT"),
        }
    }
    Ok(())
}
```

On PAC or WPAD hosts, `resolve()` returns `Error::PacNotSupported` rather than going
direct; enable `pac-native` or `pac-quickjs` and use
`pac::PacResolver` (`examples/pac.rs`). See [`examples/reqwest_client.rs`](examples/reqwest_client.rs)
for wiring a watcher into `reqwest`.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
