//! Ask the *current* system configuration how it would reach a set of URLs.
//!
//! `resolve()` is the last step of the crate: it turns a `ProxyConfig` snapshot plus a
//! destination URL into an ordered list of `ProxyStep`s (`Direct`, or a proxy endpoint
//! to talk to). Run with:
//!
//! ```text
//! cargo run --example resolve
//! cargo run --example resolve -- https://example.com http://intranet/
//! ```
//!
//! A machine configured with a PAC script or WPAD auto-detection makes this print an
//! `Error::PacNotSupported` instead of a decision. That is not a gap: `resolve()` is
//! *defined* not to evaluate a script, and refuses to guess "direct" on its behalf,
//! because a wrong guess bypasses the proxy the administrator configured. Evaluation lives
//! in `pac::PacResolver`: `pac-native` hands the configuration to the OS's own resolver,
//! and `pac-quickjs` runs a script body, the settings' own or one you fetched; see `cargo
//! run --features pac-quickjs --example pac`.

use proxy_watch::{Url, read, resolve};

const DEFAULT_URLS: &[&str] = &[
    "http://example.com/",
    "https://example.com/",
    "http://localhost:8080/",
    "http://intranet/",
];

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = read()?;
    println!("effective: {:?}\n", config.effective());

    let args: Vec<String> = std::env::args().skip(1).collect();
    let urls: Vec<&str> = if args.is_empty() {
        DEFAULT_URLS.to_vec()
    } else {
        args.iter().map(String::as_str).collect()
    };

    for input in urls {
        let url = Url::parse(input)?;
        match resolve(&config, &url) {
            Ok(steps) => {
                let decision: Vec<String> = steps
                    .iter()
                    .map(|step| {
                        step.endpoint()
                            .map_or_else(|| "DIRECT".to_owned(), ToString::to_string)
                    })
                    .collect();
                println!("{input} -> {}", decision.join(", "));
            }
            Err(error) => println!("{input} -> error: {error}"),
        }
    }

    Ok(())
}
