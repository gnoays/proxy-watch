//! Route URLs through a PAC script, including the part this crate refuses to do for you.
//!
//! ```text
//! cargo run --features pac-quickjs --example pac
//! cargo run --features pac-quickjs --example pac -- http://intranet/ https://example.net/
//! ```
//!
//! Two things to watch here.
//!
//! **The script body is an input.** `PacSource::Url` carries a *URL*, and the crate will
//! not download it; that would mean an HTTP client in the dependency graph of a crate that
//! keeps its dependencies to almost none. `pac::requirement()` tells you what to fetch
//! before you commit to a request, and `resolve_with_pac()` says the same thing as
//! `Error::PacFetchRequired` if you skip the check. This example fetches nothing: it uses a
//! built-in script, and shows where your own HTTP client would go.
//!
//! **The default policy is the paranoid one.** `dnsResolve` returns `null`,
//! `myIpAddress()` answers `127.0.0.1`, and evaluation is abandoned after five seconds.
//! Run with `PAC_ALLOW_DNS=1` to see what the same script does once name resolution is
//! turned on.

use proxy_watch::pac::{PacPolicy, PacRequirement, PacScript, requirement};
use proxy_watch::{Error, ProxyConfig, ProxyConfigSource, ProxyWatcher, SourceRecord, Url};

/// Stands in for the file your HTTP client would have fetched from `AutoConfigURL`.
const SCRIPT: &str = "
    function FindProxyForURL(url, host) {
        // Unqualified names and the intranet do not go through the proxy.
        if (isPlainHostName(host)) { return 'DIRECT'; }
        if (dnsDomainIs(host, '.corp.example')) { return 'DIRECT'; }

        // Anything that resolves inside the corporate network is local too. With the
        // default policy `dnsResolve` returns null and this test does not fire.
        var ip = dnsResolve(host);
        if (ip != null && isInNet(ip, '10.0.0.0', '255.0.0.0')) { return 'DIRECT'; }

        if (shExpMatch(url, 'ftp:*')) { return 'PROXY ftp-gw.corp.example:2121'; }
        return 'PROXY edge.corp.example:8080; PROXY backup.corp.example:8080; DIRECT';
    }";

const DEFAULT_URLS: &[&str] = &[
    "http://intranet/",
    "https://wiki.corp.example/start",
    "ftp://files.example.net/pub",
    "https://example.net/index.html",
];

/// Drop any `user:password@` before printing a PAC URL.
///
/// The crate masks credentials in everything it renders itself: `PacSource`'s `Debug`,
/// every `Error`'s `Display`. Reach past those into a `Url` field, as the calls below do,
/// and the masking is yours to redo: a `PacRequirement::Fetch` or a `PacFetchRequired`
/// carries the URL exactly as the machine had it, credentials and all,
/// because that is what the caller has to fetch.
///
/// A `String` and not a `Url`, so that the failing path cannot be ignored by accident.
/// `Url::set_username` answers `Err` rather than leaving the URL unchanged without an
/// error. `url` 2.5.8 refuses a URL with no host, an empty host, or the `file` scheme. The
/// `file` case is reachable here: a PAC URL is whatever the machine has configured, and
/// `file:` is a legal thing to configure. On `Err` the clone is still the
/// original, so returning it would print the credentials this function exists to hide.
fn without_credentials(url: &Url) -> String {
    let mut safe = url.clone();
    if safe.set_username("").is_err() || safe.set_password(None).is_err() {
        return format!("<{} URL withheld: credentials not maskable>", url.scheme());
    }
    safe.into()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    match ProxyWatcher::new() {
        Ok(watcher) => {
            let current = watcher.current();
            println!("system effective mode: {:?}", current.effective());
            match requirement(current.effective()) {
                PacRequirement::Fetch(url) => {
                    let url = without_credentials(url);
                    println!("  this machine needs the script at {url} fetched by you");
                }
                PacRequirement::Inline(script) => {
                    println!(
                        "  this machine carries the script inline ({} bytes)",
                        script.len()
                    );
                }
                PacRequirement::Discover => println!("  WPAD is on; locating the script is yours"),
                other => println!("  no PAC needed here ({other:?})"),
            }
        }
        Err(error) => println!("system configuration unavailable: {error}"),
    }

    let pac_url = Url::parse("http://wpad.corp.example/proxy.pac")?;
    let config = ProxyConfig::from_records(vec![SourceRecord::pac(
        ProxyConfigSource::Registry,
        pac_url.clone(),
    )]);
    let script = PacScript::new(SCRIPT);

    let policy = if std::env::var_os("PAC_ALLOW_DNS").is_some() {
        println!("\npolicy: DNS resolution ON, internal addresses allowed");
        PacPolicy::new()
            .with_dns_resolution(true)
            .with_internal_addresses(true)
    } else {
        println!("\npolicy: default (no DNS, myIpAddress() = 127.0.0.1, 5 s budget)");
        PacPolicy::new()
    };

    if let Err(Error::PacFetchRequired { url }) =
        proxy_watch::resolve_with_pac(&config, &Url::parse("http://example.net/")?, None, &policy)
    {
        let url = without_credentials(&url);
        println!("without a script body the crate asks for: {url}\n");
    }

    let args: Vec<String> = std::env::args().skip(1).collect();
    let urls: Vec<&str> = if args.is_empty() {
        DEFAULT_URLS.to_vec()
    } else {
        args.iter().map(String::as_str).collect()
    };

    for input in urls {
        let url = Url::parse(input)?;
        match proxy_watch::resolve_with_pac(&config, &url, Some(&script), &policy) {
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
