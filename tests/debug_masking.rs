use proxy_watch::{
    Error, HostPattern, PacSource, ProxyAuth, ProxyConfig, ProxyConfigSource, ProxyEndpoint,
    ProxyEnv, Url, parse,
};

const SECRET: &str = "s3cr3t-hunter2-do-not-print";

fn secret_url() -> Url {
    Url::parse(&format!("https://alice:{SECRET}@wpad.corp:8080/proxy.pac")).unwrap()
}

fn secret_script() -> String {
    format!("function FindProxyForURL(u, h) {{ return \"PROXY alice:{SECRET}@p:8080\"; }}")
}

#[track_caller]
fn hides(rendered: String, keeps: &[&str]) {
    assert!(
        !rendered.contains(SECRET),
        "the secret is printed: {rendered}"
    );
    for kept in keeps {
        assert!(rendered.contains(kept), "{kept:?} is gone: {rendered}");
    }
}

#[test]
fn proxy_auth() {
    for auth in [
        ProxyAuth::new("alice", Some(SECRET)),
        ProxyAuth::new("alice", None::<&str>),
        ProxyAuth::from_username(format!("alice:{SECRET}")),
        ProxyAuth::from_username(SECRET),
    ] {
        let rendered = format!("{auth:?}");
        assert!(!rendered.contains("alice"), "{rendered}");
        hides(rendered, &["username: \"***\""]);
    }
}

#[test]
fn proxy_endpoint() {
    let endpoint =
        ProxyEndpoint::parse(&format!("http://alice:{SECRET}@proxy.corp:8080"), 80).unwrap();
    let rendered = format!("{endpoint:?}");
    assert!(!rendered.contains("alice"), "{rendered}");
    hides(rendered, &["***", "proxy.corp", "8080"]);
    for address in [
        format!("http://alice%3A{SECRET}%3Atail@proxy.corp:8080"),
        format!("http://alice%3A{SECRET}%E9@proxy.corp:8080"),
    ] {
        let auth = ProxyEndpoint::parse(&address, 80).unwrap().auth.unwrap();
        let rendered = format!("{auth:?}");
        assert!(!rendered.contains("alice"), "{rendered}");
        hides(rendered, &["username: \"***\""]);
    }
}

#[test]
fn error() {
    hides(
        format!("{:?}", Error::PacFetchRequired { url: secret_url() }),
        &["wpad.corp", "***"],
    );
}

#[test]
fn pac_source() {
    hides(
        format!("{:?}", PacSource::Url(secret_url())),
        &["wpad.corp", "***"],
    );
    let encoded = Url::parse(&format!(
        "https://alice%3A{SECRET}@wpad.corp:8080/proxy.pac"
    ))
    .unwrap();
    hides(
        format!("{:?}", PacSource::Url(encoded)),
        &["wpad.corp", "***"],
    );
    hides(
        format!("{:?}", PacSource::Inline(secret_script())),
        &["len", "fnv1a"],
    );
}

#[test]
fn rejected_values() {
    let env = ProxyEnv::from_vars([
        (
            "http_proxy",
            format!("http://alice:{SECRET}@proxy.corp:99999"),
        ),
        ("no_proxy", format!("[alice:{SECRET}]")),
    ])
    .unwrap();
    hides(format!("{env:?}"), &["proxy.corp", "***", "withheld"]);
    hides(
        format!("{:?}", env.to_record()),
        &["proxy.corp", "***", "withheld"],
    );
    hides(
        format!(
            "{:?}",
            parse::no_proxy(&format!("example.com,[bob:{SECRET}]"))
        ),
        &["example.com", "withheld"],
    );
    hides(
        format!(
            "{:?} {:?}",
            HostPattern::parse(&format!("alice:{SECRET}@proxy.corp")),
            HostPattern::parse(".example.com"),
        ),
        &["proxy.corp", "***", "example.com"],
    );
}

#[cfg(feature = "pac")]
#[test]
fn pac() {
    use proxy_watch::pac::{PacRequirement, PacScript};
    let url = secret_url();
    let script = secret_script();
    hides(
        format!("{:?}", PacRequirement::Fetch(&url)),
        &["wpad.corp", "***"],
    );
    hides(
        format!("{:?}", PacRequirement::Inline(&script)),
        &["len", "fnv1a"],
    );
    hides(format!("{:?}", PacScript::new(script)), &["len", "fnv1a"]);
}

#[cfg(all(windows, feature = "pac-windows-native"))]
#[test]
fn winhttp_pac_source() {
    use proxy_watch::pac::WinHttpPacSource;
    hides(
        format!("{:?}", WinHttpPacSource::Url(secret_url())),
        &["wpad.corp", "***"],
    );
    hides(
        format!("{:?}", WinHttpPacSource::AutoDetectThenUrl(secret_url())),
        &["wpad.corp", "***"],
    );
}

#[test]
fn proxy_config() {
    let mut record = parse::windows_manual(
        ProxyConfigSource::Registry,
        &format!("http=alice:{SECRET}@static.corp:8080"),
        "",
    );
    record.settings.pac = Some(PacSource::Url(secret_url()));
    let config = ProxyConfig::from_records(vec![record]);
    hides(format!("{config:?}"), &["wpad.corp:8080", "static.corp"]);
}
