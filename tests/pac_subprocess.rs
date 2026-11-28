#![cfg(all(feature = "pac-subprocess", pac_quickjs))]

use std::time::{Duration, Instant};

use proxy_watch::pac::{PacEvaluator, PacPolicy, PacScript, SubprocessEvaluator};
use proxy_watch::{Error, ProxyStep, Url};

const WORKER: &str = env!("CARGO_BIN_EXE_proxy-watch-pac-worker");

static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

const CONFINED: bool = cfg!(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
));

fn run(policy: PacPolicy, body: &str) -> Result<Vec<ProxyStep>, Error> {
    let evaluator = SubprocessEvaluator::new(WORKER, policy);
    let evaluator = if CONFINED {
        evaluator
    } else {
        evaluator.allow_unsandboxed()
    };
    let url = Url::parse("http://example.net/path").unwrap();
    evaluator.evaluate(&PacScript::new(body), &url, "example.net")
}

#[test]
fn a_script_runs_its_whole_repertoire_inside_the_sandbox() {
    let body = "function FindProxyForURL() {
        var d = new Date();
        var local = d.toString() + d.getTimezoneOffset() + Date.now() + Math.random();
        var deep = false;
        try { (function f() { f(); })(); } catch (e) { deep = e instanceof RangeError; }
        var big = false;
        try { var a = []; for (;;) a.push(new Array(1e6).fill(1)); } catch (e) { a = null; big = true; }
        var caught = false;
        try { throw new Error('x'); } catch (e) { caught = true; }
        var looked = dnsResolve('localhost');
        return local && deep && big && caught && looked === null ? 'DIRECT' : 'PROXY no:1';
    }";
    let policy = PacPolicy::new().with_timeout(Some(Duration::from_secs(60)));
    assert!(run(policy, body).unwrap()[0].is_direct());
}

#[test]
fn an_unconfined_worker_is_refused_unless_allowed() {
    let url = Url::parse("http://example.net/").unwrap();
    let script = PacScript::new("function FindProxyForURL() { return 'DIRECT'; }");
    let result =
        SubprocessEvaluator::new(WORKER, PacPolicy::new()).evaluate(&script, &url, "example.net");
    if CONFINED {
        assert!(result.unwrap()[0].is_direct());
    } else {
        match result {
            Err(Error::Io { source, .. }) => {
                assert_eq!(source.kind(), std::io::ErrorKind::PermissionDenied)
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
    }
}

#[test]
fn the_worker_answers_and_the_parent_parses() {
    let steps = run(
        PacPolicy::new(),
        "function FindProxyForURL(url, host) { return 'PROXY p.example:3128; DIRECT'; }",
    )
    .unwrap();
    assert_eq!(steps.len(), 2);
    assert!(steps[1].is_direct());
}

#[test]
fn a_script_that_throws_is_an_evaluation_error() {
    let error = run(
        PacPolicy::new(),
        "function FindProxyForURL() { throw 'nope'; }",
    )
    .unwrap_err();
    assert!(matches!(error, Error::PacEvaluation { .. }), "{error:?}");
    assert_eq!(
        error.to_string().matches("PAC evaluation failed").count(),
        1,
        "{error}"
    );
}

#[test]
fn an_answer_that_is_not_a_string_is_an_invalid_result() {
    let error = run(
        PacPolicy::new(),
        "function FindProxyForURL() { return []; }",
    )
    .unwrap_err();
    match error {
        Error::PacInvalidResult { result } => assert_eq!(result, "a array instead of a string"),
        other => panic!("expected PacInvalidResult, got {other:?}"),
    }
}

#[test]
fn a_script_that_never_returns_is_killed_at_the_deadline() {
    let policy = PacPolicy::new().with_timeout(Some(Duration::from_millis(500)));
    for _ in 0..std::thread::available_parallelism().map_or(4, |n| n.get().max(4)) + 1 {
        let started = Instant::now();
        let error = run(policy, "function FindProxyForURL() { for (;;) {} }").unwrap_err();
        assert!(matches!(error, Error::PacTimeout { .. }), "{error:?}");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    }
}

#[cfg(target_os = "linux")]
fn children_of(pid: u32) -> Vec<u32> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir("/proc").unwrap().flatten() {
        let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        let Some((_, rest)) = stat.rsplit_once(") ") else {
            continue;
        };
        let mut fields = rest.split_whitespace();
        let (state, ppid) = (fields.next(), fields.next());
        if ppid == Some(pid.to_string().as_str()) && state != Some("Z") {
            found.extend(
                entry
                    .file_name()
                    .to_str()
                    .and_then(|name| name.parse::<u32>().ok()),
            );
        }
    }
    found
}

#[cfg(target_os = "linux")]
#[test]
fn a_worker_starts_with_an_empty_environment_on_linux() {
    assert!(
        std::env::vars_os().next().is_some(),
        "the test process has an environment"
    );
    let me = std::process::id();
    let before = children_of(me);
    let evaluation = std::thread::spawn(|| {
        let policy = PacPolicy::new().with_timeout(Some(Duration::from_secs(5)));
        run(policy, "function FindProxyForURL() { for (;;) {} }")
    });
    let started = Instant::now();
    let environ = loop {
        let worker = children_of(me)
            .into_iter()
            .find(|pid| !before.contains(pid));
        if let Some(environ) =
            worker.and_then(|pid| std::fs::read(format!("/proc/{pid}/environ")).ok())
        {
            break environ;
        }
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "no worker started"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    assert!(
        environ.is_empty(),
        "{:?}",
        String::from_utf8_lossy(&environ)
    );
    assert!(matches!(
        evaluation.join().unwrap(),
        Err(Error::PacTimeout { .. })
    ));
}

#[cfg(target_os = "linux")]
#[test]
fn a_worker_dies_with_its_parent() {
    const ORPHAN_PARENT: &str = "PROXY_WATCH_TEST_ORPHAN_PARENT";
    if std::env::var_os(ORPHAN_PARENT).is_some() {
        let policy = PacPolicy::new().with_timeout(Some(Duration::from_secs(600)));
        let _ = run(policy, "function FindProxyForURL() { for (;;) {} }");
        return;
    }

    let alive = |pid: u32| {
        std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
            !stat
                .rsplit_once(") ")
                .is_some_and(|(_, rest)| rest.starts_with('Z'))
        })
    };

    let mut parent = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "a_worker_dies_with_its_parent",
            "--test-threads=1",
        ])
        .env(ORPHAN_PARENT, "1")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let started = Instant::now();
    let worker = loop {
        if let Some(&worker) = children_of(parent.id()).first() {
            break worker;
        }
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "no worker started"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    std::thread::sleep(Duration::from_millis(300));
    parent.kill().unwrap();
    parent.wait().unwrap();

    let killed = Instant::now();
    while alive(worker) {
        assert!(
            killed.elapsed() < Duration::from_secs(5),
            "worker {worker} outlived its parent"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn name_lookups_follow_the_parent_policy() {
    let _env = ENV_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let body = "function FindProxyForURL() { \
                return isResolvable('localhost') ? 'PROXY yes:1' : 'DIRECT'; }";
    assert!(run(PacPolicy::new(), body).unwrap()[0].is_direct());
    let open = PacPolicy::new()
        .with_dns_resolution(true)
        .with_internal_addresses(true);
    assert!(!run(open, body).unwrap()[0].is_direct());
}

#[test]
fn the_clock_and_address_reach_the_worker() {
    let policy = PacPolicy::new()
        .with_my_ip_address("192.0.2.7".parse().unwrap())
        .with_now(std::time::UNIX_EPOCH + Duration::from_secs(1_000_000_000));
    let body = "function FindProxyForURL() { \
                return myIpAddress() == '192.0.2.7' && weekdayRange('SUN') ? 'DIRECT' : 'PROXY no:1'; }";
    assert!(run(policy, body).unwrap()[0].is_direct());
}

#[test]
fn a_worker_that_is_not_there_is_an_io_error() {
    let url = Url::parse("http://example.net/").unwrap();
    let evaluator = SubprocessEvaluator::new(
        std::path::Path::new(WORKER).with_file_name("no-such-worker"),
        PacPolicy::new(),
    );
    let error = evaluator
        .evaluate(&PacScript::new(""), &url, "example.net")
        .unwrap_err();
    assert!(
        matches!(&error, Error::Io { source, .. } if source.kind() == std::io::ErrorKind::NotFound),
        "{error:?}"
    );
}

struct RestorePath(Option<std::ffi::OsString>);

impl Drop for RestorePath {
    fn drop(&mut self) {
        // SAFETY: the caller holds `ENV_LOCK` for this guard's whole life, as for `set_var`.
        unsafe {
            match &self.0 {
                Some(path) => std::env::set_var("PATH", path),
                None => std::env::remove_var("PATH"),
            }
        }
    }
}

#[test]
fn a_worker_named_without_a_path_is_refused() {
    let _env = ENV_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let worker = std::path::Path::new(WORKER);
    let directory = worker.parent().unwrap().to_owned();
    let original = std::env::var_os("PATH");
    let path = std::env::join_paths(
        std::iter::once(directory)
            .chain(std::env::split_paths(&original.clone().unwrap_or_default())),
    )
    .unwrap();
    let _restore = RestorePath(original);
    // SAFETY: the other tests in this binary read the environment through `std`, which takes
    // the lock `set_var` takes, or through `getaddrinfo` under `ENV_LOCK`, which this holds.
    unsafe { std::env::set_var("PATH", path) };
    let url = Url::parse("http://example.net/").unwrap();
    let evaluator =
        SubprocessEvaluator::new(worker.file_name().unwrap(), PacPolicy::new()).allow_unsandboxed();
    let error = evaluator
        .evaluate(
            &PacScript::new("function FindProxyForURL() { return 'DIRECT'; }"),
            &url,
            "example.net",
        )
        .unwrap_err();
    assert!(
        matches!(&error, Error::Io { source, .. } if source.kind() == std::io::ErrorKind::InvalidInput),
        "{error:?}"
    );
}
