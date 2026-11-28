#[cfg(pac_quickjs)]
fn main() -> std::process::ExitCode {
    proxy_watch::pac::serve_worker()
}

#[cfg(not(pac_quickjs))]
fn main() -> std::process::ExitCode {
    std::process::ExitCode::FAILURE
}
