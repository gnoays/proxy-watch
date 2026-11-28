//! Runs the repository's prose and documentation gates, rebuilds the Android receiver dex,
//! renders the bindings' third-party license notices, and packages the bindings.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

mod crt_notice;
mod linked;
mod package;
mod std_notice;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    match (args.next().as_deref(), args.next().as_deref(), args.next()) {
        (Some("audit-docs"), None, None) => run_audit_tests(),
        (Some("android-dex"), None, None) => android_dex(false),
        (Some("android-dex"), Some("--check"), None) => android_dex(true),
        (Some("third-party-licenses"), None, None) => third_party_licenses(),
        (Some(command @ ("stage-licenses" | "package")), Some(binding), Some(target)) => {
            match (args.next(), args.next()) {
                (Some(dir), None) if command == "package" => {
                    exit(package::package(binding, &target, Path::new(&dir)))
                }
                (Some(dir), None) => exit(package::stage(binding, &target, Path::new(&dir))),
                _ => usage(),
            }
        }
        _ => usage(),
    }
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: cargo xtask audit-docs | cargo xtask android-dex [--check] \
         | cargo xtask third-party-licenses \
         | cargo xtask stage-licenses <node|python|c> <target> <dir> \
         | cargo xtask package <node|python|c> <target|root> <out>"
    );
    ExitCode::FAILURE
}

fn exit(result: Result<(), String>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn run_audit_tests() -> ExitCode {
    let status = Command::new(env!("CARGO"))
        .args([
            "test",
            "--package",
            "proxy-watch-repo-audit",
            "--tests",
            "--",
            "--test-threads=1",
        ])
        .status();
    match status {
        Ok(status) if status.success() => ExitCode::SUCCESS,
        Ok(status) => ExitCode::from(status.code().unwrap_or(1).clamp(1, 255) as u8),
        Err(error) => {
            eprintln!("failed to start cargo for repository audit: {error}");
            ExitCode::FAILURE
        }
    }
}

const BUILD_TOOLS: &str = "36.1.0";
const PLATFORM: &str = "android-36";

fn android_dex(check: bool) -> ExitCode {
    match build_dex() {
        Ok(built) => {
            let committed = repo().join("src/sys/android/receiver.dex");
            if check {
                if std::fs::read(&committed).ok().as_deref() == Some(&built[..]) {
                    ExitCode::SUCCESS
                } else {
                    eprintln!(
                        "{} is not what ProxyChangeReceiver.java compiles to; run `cargo xtask android-dex`",
                        committed.display()
                    );
                    ExitCode::FAILURE
                }
            } else if let Err(error) = std::fs::write(&committed, built) {
                eprintln!("writing {}: {error}", committed.display());
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn build_dex() -> Result<Vec<u8>, String> {
    let sdk = std::env::var_os("ANDROID_HOME")
        .or_else(|| std::env::var_os("ANDROID_SDK_ROOT"))
        .map(PathBuf::from)
        .ok_or("set ANDROID_HOME to the Android SDK")?;
    let android_jar = sdk.join("platforms").join(PLATFORM).join("android.jar");
    let d8 = sdk
        .join("build-tools")
        .join(BUILD_TOOLS)
        .join(if cfg!(windows) { "d8.bat" } else { "d8" });
    for needed in [&android_jar, &d8] {
        if !needed.exists() {
            return Err(format!(
                "{} is missing; install build-tools {BUILD_TOOLS} and {PLATFORM}",
                needed.display()
            ));
        }
    }
    let out = repo().join("target/android-dex");
    let _ = std::fs::remove_dir_all(&out);
    let classes = out.join("classes");
    let dex = out.join("dex");
    std::fs::create_dir_all(&dex).map_err(|e| e.to_string())?;
    run(Command::new("javac")
        .args(["--release", "8", "-Xlint:-options", "-cp"])
        .arg(&android_jar)
        .arg("-d")
        .arg(&classes)
        .arg(repo().join("src/sys/android/ProxyChangeReceiver.java")))?;
    let mut compiled: Vec<_> = std::fs::read_dir(classes.join("proxywatch"))
        .map_err(|e| e.to_string())?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "class"))
        .collect();
    compiled.sort();
    run(Command::new(&d8)
        .args(["--release", "--min-api", "26", "--lib"])
        .arg(&android_jar)
        .arg("--output")
        .arg(&dex)
        .args(&compiled))?;
    std::fs::read(dex.join("classes.dex")).map_err(|e| e.to_string())
}

const DESKTOP: [&str; 6] = [
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "x86_64-apple-darwin",
    "aarch64-apple-darwin",
    "x86_64-pc-windows-msvc",
    "aarch64-pc-windows-msvc",
];
const MUSL: [&str; 2] = ["x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl"];
const ARMV7: [&str; 1] = ["armv7-unknown-linux-gnueabihf"];
const ANDROID: [&str; 2] = ["aarch64-linux-android", "x86_64-linux-android"];

fn third_party_licenses() -> ExitCode {
    let out = repo().join("target/third-party-licenses");
    let result = run(Command::new(env!("CARGO"))
        .args(["fetch", "--locked", "--manifest-path"])
        .arg(repo().join("Cargo.toml")))
    .and_then(|()| std::fs::create_dir_all(&out).map_err(|e| e.to_string()))
    .and_then(|()| {
        for binding in ["node", "python", "c"] {
            let only: &[&str] = if binding == "c" { &ANDROID } else { &ARMV7 };
            for target in DESKTOP.iter().chain(&MUSL).chain(only) {
                render_notice(
                    binding,
                    target,
                    &out.join(format!("{binding}-{target}.txt")),
                )?;
            }
        }
        Ok(())
    });
    if result.is_ok() {
        println!("{}", out.display());
    }
    exit(result)
}

const UPSTREAM_LICENSES: [(&str, &str, &str, &str); 3] = [
    (
        "napi",
        "3.16.2",
        "napi-rs-LICENSE",
        "7fe7e35eff46457f65a4e30a717fada632de9e03",
    ),
    (
        "napi-sys",
        "3.4.1",
        "napi-rs-LICENSE",
        "7fe7e35eff46457f65a4e30a717fada632de9e03",
    ),
    (
        "jni",
        "0.22.4",
        "jni-rs-LICENSE-MIT",
        "74323882c4eeb6ce9f75f1f3269d212038f394d2",
    ),
];

fn render_notice(binding: &str, target: &str, path: &Path) -> Result<(), String> {
    let bindings = repo().join("bindings");
    run(Command::new(env!("CARGO"))
        .args([
            "about",
            "generate",
            "--offline",
            "--locked",
            "--fail",
            "--manifest-path",
        ])
        .arg(bindings.join(binding).join("Cargo.toml"))
        .arg("--config")
        .arg(bindings.join("about.toml"))
        .args(["--target", target, "--output-file"])
        .arg(path)
        .arg(bindings.join("about.hbs")))
    .map_err(|error| {
        format!("{error}\n(`cargo install --locked cargo-about --features cli` installs it)")
    })?;
    let finished = finish_notice(binding, target, path, &bindings);
    if finished.is_err() {
        let _ = std::fs::remove_file(path);
    }
    finished
}

fn finish_notice(binding: &str, target: &str, path: &Path, bindings: &Path) -> Result<(), String> {
    let rendered = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut notice = linked::keep(&rendered, &linked::crates(binding, target)?)?;
    let mut texts = Vec::new();
    for (name, version, file, _) in UPSTREAM_LICENSES {
        let path = bindings.join("licenses").join(file);
        let text =
            std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        texts.push((name, version, text));
    }
    notice = linked::fill(&notice, &texts)?;
    if let Some(placeholder) = ["<year>", "<copyright holders>", "<owner>"]
        .into_iter()
        .find(|placeholder| notice.contains(placeholder))
    {
        let crates = notice
            .split(placeholder)
            .next()
            .and_then(|before| before.rsplit("\nUsed by:\n").next())
            .and_then(|users| users.split(&"-".repeat(80)).next())
            .unwrap_or_default()
            .trim();
        return Err(format!(
            "{binding} {target}: a license text with `{placeholder}` in it, used by\n{crates}\n\
             The crate ships no license file `cargo about` reads; clarify it in `bindings/about.toml`"
        ));
    }
    notice.push_str(&std_notice::render(target)?);
    notice.push_str(&crt_notice::render(target));
    std::fs::write(path, notice).map_err(|e| format!("{}: {e}", path.display()))
}

fn run(command: &mut Command) -> Result<(), String> {
    match command.status() {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => Err(format!("{command:?} exited with {status}")),
        Err(error) => Err(format!("{command:?}: {error}")),
    }
}

fn repo() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask sits in the repository")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kept_upstream_licenses_are_the_upstream_blobs() {
        for (_, _, file, blob) in UPSTREAM_LICENSES {
            let output = Command::new("git")
                .arg("hash-object")
                .arg(repo().join("bindings/licenses").join(file))
                .output()
                .expect("git runs");
            assert!(output.status.success(), "git hash-object {file}");
            assert_eq!(
                String::from_utf8_lossy(&output.stdout).trim(),
                blob,
                "{file}"
            );
        }
    }
}
