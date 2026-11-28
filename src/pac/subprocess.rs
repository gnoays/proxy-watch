use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Instant, UNIX_EPOCH};

use url::Url;

use crate::error::Error;
use crate::resolve::ProxyStep;

use super::policy::PacPolicy;
use super::result::parse_find_proxy_result;
use super::{PacEvaluator, PacScript, budget, hostfn};

const MAGIC: [u8; 6] = *b"PWPAC\0";
const VERSION: u16 = 3;

const EVALUATE: u8 = 1;
const ANSWER: u8 = 2;
const LOOKUP: u8 = 3;
const DONE: u8 = 4;
const FAILED: u8 = 5;
const SANDBOX: u8 = 6;
const INVALID: u8 = 7;

const SECCOMP: &str = "seccomp";

const MAX_WORKER_FRAME: usize = 1024 * 1024;

#[cfg(windows)]
const WORKER_COMMIT_LIMIT: usize = 512 * 1024 * 1024;
#[cfg(target_os = "linux")]
const WORKER_ADDRESS_SPACE_LIMIT: u64 = 1024 * 1024 * 1024;

/// [`PacEvaluator`] that runs each evaluation in a fresh worker process and kills it at the
/// deadline.
///
/// Experimental: this type and `serve_worker` are outside semver and may change in a minor
/// release.
///
/// `worker` is the absolute path of a program whose `main` returns `serve_worker`, built
/// from this same release with the `pac-subprocess` and `pac-quickjs` features. The crate
/// ships no such binary:
///
/// ```ignore
/// fn main() -> std::process::ExitCode {
///     proxy_watch::pac::serve_worker()
/// }
/// ```
///
/// A relative path is refused
/// with [`Error::Io`] at evaluation. A bare name would be looked up on the `PATH`, so whoever
/// controls that lookup would choose the program that sees every script and URL.
///
/// The timeout covers the whole evaluation (starting the worker, the script, and every name
/// lookup it asks for), and a worker still running at the deadline is killed. DNS and the
/// internal-address filter apply in the parent; `myIpAddress`, the clock and the UTC offset
/// are handed to the worker. The worker runs QuickJS with a 64 MiB heap, plus an OS memory
/// limit on Windows and Linux. An answer or error message over 1 MiB fails the evaluation
/// with [`Error::PacEvaluation`]; the in-process engine accepts any length.
///
/// Each running worker holds one of the process-wide evaluation slots, so
/// [`Error::PacSaturated`] bounds worker processes as it bounds threads. A name lookup still
/// running at the deadline keeps its slot until it returns.
///
/// The worker starts with an empty environment (except `TZ`, and `SystemRoot` on Windows),
/// its own directory as the working directory, and standard error discarded.
///
/// A worker that could not confine itself (see [`allow_unsandboxed`](Self::allow_unsandboxed))
/// fails the evaluation with [`Error::Io`] ([`io::ErrorKind::PermissionDenied`]) before the
/// script is sent. A worker the seccomp filter kills fails it with [`Error::PacEvaluation`].
#[derive(Debug, Clone)]
pub struct SubprocessEvaluator {
    worker: PathBuf,
    policy: PacPolicy,
    allow_unsandboxed: bool,
}

impl SubprocessEvaluator {
    /// An evaluator that starts `worker` for each evaluation and runs scripts under `policy`.
    #[must_use]
    pub fn new(worker: impl Into<PathBuf>, policy: PacPolicy) -> Self {
        Self {
            worker: worker.into(),
            policy,
            allow_unsandboxed: false,
        }
    }

    /// Also run scripts in a worker that could not confine itself. Only Linux on x86-64 and
    /// AArch64 can confine a worker, so elsewhere this applies to every worker. The worker
    /// keeps the memory limit and the deadline. If a memory-safety bug gives the script control
    /// of it, the script can reach the network and the files of the user it runs as.
    #[must_use]
    pub fn allow_unsandboxed(mut self) -> Self {
        self.allow_unsandboxed = true;
        self
    }

    #[must_use]
    pub fn worker(&self) -> &Path {
        &self.worker
    }

    #[must_use]
    pub fn policy(&self) -> &PacPolicy {
        &self.policy
    }
}

impl PacEvaluator for SubprocessEvaluator {
    fn evaluate(&self, script: &PacScript, url: &Url, host: &str) -> Result<Vec<ProxyStep>, Error> {
        let url = crate::pac::sanitize_url(url);
        let timeout = self.policy.timeout();
        if let Some(timeout) = timeout.filter(|timeout| timeout.is_zero()) {
            return Err(Error::PacTimeout { timeout });
        }
        let deadline = timeout.and_then(|timeout| Instant::now().checked_add(timeout));
        let slot =
            Arc::new(
                budget::SLOTS
                    .acquire(deadline)
                    .ok_or_else(|| Error::PacSaturated {
                        timeout: timeout.unwrap_or_default(),
                        limit: budget::SLOTS.limit(),
                    })?,
            );

        let mut worker = Worker::start(&self.worker)?;
        let request = evaluate_request(script.source(), url.as_str(), host, &self.policy);
        let (input, output) = worker.pipes();
        let policy = self.policy;
        let allow_unsandboxed = self.allow_unsandboxed;
        let (sender, receiver) = mpsc::sync_channel(1);
        let thread_slot = Arc::clone(&slot);
        let spawned = thread::Builder::new()
            .name("proxy-watch-pac-worker".to_owned())
            .spawn(move || {
                let _slot = thread_slot;
                let _ = sender.send(converse(
                    output,
                    input,
                    &request,
                    &policy,
                    allow_unsandboxed,
                ));
            });
        if let Err(source) = spawned {
            return Err(Error::io("spawning the PAC worker thread", source));
        }

        let outcome = match deadline {
            Some(deadline) => {
                receiver.recv_timeout(deadline.saturating_duration_since(Instant::now()))
            }
            None => receiver.recv().map_err(|_| RecvTimeoutError::Disconnected),
        };
        match outcome {
            Ok(Ok(raw)) => parse_find_proxy_result(&raw),
            Ok(Err(error)) => {
                #[cfg(target_os = "linux")]
                if worker.killed_by_seccomp() {
                    return Err(Error::pac_evaluation(
                        "the PAC worker's seccomp filter killed it: the script led it to a \
                         system call outside what an evaluation needs",
                    ));
                }
                Err(error)
            }
            Err(RecvTimeoutError::Timeout) => Err(Error::PacTimeout {
                timeout: timeout.unwrap_or_default(),
            }),
            Err(RecvTimeoutError::Disconnected) => Err(Error::pac_evaluation(
                "the PAC worker thread ended without producing a result",
            )),
        }
    }
}

struct Worker {
    child: Child,
    #[cfg(windows)]
    _job: Option<job::Job>,
}

impl Worker {
    fn start(path: &Path) -> Result<Self, Error> {
        if !path.is_absolute() {
            return Err(Error::io(
                "starting the PAC worker",
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "the worker path is not absolute",
                ),
            ));
        }
        let mut command = Command::new(path);
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .env_clear();
        #[cfg(windows)]
        if let Some(value) = std::env::var_os("SystemRoot") {
            command.env("SystemRoot", value);
        }
        if let Some(value) = std::env::var_os("TZ") {
            command.env("TZ", value);
        }
        if let Some(directory) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
            command.current_dir(directory);
        }
        #[cfg(target_os = "linux")]
        limit_address_space(&mut command);
        #[cfg(target_os = "linux")]
        die_with_parent(&mut command);

        let child = command
            .spawn()
            .map_err(|source| Error::io("starting the PAC worker", source))?;
        #[cfg(windows)]
        let mut child = child;
        #[cfg(windows)]
        let _job = match job::confine(&child) {
            Ok(job) => Some(job),
            Err(source) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Error::io("limiting the PAC worker's memory", source));
            }
        };
        Ok(Self {
            child,
            #[cfg(windows)]
            _job,
        })
    }

    fn pipes(&mut self) -> (std::process::ChildStdin, std::process::ChildStdout) {
        let (Some(input), Some(output)) = (self.child.stdin.take(), self.child.stdout.take())
        else {
            unreachable!("both pipes are requested in `start` and taken once");
        };
        (input, output)
    }

    #[cfg(target_os = "linux")]
    fn killed_by_seccomp(&mut self) -> bool {
        use std::os::unix::process::ExitStatusExt;

        let _ = self.child.kill();
        self.child
            .wait()
            .is_ok_and(|status| status.signal() == Some(libc::SIGSYS))
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(target_os = "linux")]
fn limit_address_space(command: &mut Command) {
    use std::os::unix::process::CommandExt;

    let mut current = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    // SAFETY: `current` is a live, writable `rlimit` for the duration of the call.
    if unsafe { libc::getrlimit(libc::RLIMIT_AS, &mut current) } != 0 {
        current.rlim_cur = libc::RLIM_INFINITY;
        current.rlim_max = libc::RLIM_INFINITY;
    }
    let (rlim_cur, rlim_max) = worker_address_space(current.rlim_cur, current.rlim_max);
    let limit = libc::rlimit { rlim_cur, rlim_max };
    // SAFETY: between `fork` and `exec` the closure makes one system call through glibc's or
    // musl's thin `setrlimit` wrapper, which takes no lock and does not allocate, and builds
    // an `io::Error` from a raw code, which does not allocate either.
    unsafe {
        command.pre_exec(move || {
            if libc::setrlimit(libc::RLIMIT_AS, &limit) == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        });
    }
}

#[cfg(target_os = "linux")]
fn worker_address_space(
    soft_limit: libc::rlim_t,
    hard_limit: libc::rlim_t,
) -> (libc::rlim_t, libc::rlim_t) {
    let hard = hard_limit.min(WORKER_ADDRESS_SPACE_LIMIT as libc::rlim_t);
    (soft_limit.min(hard), hard)
}

#[cfg(target_os = "linux")]
fn die_with_parent(command: &mut Command) {
    use std::os::unix::process::CommandExt;

    let parent = libc::pid_t::try_from(std::process::id()).unwrap_or(0);
    // SAFETY: between `fork` and `exec` the closure makes system calls through glibc's or
    // musl's thin `prctl` and `getppid` wrappers, which take no lock and do not allocate, and
    // builds `io::Error`s from raw codes, which do not allocate either.
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::getppid() != parent {
                return Err(io::Error::from_raw_os_error(libc::ESRCH));
            }
            Ok(())
        });
    }
}

#[cfg(windows)]
mod job {
    use std::io;
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;

    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JobObjectExtendedLimitInformation, SetInformationJobObject,
    };
    use windows::core::PCWSTR;

    use super::WORKER_COMMIT_LIMIT;

    pub(super) struct Job(HANDLE);

    impl Drop for Job {
        fn drop(&mut self) {
            // SAFETY: the handle came from `CreateJobObjectW` and is closed once.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }

    pub(super) fn confine(child: &Child) -> io::Result<Job> {
        let error = |error: windows::core::Error| crate::sys::win::ffi::hresult_io_error(&error);
        // SAFETY: no attributes and no name; the handle is owned by the returned `Job`.
        let job = Job(unsafe { CreateJobObjectW(None, PCWSTR::null()) }.map_err(error)?);
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags =
            JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        limits.ProcessMemoryLimit = WORKER_COMMIT_LIMIT;
        // SAFETY: `limits` is the structure the information class names, with its size.
        unsafe {
            SetInformationJobObject(
                job.0,
                JobObjectExtendedLimitInformation,
                (&raw const limits).cast(),
                u32::try_from(size_of_val(&limits)).expect("a fixed-size structure"),
            )
        }
        .map_err(error)?;
        // SAFETY: `child` is alive for the whole call; `Worker` reaps it only on drop.
        unsafe { AssignProcessToJobObject(job.0, HANDLE(child.as_raw_handle())) }.map_err(error)?;
        Ok(job)
    }

    #[cfg(test)]
    mod tests {
        use std::path::Path;
        use std::time::{Duration, Instant};

        use windows::Win32::System::JobObjects::{IsProcessInJob, QueryInformationJobObject};

        use super::super::Worker;
        use super::*;

        #[test]
        fn a_worker_runs_under_its_commit_limit_and_dies_with_its_job() {
            let cmd = Path::new(&std::env::var_os("SystemRoot").unwrap()).join(r"System32\cmd.exe");
            let mut worker = Worker::start(&cmd).unwrap();
            let job = worker._job.take().unwrap();

            let mut inside = windows::core::BOOL(0);
            // SAFETY: both handles are open, and `inside` outlives the call.
            unsafe {
                IsProcessInJob(
                    HANDLE(worker.child.as_raw_handle()),
                    Some(job.0),
                    &mut inside,
                )
            }
            .unwrap();
            assert!(inside.as_bool());
            let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            // SAFETY: `limits` is the structure the information class names, with its size.
            unsafe {
                QueryInformationJobObject(
                    Some(job.0),
                    JobObjectExtendedLimitInformation,
                    (&raw mut limits).cast(),
                    u32::try_from(size_of_val(&limits)).unwrap(),
                    None,
                )
            }
            .unwrap();
            assert!(
                limits
                    .BasicLimitInformation
                    .LimitFlags
                    .contains(JOB_OBJECT_LIMIT_PROCESS_MEMORY)
            );
            assert_eq!(limits.ProcessMemoryLimit, WORKER_COMMIT_LIMIT);

            drop(job);
            let started = Instant::now();
            while worker.child.try_wait().unwrap().is_none() {
                assert!(
                    started.elapsed() < Duration::from_secs(5),
                    "the worker outlived its job"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

fn evaluate_request(script: &str, url: &str, host: &str, policy: &PacPolicy) -> Vec<Vec<u8>> {
    let now = policy
        .now()
        .map_or_else(String::new, |now| match now.duration_since(UNIX_EPOCH) {
            Ok(after) => after.as_nanos().to_string(),
            Err(before) => format!("-{}", before.duration().as_nanos()),
        });
    [
        script.to_owned(),
        url.to_owned(),
        host.to_owned(),
        policy.my_ip_address().to_string(),
        policy.local_utc_offset().to_string(),
        now,
    ]
    .map(String::into_bytes)
    .into()
}

fn converse(
    mut from_worker: impl Read,
    mut to_worker: impl Write,
    request: &[Vec<u8>],
    policy: &PacPolicy,
    allow_unsandboxed: bool,
) -> Result<String, Error> {
    let broken = |error: io::Error| {
        Error::pac_evaluation(format!("the PAC worker broke the protocol: {error}"))
    };
    let unexpected = |tag: u8, fields: &[String]| {
        broken(invalid(format!(
            "unexpected frame {tag} with {} fields",
            fields.len()
        )))
    };
    write_header(&mut to_worker).map_err(broken)?;
    read_header(&mut from_worker).map_err(broken)?;
    match read_frame(&mut from_worker, MAX_WORKER_FRAME).map_err(broken)? {
        (SANDBOX, fields) if fields.len() == 1 => {
            if fields[0] != SECCOMP && !allow_unsandboxed {
                return Err(Error::io(
                    "starting the PAC worker",
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "the worker is not sandboxed ({}), and the evaluator does not \
                             allow that",
                            fields[0]
                        ),
                    ),
                ));
            }
        }
        (tag, fields) => return Err(unexpected(tag, &fields)),
    }
    write_frame(&mut to_worker, EVALUATE, request).map_err(broken)?;
    loop {
        let (tag, mut fields) = read_frame(&mut from_worker, MAX_WORKER_FRAME).map_err(broken)?;
        match (tag, fields.len()) {
            (LOOKUP, 1) => {
                let host = fields.remove(0);
                let answer = hostfn::resolve_ipv4(&host, policy)
                    .map_or_else(Vec::new, |address| address.to_string().into_bytes());
                write_frame(&mut to_worker, ANSWER, &[answer]).map_err(broken)?;
            }
            (DONE, 1) => return Ok(fields.remove(0)),
            (FAILED, 1) => return Err(Error::pac_evaluation(fields.remove(0))),
            (INVALID, 1) => return Err(Error::pac_invalid_result(fields.remove(0))),
            _ => return Err(unexpected(tag, &fields)),
        }
    }
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn write_header(to: &mut impl Write) -> io::Result<()> {
    to.write_all(&MAGIC)?;
    to.write_all(&VERSION.to_le_bytes())?;
    to.flush()
}

fn read_header(from: &mut impl Read) -> io::Result<()> {
    let mut header = [0u8; 8];
    from.read_exact(&mut header)?;
    if header[..6] != MAGIC {
        return Err(invalid("not a PAC worker"));
    }
    let version = u16::from_le_bytes([header[6], header[7]]);
    if version != VERSION {
        return Err(invalid(format!(
            "protocol version {version}, expected {VERSION}; the worker is from a release with another protocol"
        )));
    }
    Ok(())
}

fn write_frame(to: &mut impl Write, tag: u8, fields: &[impl AsRef<[u8]>]) -> io::Result<()> {
    let length = |len: usize| {
        u32::try_from(len)
            .map(u32::to_le_bytes)
            .map_err(|_| invalid("a frame too large to send"))
    };
    let mut body = vec![tag];
    for field in fields {
        let field = field.as_ref();
        body.extend(length(field.len())?);
        body.extend(field);
    }
    to.write_all(&length(body.len())?)?;
    to.write_all(&body)?;
    to.flush()
}

fn read_frame(from: &mut impl Read, max: usize) -> io::Result<(u8, Vec<String>)> {
    let mut length = [0u8; 4];
    from.read_exact(&mut length)?;
    let length = u32::from_le_bytes(length) as usize;
    if length == 0 || length > max {
        return Err(invalid(format!("a frame of {length} bytes")));
    }
    let mut body = vec![0u8; length];
    from.read_exact(&mut body)?;

    let (&tag, mut rest) = body.split_first().expect("length is not zero");
    let mut fields = Vec::new();
    while !rest.is_empty() {
        let (size, tail) = rest
            .split_first_chunk::<4>()
            .ok_or_else(|| invalid("a truncated field length"))?;
        let size = u32::from_le_bytes(*size) as usize;
        if size > tail.len() {
            return Err(invalid("a field longer than its frame"));
        }
        let (field, tail) = tail.split_at(size);
        fields.push(
            String::from_utf8(field.to_vec()).map_err(|_| invalid("a field that is not UTF-8"))?,
        );
        rest = tail;
    }
    Ok((tag, fields))
}

#[cfg(pac_quickjs)]
pub use self::worker::serve_worker;

#[cfg(pac_quickjs)]
mod worker {
    use std::cell::RefCell;
    use std::io::{self, StdinLock, StdoutLock};
    use std::net::{IpAddr, Ipv4Addr};
    use std::process::ExitCode;
    use std::time::Duration;

    use super::*;

    thread_local! {
        static PARENT: RefCell<Option<(StdinLock<'static>, StdoutLock<'static>)>> =
            const { RefCell::new(None) };
    }

    /// Run one evaluation for a [`SubprocessEvaluator`] over standard input and output, then
    /// return. A worker program calls it as the first and only thing its `main` does.
    ///
    /// Exits with failure when the parent is not a [`SubprocessEvaluator`] of this release or
    /// hangs up; the parent reads that as a worker that produced no answer.
    pub fn serve_worker() -> ExitCode {
        let mut input = io::stdin().lock();
        let mut output = io::stdout().lock();
        let sandbox = confine();
        let request = write_header(&mut output)
            .and_then(|()| write_frame(&mut output, SANDBOX, &[sandbox]))
            .and_then(|()| read_header(&mut input))
            .and_then(|()| read_frame(&mut input, usize::MAX))
            .and_then(|frame| match frame {
                (EVALUATE, fields) if fields.len() == 6 => Ok(fields),
                _ => Err(invalid("the first frame is not a request")),
            })
            .and_then(|fields| Ok((policy(&fields)?, fields)));
        let Ok((policy, fields)) = request else {
            return ExitCode::FAILURE;
        };

        PARENT.set(Some((input, output)));
        let result =
            super::super::quickjs::run_raw(&fields[0], &fields[1], &fields[2], policy, None);
        let Some((_, mut output)) = PARENT.take() else {
            return ExitCode::FAILURE;
        };
        let sent = match result {
            Ok(raw) => write_frame(&mut output, DONE, &[raw]),
            Err(Error::PacEvaluation { reason }) => write_frame(&mut output, FAILED, &[reason]),
            Err(Error::PacInvalidResult { result }) => write_frame(&mut output, INVALID, &[result]),
            Err(error) => write_frame(&mut output, FAILED, &[error.to_string()]),
        };
        if sent.is_ok() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn confine() -> String {
        match super::seccomp::confine() {
            Ok(()) => SECCOMP.to_owned(),
            Err(error) => format!("the kernel refused the seccomp filter: {error}"),
        }
    }

    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    fn confine() -> String {
        "the worker has no sandbox on this platform".to_owned()
    }

    fn policy(fields: &[String]) -> io::Result<PacPolicy> {
        let bad = |what: &str| invalid(format!("an unreadable {what}"));
        let my_ip: IpAddr = fields[3].parse().map_err(|_| bad("myIpAddress"))?;
        let offset: i32 = fields[4].parse().map_err(|_| bad("UTC offset"))?;
        let mut policy = PacPolicy::new()
            .with_timeout(None)
            .with_my_ip_address(my_ip)
            .with_local_utc_offset(offset);
        if !fields[5].is_empty() {
            let (negative, digits) = match fields[5].strip_prefix('-') {
                Some(digits) => (true, digits),
                None => (false, fields[5].as_str()),
            };
            let nanos: u128 = digits.parse().map_err(|_| bad("clock"))?;
            let offset = Duration::new(
                u64::try_from(nanos / 1_000_000_000).map_err(|_| bad("clock"))?,
                (nanos % 1_000_000_000) as u32,
            );
            let now = if negative {
                UNIX_EPOCH.checked_sub(offset)
            } else {
                UNIX_EPOCH.checked_add(offset)
            };
            policy = policy.with_now(now.ok_or_else(|| bad("clock"))?);
        }
        Ok(policy)
    }

    pub(in crate::pac) fn ask_parent(host: &str) -> Option<Option<Ipv4Addr>> {
        PARENT.with_borrow_mut(|parent| {
            let (input, output) = parent.as_mut()?;
            let answer = write_frame(output, LOOKUP, &[host])
                .and_then(|()| read_frame(input, usize::MAX))
                .and_then(|frame| match frame {
                    (ANSWER, fields) if fields.len() == 1 && fields[0].is_empty() => Ok(None),
                    (ANSWER, fields) if fields.len() == 1 => fields[0]
                        .parse()
                        .map(Some)
                        .map_err(|_| invalid("an unreadable address")),
                    _ => Err(invalid("a reply that is not an answer")),
                });
            match answer {
                Ok(answer) => Some(answer),
                Err(_) => std::process::exit(1),
            }
        })
    }
}

#[cfg(pac_quickjs)]
pub(super) use self::worker::ask_parent;

#[cfg(all(
    pac_quickjs,
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod seccomp {
    use std::io;

    use libc::{
        BPF_ABS, BPF_JEQ, BPF_JGE, BPF_JMP, BPF_K, BPF_LD, BPF_RET, BPF_W, SECCOMP_RET_ALLOW,
        SECCOMP_RET_KILL_PROCESS, c_long, sock_filter, sock_fprog,
    };

    #[cfg(target_arch = "x86_64")]
    const ARCH: u32 = 0xC000_003E;
    #[cfg(target_arch = "aarch64")]
    const ARCH: u32 = 0xC000_00B7;

    const NR: u32 = 0;
    const ARCH_AT: u32 = 4;
    const fn argument(index: u32) -> u32 {
        16 + 8 * index
    }

    const ALLOWED: &[c_long] = &[
        libc::SYS_exit_group,
        libc::SYS_exit,
        libc::SYS_brk,
        libc::SYS_munmap,
        libc::SYS_mremap,
        libc::SYS_madvise,
        libc::SYS_mprotect,
        libc::SYS_futex,
        libc::SYS_rt_sigreturn,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigaction,
        libc::SYS_sigaltstack,
        libc::SYS_clock_gettime,
        libc::SYS_gettimeofday,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_time,
        libc::SYS_getrandom,
    ];

    const WITH_ARGUMENT: &[(c_long, u32, &[u32])] = &[
        (libc::SYS_read, 0, &[0]),
        (libc::SYS_write, 0, &[1, 2]),
        (libc::SYS_writev, 0, &[1, 2]),
        (libc::SYS_mmap, 4, &[u32::MAX]),
    ];

    fn statement(code: u32, k: u32) -> sock_filter {
        jump(code, k, 0, 0)
    }

    fn jump(code: u32, k: u32, jt: usize, jf: usize) -> sock_filter {
        let offset = |n: usize| u8::try_from(n).expect("a short filter");
        sock_filter {
            code: u16::try_from(code).expect("a BPF opcode"),
            jt: offset(jt),
            jf: offset(jf),
            k,
        }
    }

    pub(super) fn filter() -> Vec<sock_filter> {
        let load = |at: u32| statement(BPF_LD | BPF_W | BPF_ABS, at);
        let equal = |k: u32, jt: usize, jf: usize| jump(BPF_JMP | BPF_JEQ | BPF_K, k, jt, jf);
        let allow = statement(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
        let kill = statement(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);
        let mut program = vec![load(ARCH_AT), equal(ARCH, 1, 0), kill, load(NR)];
        if cfg!(target_arch = "x86_64") {
            program.extend([jump(BPF_JMP | BPF_JGE | BPF_K, 0x4000_0000, 0, 1), kill]);
        }
        for &call in ALLOWED {
            program.extend([equal(call as u32, 0, 1), allow]);
        }
        for &(call, index, values) in WITH_ARGUMENT {
            let count = values.len();
            program.extend([equal(call as u32, 0, count + 3), load(argument(index))]);
            for (position, &value) in values.iter().enumerate() {
                program.push(equal(value, count - position, 0));
            }
            program.extend([kill, allow]);
        }
        program.push(kill);
        program
    }

    pub(super) fn install(program: &[sock_filter]) -> io::Result<()> {
        let program = sock_fprog {
            len: u16::try_from(program.len()).expect("a short filter"),
            filter: program.as_ptr().cast_mut(),
        };
        // SAFETY: `prctl` takes plain integers here. `seccomp` reads `program`, which points
        // at a live slice of the length it names, and keeps its own copy.
        let result = unsafe {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            libc::syscall(
                libc::SYS_seccomp,
                libc::c_ulong::from(libc::SECCOMP_SET_MODE_FILTER),
                libc::SECCOMP_FILTER_FLAG_TSYNC,
                &raw const program,
            )
        };
        match result {
            0 => Ok(()),
            -1 => Err(io::Error::last_os_error()),
            thread => Err(io::Error::other(format!(
                "thread {thread} could not take the filter"
            ))),
        }
    }

    unsafe extern "C" {
        fn tzset();
    }

    pub(super) fn confine() -> io::Result<()> {
        // SAFETY: `tzset` reads the environment, which needs no other thread to write it
        // meanwhile; `serve_worker`, the only caller, is the first thing `main` does, before
        // any other thread exists.
        unsafe { tzset() };
        install(&filter())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::time::Duration;

    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn the_worker_limit_stays_under_a_lower_inherited_hard_limit() {
        let limit = WORKER_ADDRESS_SPACE_LIMIT as libc::rlim_t;
        assert_eq!(
            worker_address_space(limit / 2, limit / 2),
            (limit / 2, limit / 2)
        );
        let infinite = libc::RLIM_INFINITY;
        assert_eq!(worker_address_space(infinite, infinite), (limit, limit));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_worker_limit_stays_under_a_lower_inherited_soft_limit() {
        let limit = WORKER_ADDRESS_SPACE_LIMIT as libc::rlim_t;
        let infinite = libc::RLIM_INFINITY;
        assert_eq!(
            worker_address_space(limit / 4, infinite),
            (limit / 4, limit)
        );
        assert_eq!(
            worker_address_space(limit / 4, limit / 2),
            (limit / 4, limit / 2)
        );
    }

    fn from_worker(frames: &[(u8, &[&str])]) -> Vec<u8> {
        let confined: &[(u8, &[&str])] = &[(SANDBOX, &[SECCOMP])];
        from_unconfined(&[confined, frames].concat())
    }

    fn from_unconfined(frames: &[(u8, &[&str])]) -> Vec<u8> {
        let mut bytes = Vec::new();
        write_header(&mut bytes).unwrap();
        for (tag, fields) in frames {
            write_frame(&mut bytes, *tag, fields).unwrap();
        }
        bytes
    }

    fn talk(worker_said: Vec<u8>, policy: &PacPolicy) -> (Result<String, Error>, Vec<u8>) {
        talk_allowing(worker_said, policy, false)
    }

    fn talk_allowing(
        worker_said: Vec<u8>,
        policy: &PacPolicy,
        allow_unsandboxed: bool,
    ) -> (Result<String, Error>, Vec<u8>) {
        let mut sent = Vec::new();
        let request = evaluate_request("script", "http://example.net/", "example.net", policy);
        let result = converse(
            Cursor::new(worker_said),
            &mut sent,
            &request,
            policy,
            allow_unsandboxed,
        );
        (result, sent)
    }

    fn broken(result: Result<String, Error>) -> String {
        match result {
            Err(Error::PacEvaluation { reason }) => reason,
            other => panic!("expected a protocol failure, got {other:?}"),
        }
    }

    #[cfg(windows)]
    #[test]
    fn a_worker_starts_with_an_empty_environment() {
        let cmd = Path::new(&std::env::var_os("SystemRoot").unwrap()).join(r"System32\cmd.exe");
        let mut worker = Worker::start(&cmd).unwrap();
        let (mut input, mut output) = worker.pipes();
        input.write_all(b"set\r\nexit\r\n").unwrap();
        drop(input);
        let mut said = String::new();
        output.read_to_string(&mut said).unwrap();
        let mut names: Vec<&str> = said
            .lines()
            .filter_map(|line| line.split_once('=').map(|(name, _)| name))
            .filter(|name| !["COMSPEC", "PATHEXT", "PROMPT"].contains(name))
            .collect();
        names.sort_unstable();
        assert_eq!(names, ["SystemRoot"], "{said}");
    }

    #[test]
    fn an_answer_is_returned_raw_and_a_failure_as_an_evaluation_error() {
        let policy = PacPolicy::new();
        let (result, _) = talk(from_worker(&[(DONE, &["PROXY a:1; DIRECT"])]), &policy);
        assert_eq!(result.unwrap(), "PROXY a:1; DIRECT");
        let (result, _) = talk(from_worker(&[(FAILED, &["boom"])]), &policy);
        assert!(broken(result).contains("boom"));
    }

    #[test]
    fn a_lookup_is_answered_under_the_parent_policy() {
        let dns = PacPolicy::new().with_dns_resolution(true);
        for (policy, answer) in [
            (PacPolicy::new(), ""),
            (dns, ""),
            (dns.with_internal_addresses(true), "127.0.0.1"),
        ] {
            let said = from_worker(&[(LOOKUP, &["127.0.0.1"]), (DONE, &["DIRECT"])]);
            let (result, sent) = talk(said, &policy);
            assert_eq!(result.unwrap(), "DIRECT");
            let mut sent = Cursor::new(sent);
            read_header(&mut sent).unwrap();
            assert_eq!(read_frame(&mut sent, usize::MAX).unwrap().0, EVALUATE);
            assert_eq!(
                read_frame(&mut sent, usize::MAX).unwrap(),
                (ANSWER, vec![answer.to_owned()]),
                "{policy:?}"
            );
        }
    }

    #[test]
    fn a_worker_that_breaks_the_protocol_is_an_evaluation_error() {
        let policy = PacPolicy::new();
        broken(talk(b"Microsoft Windows\r\n".to_vec(), &policy).0);
        let mut other = MAGIC.to_vec();
        other.extend((VERSION + 1).to_le_bytes());
        assert!(broken(talk(other, &policy).0).contains(&(VERSION + 1).to_string()));
        broken(talk(from_unconfined(&[(DONE, &["DIRECT"])]), &policy).0);
        assert!(!broken(talk(from_worker(&[]), &policy).0).is_empty());
        let mut huge = from_worker(&[]);
        huge.extend(u32::MAX.to_le_bytes());
        assert!(broken(talk(huge, &policy).0).contains("4294967295 bytes"));
        let mut cut = from_worker(&[(DONE, &["DIRECT"])]);
        cut.pop();
        assert!(!broken(talk(cut, &policy).0).is_empty());
        for said in [
            from_worker(&[(9, &["x"])]),
            from_worker(&[(EVALUATE, &["x"])]),
            from_worker(&[(DONE, &["a", "b"])]),
        ] {
            broken(talk(said, &policy).0);
        }
        let mut bytes = from_worker(&[]);
        write_frame(&mut bytes, DONE, &[[0xffu8]]).unwrap();
        broken(talk(bytes, &policy).0);
    }

    #[test]
    fn an_unconfined_worker_gets_the_script_only_when_allowed() {
        let policy = PacPolicy::new();
        let said = from_unconfined(&[(SANDBOX, &["no sandbox here"]), (DONE, &["DIRECT"])]);

        let (result, sent) = talk(said.clone(), &policy);
        match result {
            Err(Error::Io { source, .. }) => {
                assert_eq!(source.kind(), io::ErrorKind::PermissionDenied);
                assert!(source.to_string().contains("no sandbox here"), "{source}");
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
        let mut header = Vec::new();
        write_header(&mut header).unwrap();
        assert_eq!(sent, header);

        let (result, sent) = talk_allowing(said, &policy, true);
        assert_eq!(result.unwrap(), "DIRECT");
        let mut sent = Cursor::new(sent);
        read_header(&mut sent).unwrap();
        assert_eq!(read_frame(&mut sent, usize::MAX).unwrap().0, EVALUATE);
    }

    #[cfg(all(
        pac_quickjs,
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn the_seccomp_filter_kills_every_call_it_does_not_allow() {
        let program = seccomp::filter();
        let status_after = |call: &dyn Fn()| {
            // SAFETY: the forked child is single-threaded. `install` allocates only when a
            // thread other than the caller refuses the filter, which a single thread cannot
            // reach; the rest is raw system calls, and the child leaves through `_exit`.
            unsafe {
                let pid = libc::fork();
                assert!(pid >= 0, "{}", io::Error::last_os_error());
                if pid == 0 {
                    if seccomp::install(&program).is_err() {
                        libc::_exit(2);
                    }
                    call();
                    libc::_exit(0);
                }
                let mut status = 0;
                assert_eq!(libc::waitpid(pid, &mut status, 0), pid);
                status
            }
        };
        let survives =
            |status: libc::c_int| libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0;
        let killed = |status: libc::c_int| {
            libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGSYS
        };
        let null = std::ptr::null_mut::<libc::c_void>();

        let allowed: [&dyn Fn(); 4] = [
            &|| {},
            // SAFETY: the buffer is null with a zero length, so nothing is read into it.
            &|| unsafe {
                libc::syscall(libc::SYS_read, 0, null, 0);
            },
            // SAFETY: the buffer is null with a zero length, so nothing is written from it.
            &|| unsafe {
                libc::syscall(libc::SYS_write, 2, null, 0);
            },
            // SAFETY: null is only an address hint, and the new mapping is never touched.
            &|| unsafe {
                libc::syscall(
                    libc::SYS_mmap,
                    null,
                    4096,
                    libc::PROT_READ,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                );
            },
        ];
        for (index, call) in allowed.into_iter().enumerate() {
            let status = status_after(call);
            assert!(survives(status), "allowed call {index}: status {status:#x}");
        }

        let refused: [&dyn Fn(); 5] = [
            // SAFETY: the call takes no pointer.
            &|| unsafe {
                libc::syscall(libc::SYS_getpid);
            },
            // SAFETY: the path is a NUL-terminated literal that outlives the call.
            &|| unsafe {
                libc::syscall(
                    libc::SYS_openat,
                    libc::AT_FDCWD,
                    c"/".as_ptr(),
                    libc::O_RDONLY,
                );
            },
            // SAFETY: the call takes no pointer.
            &|| unsafe {
                libc::syscall(libc::SYS_socket, libc::AF_INET, libc::SOCK_STREAM, 0);
            },
            // SAFETY: the buffer is null with a zero length, so nothing is written from it.
            &|| unsafe {
                libc::syscall(libc::SYS_write, 3, null, 0);
            },
            // SAFETY: null is only an address hint, and a mapping, if one is made, is never
            // touched.
            &|| unsafe {
                libc::syscall(
                    libc::SYS_mmap,
                    null,
                    4096,
                    libc::PROT_READ,
                    libc::MAP_PRIVATE,
                    0,
                    0,
                );
            },
        ];
        for (index, call) in refused.into_iter().enumerate() {
            let status = status_after(call);
            assert!(killed(status), "refused call {index}: status {status:#x}");
        }
    }

    #[test]
    fn a_pinned_clock_before_the_epoch_is_sent_signed() {
        let policy = PacPolicy::new().with_now(UNIX_EPOCH - Duration::from_millis(1500));
        let request = evaluate_request("", "", "", &policy);
        assert_eq!(request[5], b"-1500000000");
    }
}
