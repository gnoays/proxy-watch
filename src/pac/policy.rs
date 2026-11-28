use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::time::{Duration, SystemTime};

pub const DEFAULT_PAC_TIMEOUT: Duration = Duration::from_secs(5);

/// Limits for PAC evaluation (`pac-quickjs` and `pac-subprocess`). The native resolvers hand
/// the script to the OS and ignore them.
///
/// Defaults: no DNS, drop internal answers, `myIpAddress()` → `127.0.0.1`, 5 s timeout.
/// `QuickJsEvaluator` interrupts the script at the deadline, and bounds the heap and the
/// native stack, the parser's included, with fixed limits of its own.
///
/// [`local_utc_offset`](Self::local_utc_offset) defaults to 0, so `weekdayRange`, `dateRange`
/// and `timeRange` use GMT with or without `"GMT"`.
/// [`with_local_utc_offset`](Self::with_local_utc_offset) shifts them; a fixed offset does
/// not follow DST. The offset and [`with_now`](Self::with_now) apply to those three functions
/// only. The script's own `Date` reads the real clock and the host's time zone, so a script
/// can learn the host's UTC offset.
///
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacPolicy {
    resolve_dns: bool,
    allow_internal_addresses: bool,
    my_ip_address: Option<IpAddr>,
    timeout: Option<Duration>,
    local_utc_offset: i32,
    now: Option<SystemTime>,
}

impl Default for PacPolicy {
    fn default() -> Self {
        Self {
            resolve_dns: false,
            allow_internal_addresses: false,
            my_ip_address: None,
            timeout: Some(DEFAULT_PAC_TIMEOUT),
            local_utc_offset: 0,
            now: None,
        }
    }
}

impl PacPolicy {
    /// The default policy: no DNS, no internal addresses, no real local IP, 5 s budget.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Allow `dnsResolve`, `isResolvable` and `isInNet` to perform name resolution.
    ///
    /// With the default `false`, `dnsResolve` returns `null` and no DNS query is made.
    #[must_use]
    pub fn with_dns_resolution(mut self, enabled: bool) -> Self {
        self.resolve_dns = enabled;
        self
    }

    /// Allow answers in internal space (loopback, RFC 1918, link-local, CGNAT, … and the
    /// IPv4-mapped spelling of those). Default `false` drops them.
    ///
    /// `dnsResolve` returns only IPv4, so this flag does not see a native IPv6 answer such
    /// as a ULA. IP literals in the script are not filtered.
    #[must_use]
    pub fn with_internal_addresses(mut self, allowed: bool) -> Self {
        self.allow_internal_addresses = allowed;
        self
    }

    /// Set the address `myIpAddress()` reports. Unset → `127.0.0.1` (no auto-discovery).
    #[must_use]
    pub fn with_my_ip_address(mut self, address: IpAddr) -> Self {
        self.my_ip_address = Some(address);
        self
    }

    /// Wall-clock budget, or `None` to remove it (blocks the caller if the script hangs).
    ///
    /// `Some(Duration::ZERO)` is a zero budget: every evaluation returns
    /// [`Error::PacTimeout`](crate::Error::PacTimeout). Zero is refused rather than read as
    /// unlimited, as `WinHttpPacResolver::with_timeout` refuses it when called (unlinked: it
    /// exists only under `pac-windows-native` on Windows).
    ///
    /// `QuickJsEvaluator` returns at the deadline and interrupts the script when it next runs
    /// bytecode or a regular expression. Its thread stays busy while the script is inside a
    /// host function (`dnsResolve` with DNS on) or a built-in that does not check for the
    /// interrupt, such as a long `String.prototype.indexOf`.
    ///
    /// Evaluation threads are limited process-wide to the number of cores, at least 4. A
    /// `QuickJsEvaluator` thread still busy at its timeout gives its slot back and counts
    /// against a separate overdue limit of the same size; past that limit it holds its slot
    /// until its script ends. When all slots are taken, a call waits within the same budget
    /// and then returns
    /// [`Error::PacSaturated`](crate::Error::PacSaturated) without running the script. Run
    /// untrusted scripts in a process the caller can kill (`pac-subprocess`). With `None`, the
    /// in-process engine runs on the calling thread without a slot. `SubprocessEvaluator`
    /// still takes a slot, and waits for the slot and for its worker without a limit.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.timeout = timeout;
        self
    }

    /// Seconds from UTC treated as "local" for date/time predicates (default 0 = GMT).
    #[must_use]
    pub fn with_local_utc_offset(mut self, seconds: i32) -> Self {
        self.local_utc_offset = seconds;
        self
    }

    /// Pin the clock the time-dependent host functions see.
    ///
    /// Intended for tests and for reproducing a routing decision after the fact.
    #[must_use]
    pub fn with_now(mut self, now: SystemTime) -> Self {
        self.now = Some(now);
        self
    }

    #[must_use]
    pub fn resolve_dns(&self) -> bool {
        self.resolve_dns
    }

    #[must_use]
    pub fn allow_internal_addresses(&self) -> bool {
        self.allow_internal_addresses
    }

    /// The address `myIpAddress()` reports, or `127.0.0.1` when unset.
    #[must_use]
    pub fn my_ip_address(&self) -> IpAddr {
        self.my_ip_address
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
    }

    #[must_use]
    pub fn timeout(&self) -> Option<Duration> {
        self.timeout
    }

    #[must_use]
    pub fn local_utc_offset(&self) -> i32 {
        self.local_utc_offset
    }

    #[must_use]
    pub fn now(&self) -> Option<SystemTime> {
        self.now
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_budget_is_five_seconds_and_not_the_absence_of_one() {
        assert_eq!(PacPolicy::new().timeout(), Some(DEFAULT_PAC_TIMEOUT));
    }

    #[test]
    fn the_default_clock_is_the_real_one() {
        assert_eq!(PacPolicy::new().now(), None);
    }

    #[test]
    fn removing_the_budget_is_a_request_the_builder_honours() {
        assert_eq!(PacPolicy::new().with_timeout(None).timeout(), None);
        assert_eq!(
            PacPolicy::new()
                .with_timeout(Some(Duration::ZERO))
                .timeout(),
            Some(Duration::ZERO)
        );
    }
}
