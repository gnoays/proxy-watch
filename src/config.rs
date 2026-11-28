use std::time::SystemTime;

use crate::diagnostic::RejectedValue;
use crate::env::ProxyEnv;
use crate::settings::{Effective, SourceRecord};

/// Which store a [`SourceRecord`] was read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ProxyConfigSource {
    /// Per-user WinINet settings for the active connection. While a VPN connection is up,
    /// these are the VPN connection's proxy settings. When the account has none, the LAN
    /// values under `HKCU\…\Internet Settings`, which are then the correct answer.
    Registry,
    /// Group policy `HKLM\Software\Policies\…\Internet Settings`. In
    /// [`sources`](ProxyConfig::sources), never first: Windows does not read these proxy
    /// values from that key.
    GroupPolicy,
    /// WinHTTP machine defaults (`netsh winhttp set proxy`). In
    /// [`sources`](ProxyConfig::sources), never first: Windows services that use WinHTTP
    /// read this store; per-user settings do not.
    WinHttpDefault,
    /// macOS `Setup:/Network/Global/Proxies`; in force only when there is no `State:` scope.
    SystemConfigurationSetup,
    /// macOS `State:/Network/Global/Proxies` (in effect; used over `Setup:` when both exist).
    ///
    /// Only the top-level proxy keys are read. A split-tunnel VPN's proxy for its
    /// `SupplementalMatchDomains` sits in the nested `__SUPPLEMENTAL__` dictionary, so a host
    /// in such a domain gets the primary service's answer.
    SystemConfigurationState,
    /// GNOME `org.gnome.system.proxy`.
    GSettings,
    /// KDE `kioslaverc`.
    Kioslaverc,
    /// The environment under the variable names a `kioslaverc` with `ProxyType = 4` chose
    /// (`httpProxy=MY_HTTP_VAR` names the variable). Has the same precedence as `kioslaverc`.
    KioslavercEnv,
    /// XDG portal resolver. Its static proxies carry empty
    /// [`BypassRules`](crate::BypassRules), as the portal applies the bypass itself. The lookup
    /// names a fixed probe host. If the portal uses PAC, the result is for the probe
    /// host, not for your host.
    Portal,
    /// Process environment under the `*_proxy` convention ([`ProxyEnv`](crate::ProxyEnv)).
    Env,
    /// Android's `ConnectivityManager.getDefaultProxy()`; its bypass list is read with
    /// `java.net.ProxySelector`'s rules.
    ConnectivityManager,
    /// iOS active network proxy settings from `CFNetworkCopySystemProxySettings()`.
    CfNetworkSystemSettings,
    /// Explicit configuration provided directly by the caller.
    Caller,
    /// The LAN values under `HKCU\…\Internet Settings`, read in place of
    /// [`Registry`](Self::Registry) because the per-user call failed. They may differ from
    /// the active connection's settings, such as a VPN's.
    RegistryLan,
}

impl ProxyConfigSource {
    /// The kebab-case name, such as `"group-policy"`, that the bindings report.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Registry => "registry",
            Self::GroupPolicy => "group-policy",
            Self::WinHttpDefault => "winhttp-default",
            Self::SystemConfigurationSetup => "system-configuration-setup",
            Self::SystemConfigurationState => "system-configuration-state",
            Self::GSettings => "gsettings",
            Self::Kioslaverc => "kioslaverc",
            Self::KioslavercEnv => "kioslaverc-env",
            Self::Portal => "portal",
            Self::Env => "env",
            Self::ConnectivityManager => "connectivity-manager",
            Self::CfNetworkSystemSettings => "cfnetwork-system-settings",
            Self::Caller => "caller",
            Self::RegistryLan => "registry-lan",
        }
    }

    /// The store this source reads, which is also the unit of its change notification.
    #[must_use]
    pub fn store(self) -> ProxyStore {
        match self {
            Self::Registry | Self::RegistryLan => ProxyStore::Registry,
            Self::GroupPolicy => ProxyStore::GroupPolicy,
            Self::WinHttpDefault => ProxyStore::WinHttpDefault,
            Self::SystemConfigurationSetup | Self::SystemConfigurationState => {
                ProxyStore::SystemConfiguration
            }
            Self::GSettings => ProxyStore::GSettings,
            Self::Kioslaverc | Self::KioslavercEnv => ProxyStore::Kioslaverc,
            Self::Portal => ProxyStore::Portal,
            Self::Env => ProxyStore::Env,
            Self::ConnectivityManager => ProxyStore::ConnectivityManager,
            Self::CfNetworkSystemSettings => ProxyStore::CfNetworkSystemSettings,
            Self::Caller => ProxyStore::Caller,
        }
    }
}

/// A store as one change-notification route watches it ([`ProxyConfigSource::store`]).
///
/// [`Registry`](Self::Registry) covers [`ProxyConfigSource::RegistryLan`],
/// [`SystemConfiguration`](Self::SystemConfiguration) covers both macOS scopes, and
/// [`Kioslaverc`](Self::Kioslaverc) covers [`ProxyConfigSource::KioslavercEnv`]: the
/// variables a `kioslaverc` names are read once and not watched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ProxyStore {
    Registry,
    GroupPolicy,
    WinHttpDefault,
    SystemConfiguration,
    GSettings,
    Kioslaverc,
    Portal,
    Env,
    ConnectivityManager,
    CfNetworkSystemSettings,
    Caller,
}

impl ProxyStore {
    /// The kebab-case name, such as `"system-configuration"`, that the bindings report.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Registry => "registry",
            Self::GroupPolicy => "group-policy",
            Self::WinHttpDefault => "winhttp-default",
            Self::SystemConfiguration => "system-configuration",
            Self::GSettings => "gsettings",
            Self::Kioslaverc => "kioslaverc",
            Self::Portal => "portal",
            Self::Env => "env",
            Self::ConnectivityManager => "connectivity-manager",
            Self::CfNetworkSystemSettings => "cfnetwork-system-settings",
            Self::Caller => "caller",
        }
    }
}

/// Point-in-time system proxy snapshot: one [`SourceRecord`] per store that was read, in
/// descending precedence. The first is the one in force, and [`effective`](Self::effective)
/// is its single answer (Direct without one). [`PartialEq`] compares `sources` and
/// `unreadable` and ignores `captured_at`.
///
/// A record holds every setting its store switches on, side by side
/// ([`ProxySettings`](crate::ProxySettings)). Windows' per-user settings with "Automatically
/// detect settings" on, a setup script and a static proxy fill all three slots: the platform
/// tries discovery first, the script next and the static proxy last. `effective` names only
/// discovery; the record keeps the rest, and a watcher reports a change to any of them.
///
/// ```
/// # use proxy_watch::{ProxyConfig, ProxyConfigSource, SourceRecord};
/// # use std::time::SystemTime;
/// let a = ProxyConfig::from_records(vec![SourceRecord::direct(ProxyConfigSource::Registry)]);
/// let mut b = a.clone();
/// b.captured_at = SystemTime::UNIX_EPOCH;
/// assert_eq!(a, b);
/// ```
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ProxyConfig {
    /// Highest precedence first. The first is the store in force.
    pub sources: Vec<SourceRecord>,
    /// Stores that failed to read and are missing from `sources`. The read still succeeds,
    /// so a missing source here is a failure rather than an unset store.
    pub unreadable: Vec<ProxyConfigSource>,
    /// Capture time; excluded from equality.
    pub captured_at: SystemTime,
}

impl ProxyConfig {
    /// Build a snapshot from records in descending precedence, stamped with now.
    #[must_use]
    pub fn from_records(sources: Vec<SourceRecord>) -> Self {
        Self {
            sources,
            unreadable: Vec::new(),
            captured_at: SystemTime::now(),
        }
    }

    /// Set [`unreadable`](Self::unreadable), replacing the list.
    #[must_use]
    pub fn with_unreadable(mut self, unreadable: Vec<ProxyConfigSource>) -> Self {
        self.unreadable = unreadable;
        self
    }

    #[must_use]
    pub fn direct() -> Self {
        Self::from_records(Vec::new())
    }

    #[must_use]
    pub fn primary(&self) -> Option<&SourceRecord> {
        self.sources.first()
    }

    /// The setting in force of the store in force ([`SourceRecord::effective`]), or
    /// [`Direct`](Effective::Direct) with no source.
    ///
    /// `resolve` reads this. A client that tries more than one setting
    /// reads [`primary`](Self::primary) instead.
    #[must_use]
    pub fn effective(&self) -> Effective<'_> {
        self.primary()
            .map_or(Effective::Direct, SourceRecord::effective)
    }

    /// Every value this snapshot's stores held and dropped, once each, in the order of
    /// [`sources`](Self::sources) ([`SourceRecord::rejected_all`]). Like `sources`, it covers
    /// every store that was read, the one in force or not, and [`with_env`](Self::with_env)
    /// keeps it.
    #[must_use]
    pub fn rejected(&self) -> Vec<&RejectedValue> {
        let mut values: Vec<&RejectedValue> = Vec::new();
        for value in self.sources.iter().flat_map(SourceRecord::rejected_all) {
            if !values.contains(&value) {
                values.push(value);
            }
        }
        values
    }

    #[must_use]
    pub fn source(&self, source: ProxyConfigSource) -> Option<&SourceRecord> {
        self.sources.iter().find(|record| record.source == source)
    }

    /// Fold the process environment in as one more source, ranked by `precedence`.
    ///
    /// The environment replaces the OS settings as a whole, not per scheme. With only
    /// `http_proxy` set, an https request goes direct and does not use the OS https proxy
    /// (`all_proxy` covers schemes without a variable of their own). A `no_proxy` alone
    /// counts as configured, and under [`BeforeSystem`](EnvPrecedence::BeforeSystem) it
    /// takes precedence over the OS proxy.
    ///
    /// A malformed value ranks like a valid one. Once the environment is in force, a request
    /// for the scheme whose variable could not be read returns
    /// [`Error::ProxyEntryUnusable`](crate::Error::ProxyEntryUnusable) instead of falling
    /// back to the OS settings or going direct. A `no_proxy` whose every entry is malformed
    /// also counts as configured; it names no proxy, so every scheme goes direct.
    ///
    /// An environment for which [`ProxyEnv::is_configured`] is `false` leaves `self`
    /// unchanged. [`captured_at`](Self::captured_at) becomes the older of the two read times.
    ///
    /// Each call adds one record. [`BeforeSystem`](EnvPrecedence::BeforeSystem) puts it in
    /// front of every source; [`AfterSystem`](EnvPrecedence::AfterSystem) puts it behind every
    /// source other than [`ProxyConfigSource::Env`] and in front of the environment records
    /// already behind them. Between environment records, the later call ranks first.
    ///
    /// ```
    /// # use proxy_watch::{Effective, EnvPrecedence, ProxyConfig, ProxyConfigSource, ProxyEnv, SourceRecord};
    /// let env = ProxyEnv::from_vars([("http_proxy", "http://env.corp:3128")]).unwrap();
    /// let os = ProxyConfig::from_records(vec![SourceRecord::direct(ProxyConfigSource::Registry)]);
    ///
    /// let merged = os.with_env(&env, EnvPrecedence::BeforeSystem);
    /// assert!(matches!(merged.effective(), Effective::Manual(_)));
    /// assert_eq!(merged.sources.len(), 2);
    /// assert!(merged.source(ProxyConfigSource::Registry).is_some());
    /// ```
    #[must_use]
    pub fn with_env(mut self, env: &ProxyEnv, precedence: EnvPrecedence) -> Self {
        if !env.is_configured() {
            return self;
        }
        let at = match precedence {
            EnvPrecedence::BeforeSystem => 0,
            EnvPrecedence::AfterSystem => self
                .sources
                .iter()
                .rposition(|record| record.source != ProxyConfigSource::Env)
                .map_or(0, |last_os| last_os + 1),
        };
        self.sources.insert(at, env.to_record());
        self.captured_at = self.captured_at.min(env.captured_at());
        self
    }
}

/// Where the process environment ranks against the OS settings in
/// [`ProxyConfig::with_env`]. To ignore the environment, do not call it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum EnvPrecedence {
    /// The environment takes precedence over every OS source, like a client that checks
    /// `*_proxy` first.
    BeforeSystem,
    /// The OS settings take precedence. The environment is used only when the snapshot has
    /// no source other than [`ProxyConfigSource::Env`]. This is not per scheme: any OS
    /// source decides every scheme, including one that answers
    /// [`Direct`](crate::Effective::Direct) and a [`ProxyConfigSource::Caller`] record.
    ///
    /// Whether an unchanged store counts as a source depends on the backend. Windows reports
    /// a per-user record even with no proxy set. An unset Linux desktop store is not a
    /// source, so the environment is used.
    ///
    /// The environment is still added to [`sources`](ProxyConfig::sources) when it is not
    /// effective.
    AfterSystem,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self::direct()
    }
}

impl PartialEq for ProxyConfig {
    fn eq(&self, other: &Self) -> bool {
        self.sources == other.sources && self.unreadable == other.unreadable
    }
}

impl Eq for ProxyConfig {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::{ManualProxy, PacSource, ProxySettings};

    #[test]
    fn the_first_record_decides_and_the_rest_keep_their_provenance() {
        let config = ProxyConfig::from_records(vec![
            SourceRecord::direct(ProxyConfigSource::GroupPolicy),
            SourceRecord::auto_detect(ProxyConfigSource::Registry),
        ]);
        assert_eq!(config.effective(), crate::Effective::Direct);
        let read: Vec<_> = config
            .sources
            .iter()
            .map(|record| (record.source, record.effective()))
            .collect();
        assert_eq!(
            read,
            [
                (ProxyConfigSource::GroupPolicy, crate::Effective::Direct),
                (ProxyConfigSource::Registry, crate::Effective::AutoDetect),
            ]
        );
    }

    #[test]
    fn a_source_that_could_not_be_read_is_not_the_same_snapshot_as_one_that_was_absent() {
        let complete = ProxyConfig::from_records(vec![crate::SourceRecord::direct(
            ProxyConfigSource::Registry,
        )]);
        let degraded = complete
            .clone()
            .with_unreadable(vec![ProxyConfigSource::GroupPolicy]);
        assert_eq!(complete.sources, degraded.sources);
        assert_ne!(complete, degraded);
    }

    fn static_proxy(server: &str) -> ManualProxy {
        ManualProxy::new(
            crate::parse::proxy_server(server),
            crate::BypassRules::new(),
        )
    }

    fn auto_detect_over(manual: Option<ManualProxy>) -> ProxyConfig {
        let settings = ProxySettings {
            auto_detect: true,
            manual,
            ..ProxySettings::default()
        };
        ProxyConfig::from_records(vec![SourceRecord::new(
            ProxyConfigSource::Registry,
            settings,
        )])
    }

    #[test]
    fn a_change_to_a_setting_after_the_first_is_a_different_snapshot() {
        let auto = auto_detect_over(None);
        let one = auto_detect_over(Some(static_proxy("one.example:8080")));
        let two = auto_detect_over(Some(static_proxy("two.example:8080")));
        assert_eq!(one.effective(), crate::Effective::AutoDetect);
        assert_ne!(auto, one);
        assert_ne!(one, two);
    }

    #[test]
    fn an_environment_that_wins_goes_first_and_keeps_the_os_record_whole() {
        let mut os = auto_detect_over(Some(static_proxy("os.example:8080")));
        os.sources[0].settings.pac = Some(PacSource::Url(
            url::Url::parse("http://pac.example/proxy.pac").unwrap(),
        ));
        let env = ProxyEnv::from_vars([("http_proxy", "http://env.example:3128")]).unwrap();

        let before = os.clone().with_env(&env, EnvPrecedence::BeforeSystem);
        assert_eq!(before.primary().unwrap().source, ProxyConfigSource::Env);
        assert_eq!(before.source(ProxyConfigSource::Registry), os.primary());

        let after = os.clone().with_env(&env, EnvPrecedence::AfterSystem);
        assert_eq!(after.primary(), os.primary());
    }

    #[test]
    fn rejected_lists_every_drop_once_wherever_it_is_held() {
        use crate::diagnostic::{RejectionKind, RejectionSource};

        let store_wide = RejectedValue::new(
            RejectionKind::UnsupportedMapping,
            RejectionSource::Kioslaverc("ProxyType".to_owned()),
            "9",
        );
        let first = SourceRecord::new(ProxyConfigSource::Kioslaverc, ProxySettings::default())
            .with_rejected(vec![store_wide.clone()]);
        let second = crate::parse::windows_manual(
            ProxyConfigSource::Env,
            "http=h:-1;https=ok:8080",
            "bad host:x",
        );
        let config = ProxyConfig::from_records(vec![first.clone(), second]);
        let inputs: Vec<&str> = config
            .rejected()
            .iter()
            .map(|value| value.redacted_input())
            .collect();
        assert_eq!(inputs[..2], ["9", "http=h:-1"]);
        assert_eq!(
            inputs.len(),
            3,
            "the bypass entry is listed too: {inputs:?}"
        );

        let twice = ProxyConfig::from_records(vec![first.clone(), first.clone()]);
        assert_eq!(twice.rejected().len(), 1);

        let clean = SourceRecord::new(ProxyConfigSource::Kioslaverc, ProxySettings::default());
        assert_ne!(
            ProxyConfig::from_records(vec![clean]),
            ProxyConfig::from_records(vec![first]),
        );
    }

    #[test]
    fn no_records_means_direct() {
        let config = ProxyConfig::from_records(Vec::new());
        assert_eq!(config.effective(), crate::Effective::Direct);
        assert!(config.sources.is_empty());
        assert_eq!(config.primary(), None);
    }

    #[test]
    fn a_manual_slot_answers_as_manual_when_nothing_comes_before_it() {
        let settings = ProxySettings {
            manual: Some(static_proxy("proxy.corp:8080")),
            ..ProxySettings::default()
        };
        let config =
            ProxyConfig::from_records(vec![SourceRecord::new(ProxyConfigSource::Caller, settings)]);
        assert!(matches!(config.effective(), crate::Effective::Manual(_)));
    }
}
