use std::collections::{BTreeMap, HashMap};
use std::fmt;

use url::Url;

use crate::bypass::BypassRules;
use crate::config::ProxyConfigSource;
use crate::diagnostic::RejectedValue;
use crate::endpoint::{ProxyEntry, Scheme};

/// A setup script a store configures.
///
/// [`Debug`] prints a URL minus its userinfo, and a script as length plus hash.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PacSource {
    Url(Url),
    Inline(String),
    /// A script setting the platform acts on and this crate cannot follow, such as a PAC URL
    /// that does not parse. The value is the record, also listed in
    /// [`SourceRecord::rejected`]. Discovery comes before it and it comes before the static
    /// proxies ([`SourceRecord::effective`]). When it is in force,
    /// `resolve` fails with
    /// [`Error::PacUnusable`](crate::Error::PacUnusable) for every URL with a host, loopback
    /// included; a hostless URL resolves direct. No static proxy is used in the script's
    /// place.
    Unusable(RejectedValue),
}

impl fmt::Debug for PacSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PacSource::Url(url) => f
                .debug_tuple("Url")
                .field(&format_args!("{}", crate::util::MaskedUrl(url)))
                .finish(),
            PacSource::Inline(script) => f
                .debug_struct("Inline")
                .field("len", &script.len())
                .field(
                    "fnv1a",
                    &format_args!("{:016x}", crate::util::fnv1a(script.as_bytes())),
                )
                .finish(),
            PacSource::Unusable(value) => f.debug_tuple("Unusable").field(value).finish(),
        }
    }
}

/// Static per-scheme proxies and the bypass rules that go with them.
///
/// The bypass rules apply to these proxies only, not to a script's answer.
///
/// An [`Unusable`](ProxyEntry::Unusable) entry is a copy of a record in
/// [`SourceRecord::rejected`], placed where a lookup finds it
/// ([`SourceRecord::with_rejected`]).
///
/// [`Debug`] prints `per_scheme` sorted in [`Scheme`]'s declaration order: a `HashMap`'s
/// order is seeded per instance, so the same configuration would print differently on each
/// run.
#[derive(Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ManualProxy {
    pub per_scheme: HashMap<Scheme, ProxyEntry>,
    pub bypass: BypassRules,
}

fn first_answer<'a>(chain: impl IntoIterator<Item = &'a ProxyEntry>) -> Option<&'a ProxyEntry> {
    let mut dropped = None;
    for entry in chain {
        match entry {
            ProxyEntry::Unusable(_) => dropped = dropped.or(Some(entry)),
            _ => return Some(entry),
        }
    }
    dropped
}

impl ManualProxy {
    #[must_use]
    pub fn new(per_scheme: HashMap<Scheme, ProxyEntry>, bypass: BypassRules) -> Self {
        Self { per_scheme, bypass }
    }

    pub(crate) fn names_a_proxy(&self) -> bool {
        self.per_scheme.values().any(|entry| !entry.is_disabled())
    }

    pub(crate) fn with_drops(
        mut per_scheme: HashMap<Scheme, ProxyEntry>,
        bypass: BypassRules,
        rejected: &[RejectedValue],
    ) -> Self {
        copy_drops(&mut per_scheme, rejected);
        Self::new(per_scheme, bypass)
    }

    /// Entry for `scheme`. A concrete scheme's entry is used before [`Scheme::All`]; `All`
    /// has no fallback. `None` with no entry; `Some(Disabled)` stops the lookup before `All`.
    /// [`Unusable`](ProxyEntry::Unusable) does not: a drop is the last resort, so a working
    /// `All` is returned, and the record is returned only when no other entry covers
    /// `scheme`. Backends fill the map before this method reads it: a SOCKS proxy that the
    /// store applies to every scheme is copied to each scheme without an entry and to `All`.
    ///
    /// ```
    /// # use proxy_watch::{parse, BypassRules, ManualProxy, ProxyEntry, Scheme};
    /// let manual = ManualProxy::new(parse::proxy_server("http=a:8080;https=b:8443"), BypassRules::new());
    /// let http = manual.entry_for(Scheme::Http).and_then(ProxyEntry::endpoint);
    /// assert_eq!(http.unwrap().port, 8080);
    /// // No `ftp=` and no catch-all entry: nothing applies.
    /// assert!(manual.entry_for(Scheme::Ftp).is_none());
    /// ```
    #[must_use]
    pub fn entry_for(&self, scheme: Scheme) -> Option<&ProxyEntry> {
        first_answer(
            [scheme, Scheme::All]
                .into_iter()
                .filter_map(|scheme| self.per_scheme.get(&scheme)),
        )
    }

    /// Entry for `ws`/`wss`: socks → https → http (RFC 6455 §4.1.3),
    /// then `all`: a step this crate adds.
    ///
    /// Unlike [`entry_for`](Self::entry_for), an intermediate `Disabled` does not stop the
    /// chain; only a terminal [`Scheme::All`] is returned as-is.
    /// An intermediate [`Unusable`](ProxyEntry::Unusable) does not stop it either; the
    /// earliest one is returned when no other step has an entry.
    ///
    /// ```
    /// # use proxy_watch::{parse, BypassRules, ManualProxy, ProxyEntry, Scheme};
    /// // Only `socks=` and `http=`: the WebSocket chain prefers the SOCKS proxy.
    /// let manual = ManualProxy::new(parse::proxy_server("http=h:80;socks=s:1080"), BypassRules::new());
    /// let socks = manual.websocket_entry().and_then(ProxyEntry::endpoint);
    /// assert_eq!(socks.unwrap().authority(), "s:1080");
    ///
    /// // `https` switched off: the chain goes on to `http`, where an `https` request
    /// // would stop.
    /// let mut per_scheme = parse::proxy_server("http=h:80");
    /// per_scheme.insert(Scheme::Https, ProxyEntry::Disabled);
    /// let manual = ManualProxy::new(per_scheme, BypassRules::new());
    /// let http = manual.websocket_entry().and_then(ProxyEntry::endpoint);
    /// assert_eq!(http.unwrap().authority(), "h:80");
    /// ```
    #[must_use]
    pub fn websocket_entry(&self) -> Option<&ProxyEntry> {
        let configured = |scheme: Scheme| match self.per_scheme.get(&scheme) {
            entry @ Some(ProxyEntry::Use(_) | ProxyEntry::Unusable(_)) => entry,
            _ => None,
        };
        first_answer(
            [Scheme::Socks, Scheme::Https, Scheme::Http]
                .into_iter()
                .filter_map(configured)
                .chain(self.per_scheme.get(&Scheme::All)),
        )
    }
}

pub(crate) fn copy_drops(per_scheme: &mut HashMap<Scheme, ProxyEntry>, rejected: &[RejectedValue]) {
    for value in rejected {
        let Some(scheme) = value.affected_scheme() else {
            continue;
        };
        per_scheme
            .entry(scheme)
            .or_insert_with(|| ProxyEntry::Unusable(value.clone()));
    }
}

impl fmt::Debug for ManualProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManualProxy")
            .field(
                "per_scheme",
                &self.per_scheme.iter().collect::<BTreeMap<_, _>>(),
            )
            .field("bypass", &self.bypass)
            .finish()
    }
}

/// Every setting a store switches on, side by side.
///
/// A store can switch on several at once: Windows' per-user settings with "Automatically
/// detect settings", a setup script and a static proxy hold all three. Which one a client
/// tries first, and when it moves on to the next, belongs to the client:
/// [`SourceRecord::effective`] gives the first, and `WinHttpPacResolver::resolve_config`
/// (feature `pac-windows-native`) follows WinHTTP's order through all of them.
///
/// Each slot holds the setting as this crate reads it:
///
/// - `auto_detect`: run proxy auto-discovery. In the macOS `Setup:` scope it is off when
///   `pac` is set.
/// - `pac`: a script the user named, by URL or inline. A URL that configd put beside
///   discovery on macOS is not one.
/// - `manual`: the static proxies the user set.
///
/// A setting that is switched on but holds a value this crate cannot use is still on: it is
/// [`PacSource::Unusable`], or a `manual` whose entries are
/// [`Unusable`](ProxyEntry::Unusable).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProxySettings {
    /// Proxy auto-discovery (WPAD) is on.
    pub auto_detect: bool,
    pub pac: Option<PacSource>,
    pub manual: Option<ManualProxy>,
}

impl ProxySettings {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.auto_detect && self.pac.is_none() && self.manual.is_none()
    }
}

/// The one setting of a [`SourceRecord`] that a client trying one thing uses
/// ([`SourceRecord::effective`]). It borrows from the record; the record's
/// [`rejected`](SourceRecord::rejected) list goes with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Effective<'a> {
    /// No proxy at all (Windows `ProxyEnable=0`, GNOME `mode=none`, macOS all `*Enable` keys
    /// zero), or no store.
    Direct,
    /// Proxy auto-discovery (WPAD). This crate runs no DHCP or DNS probe.
    AutoDetect,
    /// The setup script. [`PacSource::Unusable`] answers every request with its record.
    Pac(&'a PacSource),
    /// The static proxies. The map holds at least one entry that is not
    /// [`Disabled`](ProxyEntry::Disabled).
    Manual(&'a ManualProxy),
}

impl<'a> Effective<'a> {
    #[must_use]
    pub fn is_direct(&self) -> bool {
        matches!(self, Effective::Direct)
    }

    /// The static proxies, when they are the setting in force.
    #[must_use]
    pub fn manual(&self) -> Option<&'a ManualProxy> {
        match self {
            Effective::Manual(manual) => Some(manual),
            _ => None,
        }
    }
}

/// One store's settings, and the values it held that this crate dropped.
///
/// ```
/// # use proxy_watch::{parse, Effective, ProxyConfigSource};
/// let record = parse::windows_manual(
///     ProxyConfigSource::Caller,
///     "http=proxy.corp:8080;https=h:-1",
///     "<local>",
/// );
/// assert_eq!(record.rejected().len(), 1);
/// let Effective::Manual(manual) = record.effective() else { unreachable!() };
/// let http = manual.entry_for(proxy_watch::Scheme::Http);
/// assert!(http.and_then(proxy_watch::ProxyEntry::endpoint).is_some());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SourceRecord {
    pub source: ProxyConfigSource,
    pub settings: ProxySettings,
    rejected: Vec<RejectedValue>,
}

impl SourceRecord {
    #[must_use]
    pub fn new(source: ProxyConfigSource, settings: ProxySettings) -> Self {
        Self {
            source,
            settings,
            rejected: Vec::new(),
        }
    }

    #[must_use]
    pub fn direct(source: ProxyConfigSource) -> Self {
        Self::new(source, ProxySettings::default())
    }

    /// A store with proxy auto-discovery on and nothing else.
    #[must_use]
    pub fn auto_detect(source: ProxyConfigSource) -> Self {
        let settings = ProxySettings {
            auto_detect: true,
            ..ProxySettings::default()
        };
        Self::new(source, settings)
    }

    /// A store with a setup script at `url` and nothing else.
    #[must_use]
    pub fn pac(source: ProxyConfigSource, url: Url) -> Self {
        Self::script(source, PacSource::Url(url))
    }

    /// A store with an inline setup script and nothing else.
    #[must_use]
    pub fn pac_inline(source: ProxyConfigSource, script: String) -> Self {
        Self::script(source, PacSource::Inline(script))
    }

    fn script(source: ProxyConfigSource, pac: PacSource) -> Self {
        let settings = ProxySettings {
            pac: Some(pac),
            ..ProxySettings::default()
        };
        Self::new(source, settings)
    }

    /// A store with static proxies and nothing else.
    #[must_use]
    pub fn manual(source: ProxyConfigSource, manual: ManualProxy) -> Self {
        let settings = ProxySettings {
            manual: Some(manual),
            ..ProxySettings::default()
        };
        Self::new(source, settings)
    }

    /// Every value the store held and this crate dropped, except bypass entries,
    /// which are in [`BypassRules::rejected`]. A record that names a scheme is also copied
    /// into [`ManualProxy::per_scheme`] ([`with_rejected`](Self::with_rejected)); a record
    /// that names none belongs to the store as a whole, such as a switch that does not read
    /// as on or off. [`rejected_all`](Self::rejected_all) reads both lists.
    #[must_use]
    pub fn rejected(&self) -> &[RejectedValue] {
        &self.rejected
    }

    /// Set [`rejected`](Self::rejected), replacing the list, and copy every record that
    /// names a scheme into the `manual` slot's [`per_scheme`](ManualProxy::per_scheme) as
    /// [`ProxyEntry::Unusable`], so a lookup finds the drop. Call it once, after the slots
    /// are filled: a second call keeps the entries the first copied.
    ///
    /// - An existing entry for the scheme is kept, including [`ProxyEntry::Disabled`], which
    ///   is a setting the platform reported. A record naming [`Scheme::All`] does not
    ///   override a `Disabled` scheme either, since a working catch-all is not used for one
    ///   ([`ManualProxy::entry_for`]).
    /// - Only the first record for a scheme is copied, which is what
    ///   [`Error::ProxyEntryUnusable`](crate::Error::ProxyEntryUnusable) documents.
    /// - A record about a PAC script names no scheme
    ///   ([`affected_scheme`](RejectedValue::affected_scheme) is `None`), so it stays out of
    ///   `per_scheme`.
    #[must_use]
    pub fn with_rejected(mut self, rejected: Vec<RejectedValue>) -> Self {
        if let Some(manual) = &mut self.settings.manual {
            copy_drops(&mut manual.per_scheme, &rejected);
        }
        self.rejected = rejected;
        self
    }

    /// Add records that belong to the store as a whole. They are not copied into
    /// `per_scheme`, so each must name no scheme.
    #[cfg_attr(
        not(all(any(target_os = "linux", test), feature = "linux-kde")),
        allow(dead_code)
    )]
    pub(crate) fn add_store_rejected(&mut self, values: Vec<RejectedValue>) {
        debug_assert!(values.iter().all(|value| value.affected_scheme().is_none()));
        self.rejected.extend(values);
    }

    /// The setting a client that tries one thing uses: auto-discovery, else the setup script
    /// ([`PacSource::Unusable`] included), else the static proxies, else
    /// [`Direct`](Effective::Direct).
    ///
    /// A record in [`rejected`](Self::rejected) does not switch anything on: with every slot
    /// empty the answer is `Direct`. A `manual` slot answers `Direct` too when its
    /// [`per_scheme`](ManualProxy::per_scheme) holds no entry, as with a `no_proxy` alone, or
    /// only [`Disabled`](ProxyEntry::Disabled) ones: every request under it goes direct. A
    /// static proxy that could not be read is an [`Unusable`](ProxyEntry::Unusable)
    /// entry, which fails its scheme.
    #[must_use]
    pub fn effective(&self) -> Effective<'_> {
        let settings = &self.settings;
        if settings.auto_detect {
            return Effective::AutoDetect;
        }
        match (&settings.pac, &settings.manual) {
            (Some(pac), _) => Effective::Pac(pac),
            (_, Some(manual)) if manual.names_a_proxy() => Effective::Manual(manual),
            _ => Effective::Direct,
        }
    }

    #[cfg_attr(
        not(any(target_os = "linux", target_os = "android", test)),
        allow(dead_code)
    )]
    pub(crate) fn unusable_script(source: ProxyConfigSource, cause: RejectedValue) -> Self {
        Self::script(source, PacSource::Unusable(cause.clone())).with_rejected(vec![cause])
    }

    /// Every value this store dropped: [`rejected`](Self::rejected), then the bypass
    /// entries of [`ManualProxy::bypass`].
    pub fn rejected_all(&self) -> impl Iterator<Item = &RejectedValue> {
        let bypass = self
            .settings
            .manual
            .as_ref()
            .map(|manual| manual.bypass.rejected.as_slice())
            .unwrap_or_default();
        self.rejected.iter().chain(bypass)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diagnostic::{RejectionKind, RejectionSource};
    use crate::endpoint::ProxyEndpoint;
    use crate::parse;

    const SOURCE: ProxyConfigSource = ProxyConfigSource::Caller;

    fn pac_url() -> Url {
        Url::parse("http://wpad.corp/proxy.pac").unwrap()
    }

    fn manual() -> ManualProxy {
        static_proxies("proxy.corp:8080")
    }

    fn static_proxies(server: &str) -> ManualProxy {
        ManualProxy::new(parse::proxy_server(server), BypassRules::new())
    }

    fn switched_off(server: &str, off: &[Scheme]) -> ManualProxy {
        let mut per_scheme = parse::proxy_server(server);
        for scheme in off {
            per_scheme.insert(*scheme, ProxyEntry::Disabled);
        }
        ManualProxy::new(per_scheme, BypassRules::new())
    }

    fn drop_for(scheme: Option<Scheme>) -> RejectedValue {
        RejectedValue::new(
            RejectionKind::InvalidProxyEndpoint,
            RejectionSource::InternetSettings("AutoConfigURL".to_owned()),
            "http://[bad",
        )
        .for_scheme(scheme)
    }

    fn record(settings: ProxySettings) -> SourceRecord {
        SourceRecord::new(SOURCE, settings)
    }

    #[test]
    fn effective_takes_the_first_slot_that_is_on() {
        let all = ProxySettings {
            auto_detect: true,
            pac: Some(PacSource::Url(pac_url())),
            manual: Some(manual()),
        };
        assert_eq!(record(all.clone()).effective(), Effective::AutoDetect);

        let pac_and_manual = ProxySettings {
            auto_detect: false,
            ..all.clone()
        };
        assert_eq!(
            record(pac_and_manual).effective(),
            Effective::Pac(&PacSource::Url(pac_url()))
        );

        let manual_only = ProxySettings {
            auto_detect: false,
            pac: None,
            ..all
        };
        assert_eq!(
            record(manual_only).effective(),
            Effective::Manual(&manual())
        );
    }

    #[test]
    fn discovery_outranks_an_unusable_script_that_outranks_the_static_proxies() {
        let unusable = PacSource::Unusable(drop_for(None));
        let settings = ProxySettings {
            auto_detect: true,
            pac: Some(unusable.clone()),
            manual: Some(manual()),
        };
        assert_eq!(record(settings.clone()).effective(), Effective::AutoDetect);
        let settings = ProxySettings {
            auto_detect: false,
            ..settings
        };
        assert_eq!(record(settings).effective(), Effective::Pac(&unusable));
    }

    #[cfg(feature = "resolve")]
    #[test]
    fn an_unusable_script_fails_every_resolve() {
        let settings = ProxySettings {
            auto_detect: false,
            pac: Some(PacSource::Unusable(drop_for(None))),
            manual: Some(manual()),
        };
        let config = crate::ProxyConfig::from_records(vec![
            record(settings).with_rejected(vec![drop_for(Some(Scheme::Http))]),
        ]);
        for target in [
            "http://example.com/",
            "https://example.com/",
            "http://localhost/",
            "ws://example.com/",
        ] {
            let result = crate::resolve(&config, &Url::parse(target).unwrap());
            let Err(crate::Error::PacUnusable { rejected }) = result else {
                panic!("{target}: {result:?}");
            };
            assert_eq!(rejected.redacted_input(), "http://[bad", "{target}");
            assert_eq!(rejected.affected_scheme(), None, "{target}");
        }
        let hostless = crate::resolve(&config, &Url::parse("data:,x").unwrap());
        assert_eq!(hostless.unwrap(), vec![crate::ProxyStep::Direct]);
    }

    #[test]
    fn a_record_with_empty_slots_answers_direct_whatever_it_dropped() {
        for scheme in [None, Some(Scheme::Http), Some(Scheme::All)] {
            let dropped = record(ProxySettings::default()).with_rejected(vec![drop_for(scheme)]);
            assert_eq!(dropped.effective(), Effective::Direct, "{scheme:?}");
        }
    }

    #[test]
    fn a_manual_slot_with_no_proxy_answers_direct_unless_a_scheme_was_dropped() {
        let bypass = parse::no_proxy(".corp.example");
        let empty =
            || SourceRecord::manual(SOURCE, ManualProxy::new(HashMap::new(), bypass.clone()));
        assert_eq!(empty().effective(), Effective::Direct);
        assert_eq!(
            empty().with_rejected(vec![drop_for(None)]).effective(),
            Effective::Direct
        );

        let failed = empty().with_rejected(vec![drop_for(Some(Scheme::Http))]);
        let manual = failed
            .effective()
            .manual()
            .expect("the drop fills the slot");
        assert!(
            matches!(
                manual.entry_for(Scheme::Http),
                Some(ProxyEntry::Unusable(_))
            ),
            "{failed:?}"
        );
    }

    #[test]
    fn a_manual_slot_of_switched_off_schemes_alone_answers_direct() {
        let off = |schemes: &[Scheme]| SourceRecord::manual(SOURCE, switched_off("", schemes));
        assert_eq!(
            off(&[Scheme::Http, Scheme::Https]).effective(),
            Effective::Direct
        );
        assert_eq!(off(&[Scheme::All]).effective(), Effective::Direct);

        let beside_a_proxy =
            SourceRecord::manual(SOURCE, switched_off("https=p:8443", &[Scheme::Http]));
        assert!(matches!(beside_a_proxy.effective(), Effective::Manual(_)));

        let beside_a_drop = off(&[Scheme::Http]).with_rejected(vec![drop_for(Some(Scheme::Https))]);
        assert!(matches!(beside_a_drop.effective(), Effective::Manual(_)));
    }

    #[test]
    fn with_rejected_copies_the_first_drop_per_scheme_into_free_entries() {
        let first = drop_for(Some(Scheme::Https));
        let second = RejectedValue::new(
            RejectionKind::InvalidProxyEndpoint,
            RejectionSource::ProxyServer,
            "https=second",
        )
        .for_scheme(Some(Scheme::Https));
        let on_disabled = drop_for(Some(Scheme::Ftp));
        let on_use = drop_for(Some(Scheme::Http));
        let unscoped = drop_for(None);
        let rejected = vec![first.clone(), second, on_disabled, on_use, unscoped.clone()];
        let record = SourceRecord::manual(SOURCE, switched_off("http=h:80", &[Scheme::Ftp]))
            .with_rejected(rejected);

        let per_scheme = &record.settings.manual.as_ref().unwrap().per_scheme;
        assert_eq!(
            per_scheme.get(&Scheme::Https),
            Some(&ProxyEntry::Unusable(first))
        );
        assert_eq!(per_scheme.get(&Scheme::Ftp), Some(&ProxyEntry::Disabled));
        assert!(matches!(
            per_scheme.get(&Scheme::Http),
            Some(ProxyEntry::Use(_))
        ));
        assert_eq!(per_scheme.len(), 3, "{per_scheme:?}");
        assert_eq!(record.rejected.len(), 5);
        assert!(record.rejected.contains(&unscoped));
    }

    #[test]
    fn rejected_all_reads_the_record_then_the_bypass_list() {
        let mut manual = manual();
        let bypass_drop = RejectedValue::new(
            RejectionKind::InvalidBypassPattern,
            RejectionSource::BypassList,
            "bad host",
        );
        manual.bypass.rejected.push(bypass_drop.clone());
        let own = drop_for(None);
        let record = SourceRecord::manual(SOURCE, manual).with_rejected(vec![own.clone()]);
        assert_eq!(
            record.rejected_all().collect::<Vec<_>>(),
            [&own, &bypass_drop]
        );

        let without_manual = SourceRecord::direct(SOURCE).with_rejected(vec![own.clone()]);
        assert_eq!(without_manual.rejected_all().collect::<Vec<_>>(), [&own]);
    }

    #[test]
    fn manual_proxy_debug_prints_the_schemes_in_a_fixed_order() {
        let debug = format!(
            "{:?}",
            static_proxies("all=e:5;socks=d:4;ftp=c:3;https=b:2;http=a:1")
        );
        let mut at = 0;
        for scheme in Scheme::ALL {
            let name = format!("{scheme:?}:");
            let found = debug[at..]
                .find(&name)
                .unwrap_or_else(|| panic!("{name} out of order or missing in {debug}"));
            at += found + name.len();
        }
    }

    fn websocket(server: &str) -> Option<String> {
        static_proxies(server)
            .websocket_entry()
            .and_then(ProxyEntry::endpoint)
            .map(ProxyEndpoint::authority)
    }

    #[test]
    fn websocket_entry_prefers_socks_then_https_then_http_then_all() {
        assert_eq!(
            websocket("http=h:80;https=s:443;socks=k:1080").as_deref(),
            Some("k:1080")
        );
        assert_eq!(websocket("http=h:80;https=s:443").as_deref(), Some("s:443"));
        assert_eq!(websocket("http=h:80").as_deref(), Some("h:80"));
        assert_eq!(websocket("bare:9000").as_deref(), Some("bare:9000"));
        assert_eq!(websocket("all=a:1;http=h:80").as_deref(), Some("h:80"));
        assert_eq!(websocket(""), None);
    }

    #[test]
    fn websocket_entry_skips_a_disabled_step_but_returns_a_disabled_catch_all() {
        let manual = switched_off("http=h:80", &[Scheme::Https]);
        assert_eq!(
            manual
                .websocket_entry()
                .and_then(ProxyEntry::endpoint)
                .map(ProxyEndpoint::authority)
                .as_deref(),
            Some("h:80")
        );
        assert_eq!(manual.entry_for(Scheme::Https), Some(&ProxyEntry::Disabled));
        let socks_off = switched_off("https=s:443", &[Scheme::Socks]);
        assert_eq!(
            socks_off
                .websocket_entry()
                .and_then(ProxyEntry::endpoint)
                .map(ProxyEndpoint::authority)
                .as_deref(),
            Some("s:443")
        );

        let all_off = switched_off("", &[Scheme::All]);
        assert_eq!(all_off.websocket_entry(), Some(&ProxyEntry::Disabled));
    }
}
