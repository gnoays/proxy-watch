pub(crate) mod ffi;
mod notify;

use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, GlobalFree, HGLOBAL};
use windows::Win32::Networking::WinHttp::{
    WINHTTP_ACCESS_TYPE, WINHTTP_ACCESS_TYPE_NAMED_PROXY, WINHTTP_CURRENT_USER_IE_PROXY_CONFIG,
    WINHTTP_PROXY_INFO, WinHttpGetDefaultProxyConfiguration, WinHttpGetIEProxyConfigForCurrentUser,
};
use windows::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};
use windows::core::HRESULT;

use crate::config::{ProxyConfig, ProxyConfigSource};
use crate::diagnostic::{RejectedValue, RejectionKind, RejectionSource};
use crate::error::Error;
use crate::parse;
use crate::settings::{PacSource, ProxySettings, SourceRecord};
use crate::watch::WatchOptions;

pub(crate) use self::notify::Watch;

use self::ffi::{RegKey, hresult_error, wide_ptr_to_string};

const INTERNET_SETTINGS: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

const POLICY_INTERNET_SETTINGS: &str =
    r"Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings";

pub(crate) fn read_config(options: &WatchOptions) -> Result<ProxyConfig, Error> {
    let mut unreadable = Vec::new();

    let policy = if options.watch_group_policy {
        group_policy_source(read_group_policy_record, &mut unreadable)
    } else {
        None
    };
    let user = read_user_record(IeProxyConfig::query)?;
    let machine = winhttp_default_source(WinHttpDefaultConfig::query, &mut unreadable);

    let config = ProxyConfig::from_records(in_precedence_order(policy, user, machine))
        .with_unreadable(unreadable);
    crate::trace::debug!(
        config = %crate::trace::ConfigSummary(&config),
        "read the Windows proxy configuration"
    );
    Ok(config)
}

fn in_precedence_order(
    policy: Option<SourceRecord>,
    user: SourceRecord,
    machine: Option<SourceRecord>,
) -> Vec<SourceRecord> {
    let mut sources = vec![user];
    sources.extend(policy);
    sources.extend(machine);
    sources
}

#[cfg_attr(not(feature = "tracing"), allow(unused_variables))]
fn group_policy_source(
    read: impl FnOnce() -> Result<Option<SourceRecord>, Error>,
    unreadable: &mut Vec<ProxyConfigSource>,
) -> Option<SourceRecord> {
    match read() {
        Ok(record) => record,
        Err(error) => {
            crate::trace::warning!(
                error = %crate::trace::SafeError(&error),
                "reading the HKLM group policy Internet Settings key failed; \
                 continuing with the per-user configuration alone"
            );
            unreadable.push(ProxyConfigSource::GroupPolicy);
            None
        }
    }
}

fn read_group_policy_record() -> Result<Option<SourceRecord>, Error> {
    let Some(key) = RegKey::open(
        HKEY_LOCAL_MACHINE,
        POLICY_INTERNET_SETTINGS,
        KEY_READ,
        "opening HKLM group policy Internet Settings key",
    )?
    else {
        return Ok(None);
    };
    Ok(settings_from_registry(&key, RegKey::dword_value)?
        .map(|settings| settings.record(ProxyConfigSource::GroupPolicy)))
}

#[cfg_attr(not(feature = "tracing"), allow(unused_variables))]
fn read_user_record(
    query: impl FnOnce() -> Result<IeProxyConfig, windows::core::Error>,
) -> Result<SourceRecord, Error> {
    match query() {
        Ok(config) => Ok(config.settings().record(ProxyConfigSource::Registry)),
        Err(error) => {
            let lost_the_active_connection =
                error.code() != HRESULT::from_win32(ERROR_FILE_NOT_FOUND.0);
            let error = hresult_error("WinHttpGetIEProxyConfigForCurrentUser", error);
            let source = if lost_the_active_connection {
                crate::trace::warning!(
                    error = %crate::trace::SafeError(&error),
                    "WinHttpGetIEProxyConfigForCurrentUser failed; \
                     falling back to HKCU LAN registry values"
                );
                ProxyConfigSource::RegistryLan
            } else {
                crate::trace::fallback(
                    "WinHttpGetIEProxyConfigForCurrentUser reports no Internet Explorer \
                     proxy settings; reading the documented plain HKCU registry values \
                     instead",
                    &error,
                );
                ProxyConfigSource::Registry
            };
            let key = RegKey::open(
                HKEY_CURRENT_USER,
                INTERNET_SETTINGS,
                KEY_READ,
                "opening HKCU Internet Settings key",
            )?;
            let settings = key
                .map(|key| settings_from_registry(&key, RegKey::switch_value))
                .transpose()?;
            Ok(settings.flatten().unwrap_or_default().record(source))
        }
    }
}

#[derive(Debug, Default)]
struct UserSettings {
    auto_detect: bool,
    auto_config_url: Option<String>,
    server: Option<String>,
    overrides: Option<String>,
}

impl UserSettings {
    fn record(&self, source: ProxyConfigSource) -> SourceRecord {
        let mut rejected = Vec::new();
        let pac = self.pac_url_text().map(|raw| match parse_pac_url(raw) {
            Ok(url) => PacSource::Url(url),
            #[cfg_attr(not(feature = "tracing"), allow(unused_variables))]
            Err(error) => {
                let value = RejectedValue::new(
                    RejectionKind::InvalidProxyEndpoint,
                    RejectionSource::InternetSettings("AutoConfigURL".to_owned()),
                    raw,
                );
                crate::trace::warning!(error = %error, "AutoConfigURL does not parse");
                rejected.push(value.clone());
                PacSource::Unusable(value)
            }
        });
        let manual = self
            .server
            .as_deref()
            .map(str::trim)
            .filter(|server| !server.is_empty())
            .and_then(|server| {
                parse::windows_manual_proxy(server, self.overrides.as_deref().unwrap_or_default())
            })
            .map(|(manual, dropped)| {
                rejected.extend(dropped);
                manual
            });
        let settings = ProxySettings {
            auto_detect: self.auto_detect,
            pac,
            manual,
        };
        SourceRecord::new(source, settings).with_rejected(rejected)
    }

    fn pac_url_text(&self) -> Option<&str> {
        self.auto_config_url
            .as_deref()
            .map(str::trim)
            .filter(|url| !url.is_empty())
    }
}

fn settings_from_registry(
    key: &RegKey,
    read_enable: impl FnOnce(&RegKey, &str) -> Result<Option<u32>, Error>,
) -> Result<Option<UserSettings>, Error> {
    let enable = read_enable(key, "ProxyEnable")?;
    let server = key.string_value("ProxyServer")?;
    let overrides = key.string_value("ProxyOverride")?;
    let auto_config_url = key.string_value("AutoConfigURL")?;
    let auto_detect = key.dword_value("AutoDetect")?;

    if !decides_whether_to_proxy(enable, auto_config_url.as_deref(), auto_detect) {
        return Ok(None);
    }

    Ok(Some(UserSettings {
        auto_detect: auto_detect == Some(1),
        auto_config_url,
        server: server.filter(|_| static_server_is_enabled(enable)),
        overrides,
    }))
}

fn decides_whether_to_proxy(
    enable: Option<u32>,
    auto_config_url: Option<&str>,
    auto_detect: Option<u32>,
) -> bool {
    let has_pac_url = auto_config_url.is_some_and(|url| !url.trim().is_empty());
    enable.is_some() || has_pac_url || auto_detect.is_some()
}

fn static_server_is_enabled(enable: Option<u32>) -> bool {
    enable.is_some_and(|enable| enable != 0)
}

#[derive(Debug)]
enum PacUrlError {
    Parse(url::ParseError),
    Scheme(String),
}

impl std::fmt::Display for PacUrlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PacUrlError::Parse(error) => error.fmt(f),
            PacUrlError::Scheme(scheme) => {
                write!(f, "scheme `{scheme}` is neither http nor https")
            }
        }
    }
}

fn parse_pac_url(raw: &str) -> Result<url::Url, PacUrlError> {
    let url = url::Url::parse(raw).map_err(PacUrlError::Parse)?;
    match url.scheme() {
        "http" | "https" => Ok(url),
        other => Err(PacUrlError::Scheme(other.to_owned())),
    }
}

#[cfg_attr(not(feature = "tracing"), allow(unused_variables))]
fn winhttp_default_source(
    query: impl FnOnce() -> Result<WinHttpDefaultConfig, windows::core::Error>,
    unreadable: &mut Vec<ProxyConfigSource>,
) -> Option<SourceRecord> {
    match query() {
        Ok(config) => Some(config.to_record()),
        Err(error) if error.code() == HRESULT::from_win32(ERROR_FILE_NOT_FOUND.0) => {
            crate::trace::fallback(
                "WinHttpGetDefaultProxyConfiguration reports no WinHTTP machine default \
                 has ever been recorded on this machine (netsh winhttp); the \
                 WinHttpDefault source contributes nothing",
                &hresult_error("WinHttpGetDefaultProxyConfiguration", error),
            );
            None
        }
        Err(error) => {
            crate::trace::warning!(
                error = %crate::trace::SafeError(&hresult_error(
                    "WinHttpGetDefaultProxyConfiguration",
                    error,
                )),
                "reading the WinHTTP per-machine default proxy configuration failed; \
                 continuing without the WinHttpDefault source"
            );
            unreadable.push(ProxyConfigSource::WinHttpDefault);
            None
        }
    }
}

fn winhttp_default_record(
    access_type: WINHTTP_ACCESS_TYPE,
    server: Option<&str>,
    overrides: Option<&str>,
) -> SourceRecord {
    const SOURCE: ProxyConfigSource = ProxyConfigSource::WinHttpDefault;
    let manual = match access_type {
        WINHTTP_ACCESS_TYPE_NAMED_PROXY => server
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|server| parse::windows_manual_proxy(server, overrides.unwrap_or_default())),
        _ => None,
    };
    let Some((manual, rejected)) = manual else {
        return SourceRecord::direct(SOURCE);
    };
    let settings = ProxySettings {
        manual: Some(manual),
        ..ProxySettings::default()
    };
    SourceRecord::new(SOURCE, settings).with_rejected(rejected)
}

struct IeProxyConfig(WINHTTP_CURRENT_USER_IE_PROXY_CONFIG);

impl IeProxyConfig {
    fn query() -> Result<Self, windows::core::Error> {
        let mut raw = WINHTTP_CURRENT_USER_IE_PROXY_CONFIG::default();
        // SAFETY: `raw` is a valid, writable, correctly sized out-parameter. On
        // success WinHTTP fills it in and transfers ownership of the string members to
        // us, which `Drop` releases.
        unsafe { WinHttpGetIEProxyConfigForCurrentUser(&raw mut raw) }?;
        Ok(Self(raw))
    }

    fn settings(&self) -> UserSettings {
        // SAFETY: the pointers are either null or NUL terminated UTF-16 strings owned
        // by `self`, so they are valid for the duration of the call.
        let (auto_config_url, server, overrides) = unsafe {
            (
                wide_ptr_to_string(self.0.lpszAutoConfigUrl.0),
                wide_ptr_to_string(self.0.lpszProxy.0),
                wide_ptr_to_string(self.0.lpszProxyBypass.0),
            )
        };
        UserSettings {
            auto_detect: self.0.fAutoDetect.as_bool(),
            auto_config_url,
            server,
            overrides,
        }
    }
}

impl Drop for IeProxyConfig {
    fn drop(&mut self) {
        for ptr in [
            self.0.lpszAutoConfigUrl.0,
            self.0.lpszProxy.0,
            self.0.lpszProxyBypass.0,
        ] {
            if !ptr.is_null() {
                // SAFETY: each non-null member was allocated by WinHTTP with
                // `GlobalAlloc`, is owned by `self`, and is freed exactly once because
                // `IeProxyConfig` is neither `Clone` nor otherwise duplicated.
                unsafe {
                    let _ = GlobalFree(Some(HGLOBAL(ptr.cast())));
                }
            }
        }
    }
}

struct WinHttpDefaultConfig(WINHTTP_PROXY_INFO);

impl WinHttpDefaultConfig {
    fn query() -> Result<Self, windows::core::Error> {
        let mut raw = WINHTTP_PROXY_INFO::default();
        // SAFETY: `raw` is a valid, writable, correctly sized out-parameter. On
        // success WinHTTP fills it in and transfers ownership of the string members to
        // us, which `Drop` releases.
        unsafe { WinHttpGetDefaultProxyConfiguration(&raw mut raw) }?;
        Ok(Self(raw))
    }

    fn to_record(&self) -> SourceRecord {
        // SAFETY: the pointers are either null or NUL terminated UTF-16 strings owned
        // by `self`, so they are valid for the duration of the call.
        let (server, overrides) = unsafe {
            (
                wide_ptr_to_string(self.0.lpszProxy.0),
                wide_ptr_to_string(self.0.lpszProxyBypass.0),
            )
        };
        winhttp_default_record(self.0.dwAccessType, server.as_deref(), overrides.as_deref())
    }
}

impl Drop for WinHttpDefaultConfig {
    fn drop(&mut self) {
        for ptr in [self.0.lpszProxy.0, self.0.lpszProxyBypass.0] {
            if !ptr.is_null() {
                // SAFETY: each non-null member was allocated by WinHTTP with
                // `GlobalAlloc`, is owned by `self`, and is freed exactly once because
                // `WinHttpDefaultConfig` is neither `Clone` nor otherwise duplicated.
                unsafe {
                    let _ = GlobalFree(Some(HGLOBAL(ptr.cast())));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use windows::Win32::Foundation::{ERROR_MORE_DATA, ERROR_NOT_ENOUGH_MEMORY};
    use windows::Win32::Networking::WinHttp::ERROR_WINHTTP_INTERNAL_ERROR;
    use windows::Win32::Networking::WinHttp::WINHTTP_ACCESS_TYPE_NO_PROXY;

    use crate::settings::{Effective, ManualProxy};

    fn user_record(
        auto_detect: bool,
        auto_config_url: Option<&str>,
        server: Option<&str>,
        overrides: Option<&str>,
    ) -> SourceRecord {
        UserSettings {
            auto_detect,
            auto_config_url: auto_config_url.map(String::from),
            server: server.map(String::from),
            overrides: overrides.map(String::from),
        }
        .record(ProxyConfigSource::Registry)
    }

    fn static_proxy(record: &SourceRecord) -> Option<&ManualProxy> {
        record.settings.manual.as_ref()
    }

    #[test]
    fn blank_values_are_ignored() {
        let record = user_record(false, Some("   "), Some(""), Some("<local>"));
        assert_eq!(record.effective(), Effective::Direct);
    }

    #[test]
    fn manual_uses_the_shared_parsers() {
        let record = user_record(false, None, Some("h:8080"), Some("<local>;*.corp"));
        let bypass = &record.effective().manual().expect("static proxies").bypass;
        assert!(bypass.excludes_simple_hostnames());
        assert!(bypass.matches_authority("api.corp"));
    }

    #[test]
    fn every_policy_read_that_failed_is_reported_as_no_policy_and_recorded() {
        let mut unreadable = Vec::new();
        let entries = [
            group_policy_source(|| Ok(None), &mut unreadable),
            group_policy_source(
                || Ok(Some(SourceRecord::direct(ProxyConfigSource::GroupPolicy))),
                &mut unreadable,
            ),
            group_policy_source(
                || {
                    Err(Error::io(
                        "opening HKLM group policy Internet Settings key",
                        std::io::Error::from_raw_os_error(5),
                    ))
                },
                &mut unreadable,
            ),
            group_policy_source(
                || {
                    Err(ffi::win32_error(
                        "reading HKLM group policy Internet Settings value AutoConfigURL",
                        ERROR_MORE_DATA,
                    ))
                },
                &mut unreadable,
            ),
        ];
        let named: Vec<bool> = entries
            .iter()
            .map(|entry| match entry {
                None => false,
                Some(record) if record.source == ProxyConfigSource::GroupPolicy => true,
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(
            named,
            [false, true, false, false],
            "only a policy key that was read and understood contributes an entry: {entries:?}"
        );
        assert_eq!(
            unreadable,
            [ProxyConfigSource::GroupPolicy; 2],
            "a policy key this process could not read is degraded; one that is absent is not"
        );
    }

    #[test]
    fn only_a_winhttp_default_that_did_not_answer_is_recorded_as_degraded() {
        let mut unreadable = Vec::new();
        let contributed: Vec<Option<ProxyConfigSource>> = [
            winhttp_default_source(
                || Ok(WinHttpDefaultConfig(WINHTTP_PROXY_INFO::default())),
                &mut unreadable,
            ),
            winhttp_default_source(
                || {
                    Err(windows::core::Error::from_hresult(HRESULT::from_win32(
                        ERROR_FILE_NOT_FOUND.0,
                    )))
                },
                &mut unreadable,
            ),
            winhttp_default_source(
                || {
                    Err(windows::core::Error::from_hresult(HRESULT::from_win32(
                        ERROR_MORE_DATA.0,
                    )))
                },
                &mut unreadable,
            ),
        ]
        .iter()
        .map(|record| record.as_ref().map(|record| record.source))
        .collect();
        assert_eq!(
            contributed,
            [Some(ProxyConfigSource::WinHttpDefault), None, None]
        );
        assert_eq!(unreadable, [ProxyConfigSource::WinHttpDefault]);
    }

    #[test]
    fn only_a_per_user_query_that_lost_the_active_connection_is_labelled_registry_lan() {
        for (code, expected) in [
            (ERROR_FILE_NOT_FOUND.0, ProxyConfigSource::Registry),
            (ERROR_WINHTTP_INTERNAL_ERROR, ProxyConfigSource::RegistryLan),
            (ERROR_NOT_ENOUGH_MEMORY.0, ProxyConfigSource::RegistryLan),
            (ERROR_MORE_DATA.0, ProxyConfigSource::RegistryLan),
        ] {
            let record = read_user_record(|| {
                Err(windows::core::Error::from_hresult(HRESULT::from_win32(
                    code,
                )))
            })
            .unwrap();
            assert_eq!(record.source, expected, "code {code}");
        }

        let record = read_user_record(|| {
            Ok(IeProxyConfig(
                WINHTTP_CURRENT_USER_IE_PROXY_CONFIG::default(),
            ))
        })
        .unwrap();
        assert_eq!(
            record,
            SourceRecord::new(ProxyConfigSource::Registry, ProxySettings::default())
        );
    }

    #[test]
    fn the_per_user_store_answers_and_the_other_two_are_only_reported() {
        let policy = SourceRecord::auto_detect(ProxyConfigSource::GroupPolicy);
        let user = user_record(false, None, Some("user.example:8080"), None);
        let machine = SourceRecord::direct(ProxyConfigSource::WinHttpDefault);
        let answering = |sources: Vec<_>| ProxyConfig::from_records(sources).primary().cloned();
        let user_answers = Some(user.clone());
        let sources = |sources: Vec<SourceRecord>| {
            sources
                .iter()
                .map(|record| record.source)
                .collect::<Vec<_>>()
        };

        let all_three = in_precedence_order(Some(policy), user.clone(), Some(machine.clone()));
        assert_eq!(
            sources(all_three.clone()),
            [
                ProxyConfigSource::Registry,
                ProxyConfigSource::GroupPolicy,
                ProxyConfigSource::WinHttpDefault
            ],
            "both reported-only stores follow the one that answers, in a fixed order"
        );
        assert_eq!(
            answering(all_three),
            user_answers,
            "the per-user store answers even when a policy value is present"
        );

        let without_policy = in_precedence_order(None, user.clone(), Some(machine));
        assert_eq!(
            sources(without_policy.clone()),
            [
                ProxyConfigSource::Registry,
                ProxyConfigSource::WinHttpDefault
            ]
        );
        assert_eq!(
            answering(without_policy),
            user_answers,
            "a per-machine default must not answer for an interactive user"
        );

        assert_eq!(
            answering(in_precedence_order(None, user, None)),
            user_answers
        );
    }

    #[test]
    fn a_policy_key_with_no_switch_in_it_decides_nothing() {
        assert!(!decides_whether_to_proxy(None, None, None));

        assert!(decides_whether_to_proxy(Some(0), None, None));
        assert!(decides_whether_to_proxy(Some(1), None, None));
        assert!(decides_whether_to_proxy(
            None,
            Some("http://wpad/x.pac"),
            None
        ));
        assert!(decides_whether_to_proxy(None, None, Some(0)));
        assert!(decides_whether_to_proxy(None, None, Some(1)));

        assert!(!decides_whether_to_proxy(None, Some(""), None));
        assert!(!decides_whether_to_proxy(None, Some("   "), None));
    }

    #[test]
    fn the_static_server_switch_is_any_nonzero_dword() {
        let readings: Vec<bool> = [None, Some(0), Some(1), Some(2), Some(u32::MAX)]
            .into_iter()
            .map(static_server_is_enabled)
            .collect();
        assert_eq!(readings, [false, false, true, true, true]);
    }

    #[test]
    fn an_unparsable_auto_config_url_in_force_is_recorded_without_a_fallback() {
        let record =
            settings(false, Some("not a url"), Some("h:8080")).record(ProxyConfigSource::Registry);
        assert!(
            matches!(record.effective(), Effective::Pac(PacSource::Unusable(_))),
            "{record:?}"
        );
        let rejected = record.rejected();
        assert_eq!(rejected[0].kind(), RejectionKind::InvalidProxyEndpoint);
        assert_eq!(rejected[0].affected_scheme(), None);
        assert_eq!(
            rejected[0].source(),
            &RejectionSource::InternetSettings("AutoConfigURL".to_owned())
        );
        assert!(
            matches!(&record.settings.pac, Some(PacSource::Unusable(cause)) if *cause == rejected[0]),
            "{record:?}"
        );
        assert!(record.settings.manual.is_some(), "{record:?}");
        assert_eq!(record.rejected().len(), 1, "{record:?}");
    }

    #[test]
    fn only_http_and_https_auto_config_urls_are_usable() {
        for raw in [
            "http://127.0.0.1:8080/a.pac",
            "https://wpad.corp/a.pac",
            "HTTP://WPAD.CORP/a.pac",
        ] {
            let record = settings(false, Some(raw), None).record(ProxyConfigSource::Registry);
            assert!(
                matches!(record.effective(), Effective::Pac(PacSource::Url(_))),
                "{raw}: {record:?}"
            );
        }
        for raw in [
            "127.0.0.1:8080/a.pac",
            "localhost:8080/a.pac",
            "file:///C:/proxy/a.pac",
            r"C:\proxy\a.pac",
            "ftp://wpad.corp/a.pac",
        ] {
            let record = settings(false, Some(raw), None).record(ProxyConfigSource::Registry);
            assert!(
                matches!(record.effective(), Effective::Pac(PacSource::Unusable(_))),
                "{raw}: {record:?}"
            );
            assert_eq!(
                record.rejected()[0].kind(),
                RejectionKind::InvalidProxyEndpoint,
                "{raw}"
            );
        }
    }

    #[test]
    fn an_unparsable_auto_config_url_stays_out_of_the_static_proxies() {
        let record = settings(false, Some("not a url"), Some("http=h:80"))
            .record(ProxyConfigSource::Registry);
        let manual = record.settings.manual.as_ref().expect("ProxyServer is set");
        assert_eq!(
            manual.per_scheme.keys().collect::<Vec<_>>(),
            [&crate::Scheme::Http],
            "{manual:?}"
        );
        assert!(
            manual.entry_for(crate::Scheme::Https).is_none(),
            "{manual:?}"
        );
    }

    #[cfg(feature = "resolve")]
    #[test]
    fn an_unparsable_auto_config_url_in_force_fails_every_resolve() {
        let broken = settings(false, Some("not a url"), Some("h:8080"));
        let config = ProxyConfig::from_records(vec![broken.record(ProxyConfigSource::Registry)]);
        for u in [
            "http://example.net/",
            "https://example.net/",
            "http://localhost/",
        ] {
            let err = crate::resolve(&config, &url::Url::parse(u).unwrap()).unwrap_err();
            assert!(
                matches!(&err, crate::Error::PacUnusable { .. }),
                "{u}: {err:?}"
            );
        }
    }

    fn settings(
        auto_detect: bool,
        auto_config_url: Option<&str>,
        server: Option<&str>,
    ) -> UserSettings {
        UserSettings {
            auto_detect,
            auto_config_url: auto_config_url.map(String::from),
            server: server.map(String::from),
            overrides: Some("<local>".into()),
        }
    }

    #[test]
    fn a_static_proxy_entry_that_does_not_parse_is_in_the_record_rejected() {
        let record = settings(false, None, Some("http=h:-1;https=ok:8080"))
            .record(ProxyConfigSource::Registry);
        let schemes: Vec<_> = record
            .rejected()
            .iter()
            .map(RejectedValue::affected_scheme)
            .collect();
        assert_eq!(schemes, [Some(crate::Scheme::Http)], "{record:?}");
    }

    #[test]
    fn the_record_keeps_every_switch_side_by_side() {
        let source = ProxyConfigSource::Registry;
        let all = settings(true, Some("http://wpad/proxy.pac"), Some("h:8080")).record(source);
        assert_eq!(all.effective(), crate::Effective::AutoDetect);
        assert_eq!(
            all.settings.pac,
            Some(PacSource::Url(
                url::Url::parse("http://wpad/proxy.pac").unwrap()
            )),
            "{all:?}"
        );
        assert!(
            static_proxy(&all)
                .map(|manual| &manual.bypass)
                .is_some_and(|bypass| bypass.excludes_simple_hostnames()),
            "the static proxy keeps its ProxyOverride: {all:?}"
        );

        let pac = settings(false, Some("http://wpad/proxy.pac"), Some("h:8080")).record(source);
        assert!(matches!(pac.effective(), Effective::Pac(PacSource::Url(_))));
        assert!(
            !pac.settings.auto_detect && pac.settings.manual.is_some(),
            "{pac:?}"
        );

        assert_eq!(
            settings(true, None, Some(";"))
                .record(source)
                .settings
                .manual,
            None
        );
        assert_eq!(
            settings(false, Some("   "), Some("h:8080"))
                .record(source)
                .settings
                .pac,
            None
        );
        assert_eq!(
            settings(false, None, None).record(source),
            SourceRecord::new(source, ProxySettings::default())
        );
    }

    #[test]
    fn an_unparsable_auto_config_url_beside_auto_detect_keeps_the_static_proxy() {
        let source = ProxyConfigSource::Registry;
        let broken = settings(true, Some("  not a url "), Some("h:8080")).record(source);
        assert_eq!(broken.effective(), crate::Effective::AutoDetect);
        assert!(
            matches!(broken.settings.pac, Some(PacSource::Unusable(_))),
            "{broken:?}"
        );
        assert!(
            static_proxy(&broken).is_some(),
            "a broken AutoConfigURL must not discard the static server beside it: {broken:?}"
        );
        assert_eq!(broken.rejected().len(), 1, "{broken:?}");
        assert_eq!(broken.rejected()[0].redacted_input(), "not a url");
        assert_eq!(broken.rejected()[0].affected_scheme(), None);
        assert_eq!(
            broken.rejected()[0].source(),
            &RejectionSource::InternetSettings("AutoConfigURL".to_owned())
        );

        assert!(
            settings(true, Some("http://wpad/proxy.pac"), None)
                .record(source)
                .rejected()
                .is_empty()
        );
        assert!(
            settings(true, None, Some("h:8080"))
                .record(source)
                .rejected()
                .is_empty()
        );
    }

    #[test]
    fn winhttp_no_proxy_is_direct() {
        let record = winhttp_default_record(WINHTTP_ACCESS_TYPE_NO_PROXY, Some("h:8080"), None);
        assert_eq!(record.effective(), Effective::Direct);
    }

    #[test]
    fn winhttp_named_proxy_uses_the_shared_parser() {
        let record = winhttp_default_record(
            WINHTTP_ACCESS_TYPE_NAMED_PROXY,
            Some("h:8080"),
            Some("<local>;*.corp"),
        );
        let bypass = &record.effective().manual().expect("static proxies").bypass;
        assert!(bypass.excludes_simple_hostnames());
        assert!(bypass.matches_authority("api.corp"));
    }

    #[test]
    fn winhttp_named_proxy_with_a_blank_server_is_direct() {
        let record = winhttp_default_record(WINHTTP_ACCESS_TYPE_NAMED_PROXY, Some("   "), None);
        assert_eq!(record.effective(), Effective::Direct);
    }

    #[test]
    fn winhttp_named_proxy_with_no_server_is_direct() {
        let record = winhttp_default_record(WINHTTP_ACCESS_TYPE_NAMED_PROXY, None, None);
        assert_eq!(record.effective(), Effective::Direct);
    }

    #[test]
    fn the_access_types_this_match_declines_are_direct() {
        use windows::Win32::Networking::WinHttp::WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY;

        for access_type in [WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_ACCESS_TYPE(2)] {
            let record = winhttp_default_record(access_type, Some("h:8080"), None);
            assert_eq!(
                record.effective(),
                Effective::Direct,
                "access type {access_type:?}"
            );
        }
    }

    mod registry_guard {
        use windows::Win32::Foundation::ERROR_FILE_NOT_FOUND;
        use windows::Win32::System::Registry::{
            HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_DWORD, REG_EXPAND_SZ, REG_SZ,
            REG_VALUE_TYPE, RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW,
            RegSetValueExW,
        };
        use windows::core::PCWSTR;

        use crate::sys::win::ffi::wide;

        use super::super::INTERNET_SETTINGS;

        const VALUES: [&str; 5] = [
            "ProxyEnable",
            "ProxyServer",
            "ProxyOverride",
            "AutoConfigURL",
            "AutoDetect",
        ];

        const CONNECTIONS: &str =
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings\Connections";

        const CONNECTION_VALUES: [&str; 2] = ["DefaultConnectionSettings", "SavedLegacySettings"];

        static REGISTRY_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

        fn read_raw(key: HKEY, name: &str) -> Option<(u32, Vec<u8>)> {
            let name_w = wide(name);
            let mut kind = REG_VALUE_TYPE::default();
            let mut len: u32 = 0;
            // SAFETY: `key` is a valid, currently open handle for the duration of this
            // call and `name_w` is a NUL terminated UTF-16 buffer alive across it; the
            // first call only discovers the size, so no output buffer is passed.
            let status = unsafe {
                RegQueryValueExW(
                    key,
                    PCWSTR(name_w.as_ptr()),
                    None,
                    Some(&mut kind),
                    None,
                    Some(&mut len),
                )
            };
            if status == ERROR_FILE_NOT_FOUND {
                return None;
            }
            assert_eq!(status.0, 0, "sizing {name}");
            let mut buf = vec![0u8; len as usize];
            // SAFETY: as above; `buf` is sized from the length the previous call
            // reported and stays valid for the duration of this call.
            let status = unsafe {
                RegQueryValueExW(
                    key,
                    PCWSTR(name_w.as_ptr()),
                    None,
                    Some(&mut kind),
                    Some(buf.as_mut_ptr()),
                    Some(&mut len),
                )
            };
            assert_eq!(status.0, 0, "reading {name}");
            Some((kind.0, buf))
        }

        type SavedValue = (&'static str, Option<(u32, Vec<u8>)>);

        fn open_key(path: &str) -> Option<HKEY> {
            let path_w = wide(path);
            let mut key = HKEY::default();
            // SAFETY: `path_w` is a NUL terminated UTF-16 buffer alive across the call
            // and `key` is a valid out-parameter.
            let status = unsafe {
                RegOpenKeyExW(
                    HKEY_CURRENT_USER,
                    PCWSTR(path_w.as_ptr()),
                    None,
                    KEY_READ | KEY_SET_VALUE,
                    &raw mut key,
                )
            };
            (status.0 == 0).then_some(key)
        }

        fn restore(key: HKEY, saved: &[SavedValue]) {
            for (name, value) in saved {
                let name_w = wide(name);
                match value {
                    Some((kind, bytes)) => {
                        // SAFETY: `key` is open for `KEY_SET_VALUE` and `name_w`/`bytes`
                        // are valid buffers alive across the call; `bytes` was itself
                        // read from this same value by `read_raw` at `open` time.
                        let _ = unsafe {
                            RegSetValueExW(
                                key,
                                PCWSTR(name_w.as_ptr()),
                                None,
                                REG_VALUE_TYPE(*kind),
                                Some(bytes),
                            )
                        };
                    }
                    // SAFETY: as above; deleting an already absent value is a documented
                    // failure return, harmless here.
                    None => unsafe {
                        let _ = RegDeleteValueW(key, PCWSTR(name_w.as_ptr()));
                    },
                }
            }
        }

        pub(super) struct Guard {
            key: HKEY,
            saved: Vec<SavedValue>,
            connections: Option<HKEY>,
            connections_saved: Vec<SavedValue>,
            _lock: std::sync::MutexGuard<'static, ()>,
        }

        impl Guard {
            pub(super) fn open() -> Self {
                let _lock = REGISTRY_LOCK
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());

                let key = open_key(INTERNET_SETTINGS)
                    .expect("opening HKCU Internet Settings for the test");
                let saved = VALUES
                    .iter()
                    .map(|name| (*name, read_raw(key, name)))
                    .collect();

                let connections = open_key(CONNECTIONS);
                let connections_saved = connections
                    .map(|key| {
                        CONNECTION_VALUES
                            .iter()
                            .map(|name| (*name, read_raw(key, name)))
                            .collect()
                    })
                    .unwrap_or_default();

                Self {
                    key,
                    saved,
                    connections,
                    connections_saved,
                    _lock,
                }
            }

            pub(super) fn write_dword(&self, name: &str, value: u32) {
                self.write_dword_bytes(name, &value.to_le_bytes());
            }

            pub(super) fn write_dword_bytes(&self, name: &str, bytes: &[u8]) {
                let name_w = wide(name);
                // SAFETY: `self.key` is open for `KEY_SET_VALUE` and `name_w`/`bytes`
                // are valid buffers alive across the call.
                let status = unsafe {
                    RegSetValueExW(
                        self.key,
                        PCWSTR(name_w.as_ptr()),
                        None,
                        REG_DWORD,
                        Some(bytes),
                    )
                };
                assert_eq!(status.0, 0, "writing {name}");
            }

            pub(super) fn write_sz(&self, name: &str, value: &str) {
                self.write_string(name, REG_SZ, value);
            }

            pub(super) fn write_expand_sz(&self, name: &str, value: &str) {
                self.write_string(name, REG_EXPAND_SZ, value);
            }

            fn write_string(&self, name: &str, kind: REG_VALUE_TYPE, value: &str) {
                let name_w = wide(name);
                let data_w = wide(value);
                // SAFETY: `data_w` is a NUL terminated UTF-16 buffer; reinterpreting it
                // as its own byte length is what both string types expect.
                let bytes: &[u8] =
                    unsafe { std::slice::from_raw_parts(data_w.as_ptr().cast(), data_w.len() * 2) };
                // SAFETY: as `write_dword` above.
                let status = unsafe {
                    RegSetValueExW(self.key, PCWSTR(name_w.as_ptr()), None, kind, Some(bytes))
                };
                assert_eq!(status.0, 0, "writing {name}");
            }

            pub(super) fn delete(&self, name: &str) {
                let name_w = wide(name);
                // SAFETY: `self.key` is open for `KEY_SET_VALUE` and `name_w` is a NUL
                // terminated UTF-16 buffer alive across the call. Deleting a value that
                // is already absent is a documented no-op failure, harmless here.
                unsafe {
                    let _ = RegDeleteValueW(self.key, PCWSTR(name_w.as_ptr()));
                }
            }
        }

        impl Drop for Guard {
            fn drop(&mut self) {
                restore(self.key, &self.saved);
                if let Some(connections) = self.connections {
                    restore(connections, &self.connections_saved);
                    // SAFETY: opened by `Self::open` and closed exactly once, here.
                    unsafe {
                        let _ = RegCloseKey(connections);
                    }
                }
                // SAFETY: `self.key` was opened by `Self::open` and is closed exactly
                // once, here.
                unsafe {
                    let _ = RegCloseKey(self.key);
                }
            }
        }
    }

    fn settings_in_hkcu() -> UserSettings {
        let key = RegKey::open(
            HKEY_CURRENT_USER,
            INTERNET_SETTINGS,
            KEY_READ,
            "opening HKCU Internet Settings for the test",
        )
        .expect("opening the key the guard just wrote to must succeed")
        .expect("the guard could not have written to a key that is absent");
        settings_from_registry(&key, RegKey::switch_value)
            .expect("reading back what the guard wrote must succeed")
            .expect("the guard wrote a switch, so the key decides the mode")
    }

    #[test]
    #[ignore = "rewrites this machine's real Internet Settings"]
    fn the_static_proxy_beside_auto_detect_is_kept_in_the_record() {
        use crate::Scheme;

        let guard = registry_guard::Guard::open();
        guard.write_dword("AutoDetect", 1);
        guard.write_dword("ProxyEnable", 1);
        guard.write_sz("ProxyServer", "127.0.0.1:18080");
        guard.write_sz("ProxyOverride", "<local>");
        guard.delete("AutoConfigURL");

        let record = settings_in_hkcu().record(ProxyConfigSource::Registry);
        assert_eq!(record.effective(), crate::Effective::AutoDetect);
        assert_eq!(
            static_proxy(&record)
                .and_then(|manual| manual.entry_for(Scheme::Http)?.endpoint())
                .map(|e| e.authority()),
            Some("127.0.0.1:18080".to_owned()),
            "a static proxy configured beside auto-detect must stay in the record; got \
             {record:?}"
        );

        drop(guard);
    }

    #[test]
    #[ignore = "rewrites this machine's real Internet Settings"]
    fn an_unparsable_auto_config_url_beside_auto_detect_is_dropped_through_a_real_key() {
        use crate::Scheme;

        let guard = registry_guard::Guard::open();
        guard.write_dword("AutoDetect", 1);
        guard.write_dword("ProxyEnable", 1);
        guard.write_sz("ProxyServer", "127.0.0.1:18080");
        guard.write_sz("ProxyOverride", "<local>");
        guard.write_sz("AutoConfigURL", "not a url");

        let record = settings_in_hkcu().record(ProxyConfigSource::Registry);
        assert_eq!(record.effective(), crate::Effective::AutoDetect);
        assert_eq!(
            static_proxy(&record)
                .and_then(|manual| manual.entry_for(Scheme::Http)?.endpoint())
                .map(|e| e.authority()),
            Some("127.0.0.1:18080".to_owned()),
            "a static proxy configured beside auto-detect must survive a broken \
             AutoConfigURL in the same key; got {record:?}"
        );
        assert_eq!(record.rejected().len(), 1, "{record:?}");

        guard.delete("ProxyEnable");
        guard.delete("ProxyServer");
        let record = settings_in_hkcu().record(ProxyConfigSource::Registry);
        assert!(
            matches!(record.settings.pac, Some(PacSource::Unusable(_))),
            "a broken AutoConfigURL must not be mistaken for a usable PAC URL: {record:?}"
        );
        assert_eq!(record.settings.manual, None, "{record:?}");

        drop(guard);
    }

    #[test]
    #[ignore = "rewrites this machine's real Internet Settings"]
    fn a_disabled_switch_drops_the_static_server_left_beside_it() {
        let guard = registry_guard::Guard::open();
        guard.write_dword("ProxyEnable", 0);
        guard.write_sz("ProxyServer", "127.0.0.1:18080");
        guard.write_sz("ProxyOverride", "<local>");
        guard.delete("AutoConfigURL");
        guard.delete("AutoDetect");

        let settings = settings_in_hkcu();
        assert_eq!(
            settings.record(ProxyConfigSource::Registry).effective(),
            Effective::Direct,
            "a `ProxyServer` beside `ProxyEnable = 0` is switched off, not in force"
        );
        assert_eq!(
            UserSettings {
                auto_detect: true,
                ..settings
            }
            .record(ProxyConfigSource::Registry)
            .settings
            .manual,
            None,
            "beside auto-detect the same switch must reach the same answer"
        );

        drop(guard);
    }

    #[test]
    #[ignore = "rewrites this machine's real Internet Settings"]
    fn registry_strings_arrive_without_their_terminator_and_unexpanded() {
        let guard = registry_guard::Guard::open();
        guard.write_sz("ProxyServer", "127.0.0.1:18080");
        guard.write_expand_sz("AutoConfigURL", "http://%COMPUTERNAME%.corp/proxy.pac");

        let key = RegKey::open(
            HKEY_CURRENT_USER,
            INTERNET_SETTINGS,
            KEY_READ,
            "opening HKCU Internet Settings for the test",
        )
        .expect("opening the key the guard just wrote to must succeed")
        .expect("the guard could not have written to a key that is absent");

        assert_eq!(
            key.string_value("ProxyServer")
                .expect("reading back a REG_SZ must succeed")
                .as_deref(),
            Some("127.0.0.1:18080")
        );
        assert_eq!(
            key.string_value("AutoConfigURL")
                .expect("reading back a REG_EXPAND_SZ must succeed")
                .as_deref(),
            Some("http://%COMPUTERNAME%.corp/proxy.pac")
        );

        drop(guard);
    }

    #[test]
    #[ignore = "rewrites this machine's real Internet Settings"]
    fn the_static_server_switch_is_read_by_its_bytes_whatever_its_type() {
        let guard = registry_guard::Guard::open();
        guard.write_sz("ProxyServer", "127.0.0.1:18080");
        guard.delete("AutoConfigURL");
        guard.delete("AutoDetect");

        let dwords: [(&[u8], bool); 5] = [
            (&[1], true),
            (&[1, 0, 0], true),
            (&[0, 0, 0, 0], false),
            (&[1, 0, 0, 0, 0], false),
            (&[1, 0, 0, 0, 0xEF, 0xBE, 0xAD, 0xDE], false),
        ];
        for (bytes, enabled) in dwords {
            guard.write_dword_bytes("ProxyEnable", bytes);
            assert_eq!(
                settings_in_hkcu().server.is_some(),
                enabled,
                "REG_DWORD {bytes:02x?}"
            );
        }

        let strings = [("1", true), ("10", false), ("", false)];
        for (text, enabled) in strings {
            guard.write_sz("ProxyEnable", text);
            assert_eq!(
                settings_in_hkcu().server.is_some(),
                enabled,
                "REG_SZ {text:?}"
            );
        }

        drop(guard);
    }
}
