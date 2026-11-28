#![cfg_attr(
    not(all(
        target_os = "linux",
        any(feature = "linux-gnome", feature = "linux-kde")
    )),
    allow(dead_code)
)]

use crate::config::{ProxyConfig, ProxyConfigSource};
use crate::diagnostic::RejectedValue;
use crate::error::Error;
use crate::settings::SourceRecord;

pub(crate) const XDG_CURRENT_DESKTOP: &str = "XDG_CURRENT_DESKTOP";

pub(crate) const DESKTOP_SESSION: &str = "DESKTOP_SESSION";

pub(crate) const GNOME_DESKTOP_SESSION_ID: &str = "GNOME_DESKTOP_SESSION_ID";

pub(crate) const KDE_FULL_SESSION: &str = "KDE_FULL_SESSION";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Store {
    GSettings,
    Kioslaverc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Desktop {
    Gnome,
    Kde,
    Unknown,
}

const KDE_TOKENS: [&str; 2] = ["kde", "plasma"];

const GNOME_TOKENS: [&str; 8] = [
    "gnome",
    "gnome-classic",
    "gnome-flashback",
    "unity",
    "x-cinnamon",
    "cinnamon",
    "mate",
    "pantheon",
];

pub(crate) fn classify(value: Option<&str>) -> Desktop {
    let Some(value) = value else {
        return Desktop::Unknown;
    };
    let tokens: Vec<String> = value
        .split(':')
        .map(|token| token.trim().to_ascii_lowercase())
        .collect();

    if tokens.iter().any(|t| KDE_TOKENS.contains(&t.as_str())) {
        return Desktop::Kde;
    }
    if tokens.iter().any(|t| GNOME_TOKENS.contains(&t.as_str())) {
        return Desktop::Gnome;
    }
    Desktop::Unknown
}

pub(crate) fn classify_with_fallback(
    xdg_current_desktop: Option<&str>,
    desktop_session: Option<&str>,
    gnome_desktop_session_id_present: bool,
    kde_full_session_present: bool,
) -> Desktop {
    let primary = classify(xdg_current_desktop);
    if !matches!(primary, Desktop::Unknown) {
        return primary;
    }
    let unset_or_empty = xdg_current_desktop.is_none_or(|value| value.trim().is_empty());
    if !unset_or_empty {
        return Desktop::Unknown;
    }

    let from_session = classify_desktop_session(desktop_session.unwrap_or(""));
    if !matches!(from_session, Desktop::Unknown) {
        return from_session;
    }
    if gnome_desktop_session_id_present {
        return Desktop::Gnome;
    }
    if kde_full_session_present {
        return Desktop::Kde;
    }
    Desktop::Unknown
}

fn classify_desktop_session(value: &str) -> Desktop {
    match value.trim().to_ascii_lowercase().as_str() {
        "gnome" | "mate" => Desktop::Gnome,
        "kde4" | "kde-plasma" | "kde" => Desktop::Kde,
        _ => Desktop::Unknown,
    }
}

pub(crate) fn order(desktop: Desktop) -> [Store; 2] {
    match desktop {
        Desktop::Kde => [Store::Kioslaverc, Store::GSettings],
        Desktop::Gnome | Desktop::Unknown => [Store::GSettings, Store::Kioslaverc],
    }
}

pub(crate) fn is_compiled_in(store: Store) -> bool {
    match store {
        Store::GSettings => cfg!(feature = "linux-gnome"),
        Store::Kioslaverc => cfg!(feature = "linux-kde"),
    }
}

pub(crate) fn current(env: &super::Env) -> Desktop {
    classify_with_fallback(
        text_if_set(env.var_os(XDG_CURRENT_DESKTOP)).as_deref(),
        text_if_set(env.var_os(DESKTOP_SESSION)).as_deref(),
        env.var_os(GNOME_DESKTOP_SESSION_ID).is_some(),
        env.var_os(KDE_FULL_SESSION).is_some(),
    )
}

fn text_if_set(value: Option<std::ffi::OsString>) -> Option<String> {
    value.map(|value| value.to_string_lossy().into_owned())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Reading {
    Absent,
    Unset,
    Configured(Box<SourceRecord>),
}

impl Reading {
    pub(crate) fn from_record(record: SourceRecord) -> Self {
        Self::Configured(Box::new(record))
    }

    #[cfg_attr(not(feature = "linux-kde"), allow(dead_code))]
    pub(crate) fn with_dropped(self, values: Vec<RejectedValue>) -> Self {
        match self {
            Self::Configured(mut record) => {
                record.add_store_rejected(values);
                Self::Configured(record)
            }
            other => other,
        }
    }
}

pub(crate) fn read_in_order(
    desktop: Desktop,
    gnome: impl Fn() -> Result<Reading, Error>,
    kde: impl Fn() -> Result<Reading, Error>,
    unreadable: &mut Vec<ProxyConfigSource>,
) -> Result<(Reading, Reading), Error> {
    let [leading_store, trailing_store] = order(desktop);
    let leading = match leading_store {
        Store::GSettings => read_store_fail_soft(leading_store, None, &gnome, unreadable),
        Store::Kioslaverc => read_store_fail_soft(leading_store, None, &kde, unreadable),
    }?;
    let trailing = match trailing_store {
        Store::GSettings => {
            read_store_fail_soft(trailing_store, Some(&leading), &gnome, unreadable)
        }
        Store::Kioslaverc => read_store_fail_soft(trailing_store, Some(&leading), &kde, unreadable),
    }?;
    Ok(match leading_store {
        Store::GSettings => (leading, trailing),
        Store::Kioslaverc => (trailing, leading),
    })
}

#[cfg_attr(not(feature = "tracing"), allow(unused_variables))]
fn read_store_fail_soft(
    store: Store,
    leading: Option<&Reading>,
    read: impl FnOnce() -> Result<Reading, Error>,
    unreadable: &mut Vec<ProxyConfigSource>,
) -> Result<Reading, Error> {
    match read() {
        Ok(reading) => Ok(reading),
        Err(error) if !matches!(leading, Some(Reading::Configured(_))) => Err(error),
        Err(error) => {
            crate::trace::warning!(
                store = ?store,
                error = %crate::trace::SafeError(&error),
                "secondary Linux proxy store failed to read; \
                 continuing with the leading store"
            );
            unreadable.push(match store {
                Store::GSettings => ProxyConfigSource::GSettings,
                Store::Kioslaverc => ProxyConfigSource::Kioslaverc,
            });
            Ok(Reading::Absent)
        }
    }
}

pub(crate) fn require_own_store(
    desktop: Desktop,
    compiled_in: impl Fn(Store) -> bool,
) -> Result<(), Error> {
    let own = match desktop {
        Desktop::Gnome => Store::GSettings,
        Desktop::Kde => Store::Kioslaverc,
        Desktop::Unknown => return Ok(()),
    };
    if compiled_in(own) {
        return Ok(());
    }
    crate::trace::warning!(
        desktop = ?desktop,
        store = ?own,
        "the running desktop's proxy store is not compiled into this build; enable its feature"
    );
    Err(Error::Unsupported)
}

pub(crate) fn assemble(
    desktop: Desktop,
    gsettings: &Reading,
    kioslaverc: &Reading,
) -> Option<ProxyConfig> {
    if matches!(gsettings, Reading::Absent) && matches!(kioslaverc, Reading::Absent) {
        return None;
    }

    let mut sources = Vec::with_capacity(2);
    for store in order(desktop) {
        let reading = match store {
            Store::GSettings => gsettings,
            Store::Kioslaverc => kioslaverc,
        };
        if let Reading::Configured(record) = reading {
            sources.push(SourceRecord::clone(record));
        }
    }

    Some(ProxyConfig::from_records(sources))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::{Effective, ManualProxy};

    #[test]
    fn the_desktop_comes_from_the_copied_environment() {
        let env = super::super::Env::from_pairs(&[("XDG_CURRENT_DESKTOP", "KDE")]);
        assert_eq!(current(&env), Desktop::Kde);
        assert_eq!(current(&super::super::Env::default()), Desktop::Unknown);
    }

    #[test]
    fn the_common_spellings_are_recognised() {
        for (value, expected) in [
            ("GNOME", Desktop::Gnome),
            ("ubuntu:GNOME", Desktop::Gnome),
            ("GNOME-Classic:GNOME", Desktop::Gnome),
            ("X-Cinnamon", Desktop::Gnome),
            ("MATE", Desktop::Gnome),
            ("Unity:Unity7:ubuntu", Desktop::Gnome),
            ("KDE", Desktop::Kde),
            ("plasma", Desktop::Kde),
            ("KDE:GNOME", Desktop::Kde),
            ("sway", Desktop::Unknown),
            ("", Desktop::Unknown),
            ("   ", Desktop::Unknown),
        ] {
            assert_eq!(classify(Some(value)), expected, "for {value:?}");
        }
        assert_eq!(classify(None), Desktop::Unknown);
    }

    #[test]
    fn matching_is_case_insensitive() {
        assert_eq!(classify(Some("gnome")), Desktop::Gnome);
        assert_eq!(classify(Some("kDe")), Desktop::Kde);
    }

    #[test]
    fn a_present_xdg_current_desktop_never_consults_the_fallback_chain() {
        assert_eq!(
            classify_with_fallback(Some("GNOME"), Some("kde"), true, true),
            Desktop::Gnome
        );
    }

    #[test]
    fn an_unset_xdg_current_desktop_falls_back_to_desktop_session() {
        assert_eq!(
            classify_with_fallback(None, Some("gnome"), false, false),
            Desktop::Gnome
        );
        assert_eq!(
            classify_with_fallback(None, Some("kde-plasma"), false, false),
            Desktop::Kde
        );
    }

    #[test]
    fn a_session_file_name_is_recognised_only_in_the_desktop_session_fallback() {
        for session in ["kde4", "kde-plasma"] {
            assert_eq!(
                classify(Some(session)),
                Desktop::Unknown,
                "{session} is not an XDG_CURRENT_DESKTOP token"
            );
            assert_eq!(
                classify_with_fallback(None, Some(session), false, false),
                Desktop::Kde,
                "{session} is a DESKTOP_SESSION value"
            );
        }
    }

    #[test]
    fn a_token_with_spaces_around_it_still_names_its_desktop() {
        assert_eq!(classify(Some(" plasma ")), Desktop::Kde);
        assert_eq!(
            classify_with_fallback(None, Some(" kde-plasma "), false, false),
            Desktop::Kde
        );
    }

    #[test]
    fn an_empty_xdg_current_desktop_also_falls_back() {
        assert_eq!(
            classify_with_fallback(Some(""), Some("kde"), false, false),
            Desktop::Kde
        );
        assert_eq!(
            classify_with_fallback(Some("   "), Some("mate"), false, false),
            Desktop::Gnome,
            "whitespace-only counts as empty, same as classify()"
        );
    }

    #[test]
    fn a_present_but_unrecognised_xdg_current_desktop_does_not_fall_back() {
        assert_eq!(
            classify_with_fallback(Some("sway"), Some("gnome"), true, true),
            Desktop::Unknown
        );
    }

    #[cfg(any(windows, unix))]
    #[test]
    fn a_variable_that_is_not_unicode_still_counts_as_set() {
        #[cfg(windows)]
        let raw = {
            use std::os::windows::ffi::OsStringExt;
            std::ffi::OsString::from_wide(&[0xD800])
        };
        #[cfg(unix)]
        let raw = {
            use std::os::unix::ffi::OsStringExt;
            std::ffi::OsString::from_vec(vec![0xFF])
        };

        let text = text_if_set(Some(raw)).expect("a variable that is set must not read as unset");
        assert!(
            !text.trim().is_empty(),
            "an unreadable value must not read as empty either: {text:?}"
        );
        assert_eq!(
            classify_with_fallback(Some(&text), Some("kde"), true, true),
            Desktop::Unknown,
            "a mangled XDG_CURRENT_DESKTOP must stop here, not fall through to the older \
             variables"
        );
    }

    #[test]
    fn an_unrecognised_desktop_session_falls_through_to_the_presence_only_variables() {
        assert_eq!(
            classify_with_fallback(None, Some("default"), true, false),
            Desktop::Gnome
        );
        assert_eq!(
            classify_with_fallback(None, Some("default"), false, true),
            Desktop::Kde
        );
    }

    #[test]
    fn gnome_desktop_session_id_is_checked_before_kde_full_session() {
        assert_eq!(
            classify_with_fallback(None, None, true, true),
            Desktop::Gnome
        );
    }

    #[test]
    fn nothing_recognised_anywhere_is_still_unknown() {
        assert_eq!(
            classify_with_fallback(None, None, false, false),
            Desktop::Unknown
        );
        assert_eq!(
            classify_with_fallback(Some(""), Some(""), false, false),
            Desktop::Unknown
        );
    }

    #[test]
    fn every_gnome_token_stops_the_fallback_chain() {
        const TOKENS: [&str; 8] = [
            "gnome",
            "gnome-classic",
            "gnome-flashback",
            "unity",
            "x-cinnamon",
            "cinnamon",
            "mate",
            "pantheon",
        ];

        for token in TOKENS {
            assert_eq!(
                classify_with_fallback(Some(token), Some("kde"), true, true),
                Desktop::Gnome,
                "{token} is a GNOME token"
            );
            assert_eq!(
                order(classify(Some(token))),
                [Store::GSettings, Store::Kioslaverc],
                "{token} reads GSettings first"
            );
        }
    }

    #[test]
    fn kde_wins_when_both_are_advertised() {
        assert_eq!(
            order(classify(Some("KDE:GNOME"))),
            [Store::Kioslaverc, Store::GSettings]
        );
    }

    #[test]
    fn gsettings_leads_everywhere_else() {
        for value in ["GNOME", "sway", ""] {
            assert_eq!(
                order(classify(Some(value))),
                [Store::GSettings, Store::Kioslaverc],
                "for {value:?}"
            );
        }
    }

    #[cfg(all(feature = "linux-kde", not(feature = "linux-gnome")))]
    #[test]
    fn a_kde_only_build_can_read_kioslaverc_and_not_gsettings() {
        assert!(is_compiled_in(Store::Kioslaverc));
        assert!(!is_compiled_in(Store::GSettings));
    }

    #[cfg(all(feature = "linux-gnome", not(feature = "linux-kde")))]
    #[test]
    fn a_gnome_only_build_can_read_gsettings_and_not_kioslaverc() {
        assert!(is_compiled_in(Store::GSettings));
        assert!(!is_compiled_in(Store::Kioslaverc));
    }

    fn manual(authority: &str) -> ManualProxy {
        ManualProxy::new(
            crate::parse::proxy_server(authority),
            crate::BypassRules::new(),
        )
    }

    fn configured(source: ProxyConfigSource, proxy: Option<&str>) -> Reading {
        Reading::from_record(match proxy {
            Some(authority) => SourceRecord::manual(source, manual(authority)),
            None => SourceRecord::direct(source),
        })
    }

    fn gnome(proxy: Option<&str>) -> Reading {
        configured(ProxyConfigSource::GSettings, proxy)
    }

    fn kde(proxy: Option<&str>) -> Reading {
        configured(ProxyConfigSource::Kioslaverc, proxy)
    }

    #[test]
    fn an_explicit_direct_in_the_leading_store_wins() {
        let assembled = assemble(Desktop::Gnome, &gnome(None), &kde(Some("stale.corp:8080")))
            .expect("both stores exist");
        assert_eq!(
            assembled.effective(),
            Effective::Direct,
            "a proxy the user switched off in their own desktop must stay off"
        );
        assert_eq!(
            assembled
                .sources
                .iter()
                .map(|record| (record.source, record.effective()))
                .collect::<Vec<_>>(),
            vec![
                (ProxyConfigSource::GSettings, Effective::Direct),
                (
                    ProxyConfigSource::Kioslaverc,
                    Effective::Manual(&manual("stale.corp:8080"))
                ),
            ]
        );
    }

    #[test]
    fn the_leading_store_is_the_running_desktops() {
        let assembled = assemble(Desktop::Kde, &gnome(Some("gnome.corp:8080")), &kde(None))
            .expect("both stores exist");
        assert_eq!(assembled.effective(), Effective::Direct);
        assert_eq!(assembled.sources[0].source, ProxyConfigSource::Kioslaverc);
    }

    #[test]
    fn an_unset_leading_store_falls_through_to_the_other() {
        let assembled = assemble(Desktop::Gnome, &Reading::Unset, &kde(Some("p.corp:3128")))
            .expect("kioslaverc exists");
        assert_eq!(
            assembled.effective(),
            Effective::Manual(&manual("p.corp:3128"))
        );
        assert_eq!(
            assembled
                .sources
                .iter()
                .map(|record| (record.source, record.effective()))
                .collect::<Vec<_>>(),
            vec![(
                ProxyConfigSource::Kioslaverc,
                Effective::Manual(&manual("p.corp:3128"))
            )],
            "an unconfigured store contributes no source at all"
        );
    }

    #[test]
    fn both_configured_means_the_leading_one_wins() {
        let assembled = assemble(
            Desktop::Gnome,
            &gnome(Some("gnome.corp:8080")),
            &kde(Some("kde.corp:3128")),
        )
        .expect("both stores exist");
        assert_eq!(
            assembled.effective(),
            Effective::Manual(&manual("gnome.corp:8080"))
        );
        assert_eq!(assembled.sources.len(), 2);
    }

    #[test]
    fn a_value_no_mode_carries_reaches_the_snapshot_from_either_store() {
        use crate::diagnostic::{RejectionKind, RejectionSource};

        let value = RejectedValue::new(
            RejectionKind::UnsupportedMapping,
            RejectionSource::Kioslaverc("ProxyType".to_owned()),
            "9",
        );
        let kde = kde(None).with_dropped(vec![value.clone()]);
        let assembled = assemble(Desktop::Gnome, &gnome(Some("gnome.corp:8080")), &kde)
            .expect("both stores exist");
        assert_eq!(
            assembled.effective(),
            Effective::Manual(&manual("gnome.corp:8080"))
        );
        assert_eq!(assembled.rejected(), [&value]);
    }

    #[test]
    fn both_unset_is_direct_with_no_sources() {
        let assembled =
            assemble(Desktop::Unknown, &Reading::Unset, &Reading::Unset).expect("a store exists");
        assert_eq!(assembled.effective(), Effective::Direct);
        assert!(
            assembled.sources.is_empty(),
            "a store nobody configured must not be reported as a source"
        );
    }

    #[test]
    fn only_two_absent_stores_have_no_answer() {
        assert!(assemble(Desktop::Unknown, &Reading::Absent, &Reading::Absent).is_none());
        for reading in [Reading::Unset, gnome(None)] {
            assert!(
                assemble(Desktop::Unknown, &reading, &Reading::Absent).is_some(),
                "{reading:?} is a readable store"
            );
        }
    }

    #[test]
    fn a_relabelled_source_still_occupies_its_stores_slot() {
        let assembled = assemble(
            Desktop::Kde,
            &gnome(Some("gnome.corp:8080")),
            &configured(ProxyConfigSource::KioslavercEnv, Some("env.corp:3128")),
        )
        .expect("both stores exist");
        assert_eq!(
            assembled.effective(),
            Effective::Manual(&manual("env.corp:3128"))
        );
        assert_eq!(
            assembled.sources[0].source,
            ProxyConfigSource::KioslavercEnv
        );
    }

    fn some_error() -> Error {
        Error::Unsupported
    }

    #[test]
    fn a_successful_read_passes_its_value_through_unchanged() {
        let reading = gnome(None);
        let leading = [None, Some(Reading::Unset), Some(reading.clone())];
        let passed_through: Vec<Reading> = leading
            .iter()
            .map(|leading| {
                let value = reading.clone();
                read_store_fail_soft(
                    Store::GSettings,
                    leading.as_ref(),
                    move || Ok(value),
                    &mut Vec::new(),
                )
                .expect("the closure returned Ok")
            })
            .collect();
        assert_eq!(passed_through, vec![reading; leading.len()]);
    }

    #[test]
    fn a_second_store_error_is_softened_only_when_the_leading_store_is_configured() {
        let leading = [Reading::Absent, Reading::Unset, gnome(None)];
        let mut recorded = Vec::new();
        let softened: Vec<bool> = leading
            .iter()
            .map(|leading| {
                match read_store_fail_soft(
                    Store::Kioslaverc,
                    Some(leading),
                    || Err(some_error()),
                    &mut recorded,
                ) {
                    Ok(Reading::Absent) => true,
                    Err(Error::Unsupported) => false,
                    other => panic!("leading = {leading:?}: {other:?}"),
                }
            })
            .collect();
        assert_eq!(softened, [false, false, true], "against {leading:?}");
        assert_eq!(recorded, [ProxyConfigSource::Kioslaverc]);
    }

    #[test]
    fn a_leading_store_error_propagates() {
        let result = read_store_fail_soft(
            Store::GSettings,
            None,
            || Err(some_error()),
            &mut Vec::new(),
        );
        assert!(
            matches!(result, Err(Error::Unsupported)),
            "the running desktop's own store must not be silenced: {result:?}"
        );
    }

    #[test]
    fn the_store_that_cannot_be_softened_is_the_one_the_desktop_leads_with() {
        let answer = kde(Some("kde.corp:8080"));
        let mut recorded = Vec::new();
        let softened: Vec<bool> = [Desktop::Gnome, Desktop::Kde]
            .iter()
            .map(|desktop| {
                match read_in_order(
                    *desktop,
                    || Err(some_error()),
                    || Ok(answer.clone()),
                    &mut recorded,
                ) {
                    Err(Error::Unsupported) => false,
                    Ok((Reading::Absent, kioslaverc)) if kioslaverc == answer => true,
                    other => panic!("{desktop:?}: {other:?}"),
                }
            })
            .collect();
        assert_eq!(softened, [false, true]);
        assert_eq!(recorded, [ProxyConfigSource::GSettings]);
    }

    #[test]
    fn a_recognised_desktop_without_its_own_store_in_this_build_has_no_answer() {
        let only = |kept| move |store| store == kept;
        assert!(matches!(
            require_own_store(Desktop::Kde, only(Store::GSettings)),
            Err(Error::Unsupported)
        ));
        assert!(matches!(
            require_own_store(Desktop::Gnome, only(Store::Kioslaverc)),
            Err(Error::Unsupported)
        ));
        assert!(require_own_store(Desktop::Kde, only(Store::Kioslaverc)).is_ok());
        assert!(require_own_store(Desktop::Gnome, only(Store::GSettings)).is_ok());
        assert!(require_own_store(Desktop::Unknown, only(Store::GSettings)).is_ok());
        assert!(require_own_store(Desktop::Unknown, only(Store::Kioslaverc)).is_ok());
    }

    #[test]
    fn the_two_readings_come_back_in_store_order_whichever_store_led() {
        let from_gsettings = gnome(Some("gnome.corp:8080"));
        let from_kioslaverc = kde(Some("kde.corp:3128"));
        let pairs: Vec<(Reading, Reading)> = [Desktop::Gnome, Desktop::Kde]
            .iter()
            .map(|desktop| {
                read_in_order(
                    *desktop,
                    || Ok(from_gsettings.clone()),
                    || Ok(from_kioslaverc.clone()),
                    &mut Vec::new(),
                )
                .expect("both stores answered")
            })
            .collect();
        assert_eq!(
            pairs,
            [
                (from_gsettings.clone(), from_kioslaverc.clone()),
                (from_gsettings, from_kioslaverc)
            ]
        );
    }
}
