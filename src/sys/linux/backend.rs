use crate::config::ProxyConfig;
use crate::error::Error;
use crate::settings::SourceRecord;

use super::Env;
use super::desktop::{self, Desktop, Reading};
use super::sandbox::{self, Sandbox};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Route {
    Portal,
    Stores { kioslaverc: bool },
}

pub(crate) fn route(sandbox: Sandbox, desktop: Desktop) -> Route {
    if sandbox == Sandbox::None {
        Route::Stores { kioslaverc: true }
    } else if cfg!(feature = "linux-gnome")
        && sandbox.gsettings_is_trustworthy()
        && desktop != Desktop::Kde
    {
        Route::Stores { kioslaverc: false }
    } else {
        Route::Portal
    }
}

pub(crate) fn read_config_in(env: &Env) -> Result<ProxyConfig, Error> {
    let sandbox = sandbox::detect(env);
    let desktop = desktop::current(env);
    crate::trace::debug!(
        sandbox = sandbox.name(),
        route = ?route(sandbox, desktop),
        desktop = ?desktop,
        "choosing the Linux configuration route"
    );
    let config = if let Route::Stores { kioslaverc } = route(sandbox, desktop) {
        desktop_config(desktop, env, kioslaverc)?
    } else {
        crate::trace::info!(
            sandbox = sandbox.name(),
            "the desktop's own settings are not readable from this sandbox, so they \
             are read through org.freedesktop.portal.ProxyResolver instead"
        );
        ProxyConfig::from_records(vec![portal_record(sandbox)?])
    };

    crate::trace::debug!(
        config = %crate::trace::ConfigSummary(&config),
        "read the Linux proxy configuration"
    );
    Ok(config)
}

fn desktop_config(
    desktop: Desktop,
    env: &Env,
    read_kioslaverc: bool,
) -> Result<ProxyConfig, Error> {
    desktop::require_own_store(desktop, desktop::is_compiled_in)?;
    let mut unreadable = Vec::new();
    let kde = || {
        if read_kioslaverc {
            kde_store(env)
        } else {
            Ok(Reading::Absent)
        }
    };
    let (gsettings, kioslaverc) =
        desktop::read_in_order(desktop, gnome_store, kde, &mut unreadable)?;
    crate::trace::debug!(
        gsettings = ?gsettings,
        kioslaverc = ?kioslaverc,
        "read both Linux desktop stores"
    );

    let config = desktop::assemble(desktop, &gsettings, &kioslaverc).ok_or(Error::Unsupported)?;
    Ok(config.with_unreadable(unreadable))
}

#[cfg(feature = "linux-gnome")]
fn gnome_store() -> Result<Reading, Error> {
    super::gnome::read_store()
}

#[cfg(not(feature = "linux-gnome"))]
fn gnome_store() -> Result<Reading, Error> {
    Ok(Reading::Absent)
}

#[cfg(feature = "linux-kde")]
fn kde_store(env: &Env) -> Result<Reading, Error> {
    super::kde::read_store(env)
}

#[cfg(not(feature = "linux-kde"))]
fn kde_store(_env: &Env) -> Result<Reading, Error> {
    Ok(Reading::Absent)
}

#[cfg(feature = "linux-gnome")]
fn portal_record(sandbox: Sandbox) -> Result<SourceRecord, Error> {
    super::portal::read_record(sandbox)
}

#[cfg(not(feature = "linux-gnome"))]
fn portal_record(sandbox: Sandbox) -> Result<SourceRecord, Error> {
    Err(Error::Sandboxed {
        sandbox: sandbox.name().to_owned(),
        reason: "the desktop's own settings are not readable from this sandbox, and the \
                 org.freedesktop.portal.ProxyResolver fallback needs the `linux-gnome` \
                 feature"
            .to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_route_reads_kioslaverc_only_where_it_is_the_hosts() {
        let dconf = Sandbox::Flatpak { dconf_access: true };
        let no_dconf = Sandbox::Flatpak {
            dconf_access: false,
        };
        let gsettings = if cfg!(feature = "linux-gnome") {
            Route::Stores { kioslaverc: false }
        } else {
            Route::Portal
        };
        for (sandbox, desktop, expected) in [
            (
                Sandbox::None,
                Desktop::Kde,
                Route::Stores { kioslaverc: true },
            ),
            (
                Sandbox::None,
                Desktop::Gnome,
                Route::Stores { kioslaverc: true },
            ),
            (
                Sandbox::None,
                Desktop::Unknown,
                Route::Stores { kioslaverc: true },
            ),
            (dconf, Desktop::Gnome, gsettings),
            (dconf, Desktop::Unknown, gsettings),
            (dconf, Desktop::Kde, Route::Portal),
            (no_dconf, Desktop::Gnome, Route::Portal),
            (Sandbox::Snap, Desktop::Gnome, Route::Portal),
            (Sandbox::Snap, Desktop::Kde, Route::Portal),
        ] {
            assert_eq!(route(sandbox, desktop), expected, "{sandbox:?} {desktop:?}");
        }
    }
}
