use url::Url;

use crate::config::{ProxyConfig, ProxyConfigSource};
use crate::error::Error;
use crate::resolve::ProxyStep;
use crate::settings::{Effective, PacSource};

/// Resolves the [`PacSource::Url`] configuration `ConnectivityManager` reports by
/// asking `ProxySelector.getDefault().select(uri)`.
///
/// The selector reads the system settings at the time of the call, not the [`ProxyConfig`]
/// passed in. So only a `Pac` mode that came from
/// [`ConnectivityManager`](ProxyConfigSource::ConnectivityManager) is resolved, and only while
/// the system still names the same PAC URL. The framework is reached the same way as when
/// reading the settings: through the `JavaVM` and `Context` the host gave `android::init`,
/// or else the ones it registered with `ndk-context`.
///
/// [`PacPolicy`](crate::pac::PacPolicy) does not apply: the system service runs the script
/// with real DNS.
///
/// The selector returns `DIRECT` when the PAC service is unreachable or fails. It also
/// returns `DIRECT` when the script returns only entries it cannot parse. It parses `DIRECT`,
/// `PROXY` and `SOCKS`, not `HTTPS` or `SOCKS5`. So a [`Direct`](ProxyStep::Direct) from this
/// resolver can mean any of those.
#[derive(Debug, Clone, Default)]
pub struct AndroidPacResolver {
    _private: (),
}

impl AndroidPacResolver {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Like [`resolve_with_pac`](crate::resolve_with_pac), with the system PAC service
    /// evaluating the script. A URL with no host is Direct in every PAC mode.
    ///
    /// Blocks on the framework's call into the PAC service.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] when the framework cannot be reached, when the system settings no longer
    /// name the PAC URL `config` holds, or when the process's default `ProxySelector` is not
    /// the system's PAC selector. The system installs that selector a moment after a switch to
    /// PAC, and an app can replace it. [`Error::PacInvalidResult`] when the answer has no
    /// element a client could use; an unusable element next to a usable one is skipped. For
    /// every other mode, the errors of [`resolve`](crate::resolve()).
    pub fn resolve_config(&self, config: &ProxyConfig, url: &Url) -> Result<Vec<ProxyStep>, Error> {
        let effective = config.effective();
        match effective {
            Effective::Pac(PacSource::Url(_) | PacSource::Inline(_)) | Effective::AutoDetect
                if !crate::endpoint::has_request_host(url) =>
            {
                Ok(vec![ProxyStep::Direct])
            }
            Effective::Pac(PacSource::Url(pac_url))
                if config.primary().is_some_and(|record| {
                    record.source == ProxyConfigSource::ConnectivityManager
                }) =>
            {
                resolve(url, pac_url)
            }
            _ => crate::resolve::resolve_effective(effective, url),
        }
    }
}

fn resolve(url: &Url, pac_url: &Url) -> Result<Vec<ProxyStep>, Error> {
    let target = crate::pac::sanitize_url(url);
    let (live, selected) =
        crate::sys::android::select(&crate::sys::proxy_info::java_uri_text(&target))?;
    let live = live.and_then(|live| Url::parse(&live).ok());
    if live.as_ref() != Some(pac_url) {
        return Err(Error::io(
            "resolving PAC through ProxySelector",
            std::io::Error::other("the system proxy settings no longer name this PAC script"),
        ));
    }
    let Some(selected) = selected else {
        return Err(Error::io(
            "resolving PAC through ProxySelector",
            std::io::Error::other(
                "the default ProxySelector is not the system's PacProxySelector: the process \
                 has not installed it yet, or the app replaced it",
            ),
        ));
    };
    crate::sys::proxy_info::steps_from_selected(&selected)
}
