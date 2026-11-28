use url::Url;

use super::{PacEvaluator, PacPolicy, PacScript};
use crate::config::ProxyConfig;
use crate::error::Error;
use crate::resolve::ProxyStep;

#[cfg(pac_native)]
use super::NativePacResolver as Native;

/// Sends a whole [`ProxyConfig`] to the PAC engine that handles its setting in force.
///
/// The rules, in order. The first one that matches is used:
///
/// 1. [`Direct`](crate::Effective::Direct) / [`Manual`](crate::Effective::Manual) / an
///    [`Unusable`](crate::PacSource::Unusable) script: [`resolve`](crate::resolve()), bypass
///    list included. A `script` is ignored.
/// 2. A URL with no host (`mailto:`, `data:`): Direct, and no engine runs.
/// 3. A `script` the caller passed: the JS engine, whichever auto-config is in force. A
///    caller who fetched the body has already done what the setting asks for.
/// 4. An [`Inline`](crate::PacSource::Inline) script: the JS engine, with that body.
/// 5. A script [`Url`](crate::PacSource::Url) / [`AutoDetect`](crate::Effective::AutoDetect)
///    with a native resolver attached (`with_native`): that resolver's `resolve_config`
///    answers, its errors included. It is `WinHttpPacResolver` (Windows +
///    `pac-windows-native`), `CfNetworkPacResolver` (macOS + `pac-macos-native`, iOS +
///    `pac-ios-native`) or `AndroidPacResolver` (Android + `pac-android-native`), and its
///    `resolve_config` says which settings and sources it evaluates.
/// 6. Otherwise what [`resolve_with_pac`](crate::resolve_with_pac) says: a script URL →
///    [`Error::PacFetchRequired`], discovery → [`Error::PacNotSupported`].
///
/// "The JS engine" is the evaluator attached with [`with_evaluator`](Self::with_evaluator)
/// when there is one, else [`evaluate`](super::evaluate) under this resolver's [`PacPolicy`].
///
/// A failure is reported, not retried on the other engine. [`PacPolicy`] governs only the JS
/// engine, and the native one uses real DNS and the real local address. A retry would change
/// which policy produced the answer.
///
/// [`PacPolicy::timeout`] bounds only a JS evaluation. A native resolution, download and
/// discovery included, is bounded by the WinHTTP and CFNetwork resolvers' own `timeout`. The Android resolver has no timeout of its own.
///
/// With no evaluator attached and no QuickJS engine compiled in, the JS arms return
/// [`Error::PacEngineUnavailable`]. QuickJS is missing when `pac-quickjs` is off, and on
/// Android and iOS, where the feature builds without it.
///
/// ```
/// # #[cfg(pac_quickjs)] {
/// use proxy_watch::pac::{PacPolicy, PacResolver};
/// use proxy_watch::{ProxyConfig, ProxyConfigSource, ProxyStep, SourceRecord, Url};
///
/// let record = SourceRecord::pac_inline(
///     ProxyConfigSource::Registry,
///     "function FindProxyForURL(u, h) { return 'DIRECT'; }".to_owned(),
/// );
/// let config = ProxyConfig::from_records(vec![record]);
/// let url = Url::parse("http://example.net/").unwrap();
///
/// let resolver = PacResolver::new(PacPolicy::new());
/// assert_eq!(resolver.resolve_config(&config, &url, None)?, vec![ProxyStep::Direct]);
/// # }
/// # Ok::<(), proxy_watch::Error>(())
/// ```
pub struct PacResolver {
    policy: PacPolicy,
    evaluator: Option<Box<dyn PacEvaluator + Send + Sync>>,
    #[cfg(pac_native)]
    native: Option<Native>,
}

impl PacResolver {
    /// A resolver that runs PAC scripts under `policy` and has no native engine attached.
    #[must_use]
    pub fn new(policy: PacPolicy) -> Self {
        Self {
            policy,
            evaluator: None,
            #[cfg(pac_native)]
            native: None,
        }
    }

    /// Attach the native resolver (`WinHttpPacResolver` on Windows, `CfNetworkPacResolver`
    /// on macOS and iOS, `AndroidPacResolver` on Android) for
    /// a script [`Url`](crate::PacSource::Url) and
    /// [`AutoDetect`](crate::Effective::AutoDetect) with no caller-supplied script.
    ///
    /// Takes a built resolver, so the caller handles a failure to open a session and
    /// chooses `with_wpad`.
    #[cfg(pac_native)]
    #[must_use]
    pub fn with_native(mut self, native: Native) -> Self {
        self.native = Some(native);
        self
    }

    /// Attach this target's native resolver, built with its defaults (WPAD off), when a
    /// `pac-*-native` feature enables one; otherwise return `self` unchanged. Available
    /// without `cfg` guards in cross-platform applications.
    ///
    /// # Errors
    ///
    /// What building the native resolver returns: on Windows, a WinHTTP session that
    /// fails to open.
    pub fn with_system_native(self) -> Result<Self, Error> {
        #[cfg(pac_native)]
        let resolver = self.with_native(open_native()?);
        #[cfg(not(pac_native))]
        let resolver = self;
        Ok(resolver)
    }

    #[cfg(pac_native)]
    #[must_use]
    pub fn native(&self) -> Option<&Native> {
        self.native.as_ref()
    }

    /// Run the JS arms on `evaluator` instead of [`evaluate`](super::evaluate), for example
    /// a `SubprocessEvaluator` (feature `pac-subprocess`), so that a script from the
    /// configuration runs in a worker process.
    ///
    /// The evaluator runs under the policy it was built with, and this resolver's
    /// [`policy`](Self::policy) has no effect. The native arm is unchanged: a native resolver
    /// still resolves URL and WPAD modes when no script is passed.
    #[must_use]
    pub fn with_evaluator(mut self, evaluator: impl PacEvaluator + Send + Sync + 'static) -> Self {
        self.evaluator = Some(Box::new(evaluator));
        self
    }

    /// The policy [`evaluate`](super::evaluate) runs under when no evaluator is attached.
    #[must_use]
    pub fn policy(&self) -> &PacPolicy {
        &self.policy
    }

    /// Resolve `url` under `config`, routing as the type documentation lists.
    ///
    /// # Errors
    ///
    /// The errors of the engine the mode was sent to. For the JS arms and the fall-through,
    /// [`resolve_with_pac`]'s errors, with an attached evaluator's own errors in place of
    /// [`evaluate`](super::evaluate)'s. For the native arm, the native resolver's
    /// `resolve_config` errors.
    ///
    /// [`resolve_with_pac`]: crate::resolve_with_pac
    pub fn resolve_config(
        &self,
        config: &ProxyConfig,
        url: &Url,
        script: Option<&PacScript>,
    ) -> Result<Vec<ProxyStep>, Error> {
        #[cfg(pac_native)]
        if let Some(native) = &self.native
            && script.is_none()
            && matches!(
                config.effective(),
                crate::Effective::Pac(crate::PacSource::Url(_)) | crate::Effective::AutoDetect
            )
        {
            return native.resolve_config(config, url);
        }
        crate::resolve::resolve_with_pac_using(config, url, script, |script| {
            match &self.evaluator {
                Some(evaluator) => evaluator.evaluate(
                    script,
                    &super::sanitize_url(url),
                    url.host_str().unwrap_or_default(),
                ),
                None => super::evaluate(script, url, &self.policy),
            }
        })
    }
}

#[cfg(all(windows, feature = "pac-windows-native"))]
fn open_native() -> Result<Native, Error> {
    Native::new()
}

#[cfg(all(pac_native, not(windows)))]
fn open_native() -> Result<Native, Error> {
    Ok(Native::new())
}

impl std::fmt::Debug for PacResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut debug = f.debug_struct("PacResolver");
        debug
            .field("policy", &self.policy)
            .field("evaluator", &self.evaluator.as_ref().map(|_| "attached"));
        #[cfg(pac_native)]
        debug.field("native", &self.native);
        debug.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ProxyConfigSource, SourceRecord};

    #[test]
    fn attaching_the_system_native_keeps_direct_direct() {
        let resolver = PacResolver::new(PacPolicy::new())
            .with_system_native()
            .unwrap();
        #[cfg(pac_native)]
        assert!(resolver.native().is_some());
        let config = ProxyConfig::from_records(vec![SourceRecord::direct(ProxyConfigSource::Env)]);
        let url = Url::parse("http://example.net/").unwrap();
        assert_eq!(
            resolver.resolve_config(&config, &url, None).unwrap(),
            vec![ProxyStep::Direct]
        );
    }
}
