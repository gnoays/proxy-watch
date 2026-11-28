use std::time::Instant;

use rquickjs::context::EvalOptions;
use rquickjs::convert::Coerced;
use rquickjs::function::{Opt, Rest};
use rquickjs::{CatchResultExt, CaughtError, Context, Ctx, FromJs, Function, Runtime, Value};
use url::Url;

use crate::error::Error;
use crate::resolve::ProxyStep;

use super::policy::PacPolicy;
use super::result::parse_find_proxy_result;
use super::{PacEvaluator, PacScript, budget, hostfn};

const MEMORY_LIMIT: usize = 64 * 1024 * 1024;

const NO_ENTRY_POINT: &str = "the PAC script defines no FindProxyForURL function on its global \
                              object (a `let` or `const` declaration does not put one there)";

const STACK_LIMIT: usize = 256 * 1024;

/// [`PacEvaluator`] on QuickJS. Calls `FindProxyForURL` if it is a function, and
/// `FindProxyForURLEx` only when `FindProxyForURL` is not. The host functions of the `Ex` set
/// are not registered.
///
/// Of [`PacPolicy`]'s limits it enforces the timeout. A script still running at the
/// deadline is interrupted when it next runs bytecode or a regular expression, so the call
/// returns at the deadline either way. Until the interrupt lands, the thread stays busy.
/// That lasts while the script waits in a host function such as `dnsResolve` on the system
/// resolver, or runs inside a built-in that does not check for the interrupt: a single
/// `'a'.repeat(1 << 18).indexOf(...)` with a long near-match needle can compute for minutes.
/// Such a thread gives its slot back at the deadline and counts against a separate overdue
/// limit, so later calls keep running; once that limit is full too, slots stay taken. A
/// script that is not trusted belongs in `pac-subprocess`, which kills its worker at the
/// deadline. A fixed 64 MiB heap and 256 KiB native stack bound the script, which gets an
/// exception
/// instead of aborting the process. The heap limit is removed if anything in the build turns
/// on `rquickjs`'s `rust-alloc` or `allocator` feature. The entry point is read from the
/// global object: a `function` or `var` declaration puts it there, a `let` or `const` one
/// does not. The host-function settings (DNS, internal addresses, `myIpAddress`, the clock
/// and the UTC offset) all apply.
///
/// ```
/// # #[cfg(pac_quickjs)] {
/// use proxy_watch::pac::{PacEvaluator, PacPolicy, PacScript, QuickJsEvaluator};
/// use proxy_watch::Url;
///
/// let evaluator = QuickJsEvaluator::new(PacPolicy::new());
/// let script = PacScript::new("function FindProxyForURL(url, host) { return 'DIRECT'; }");
/// let url = Url::parse("http://example.com/").unwrap();
///
/// let steps = evaluator.evaluate(&script, &url, "example.com")?;
/// assert!(steps[0].is_direct());
/// # }
/// # Ok::<(), proxy_watch::Error>(())
/// ```
#[derive(Debug, Clone)]
pub struct QuickJsEvaluator {
    policy: PacPolicy,
}

impl QuickJsEvaluator {
    #[must_use]
    pub fn new(policy: PacPolicy) -> Self {
        Self { policy }
    }

    #[must_use]
    pub fn policy(&self) -> &PacPolicy {
        &self.policy
    }
}

impl PacEvaluator for QuickJsEvaluator {
    fn evaluate(&self, script: &PacScript, url: &Url, host: &str) -> Result<Vec<ProxyStep>, Error> {
        let url = &crate::pac::sanitize_url(url);
        let policy = self.policy;
        match policy.timeout() {
            Some(timeout) => {
                let (source, url, host) = (
                    script.source().to_owned(),
                    url.as_str().to_owned(),
                    host.to_owned(),
                );
                budget::run_with_timeout(timeout, &budget::SLOTS, move |deadline| {
                    run(&source, &url, &host, policy, deadline).map_err(|error| match deadline {
                        Some(deadline) if Instant::now() >= deadline => {
                            Error::PacTimeout { timeout }
                        }
                        _ => error,
                    })
                })
            }
            None => run(script.source(), url.as_str(), host, policy, None),
        }
    }
}

fn run(
    source: &str,
    url: &str,
    host: &str,
    policy: PacPolicy,
    deadline: Option<Instant>,
) -> Result<Vec<ProxyStep>, Error> {
    parse_find_proxy_result(&run_raw(source, url, host, policy, deadline)?)
}

pub(super) fn run_raw(
    source: &str,
    url: &str,
    host: &str,
    policy: PacPolicy,
    deadline: Option<Instant>,
) -> Result<String, Error> {
    let setup = |error: rquickjs::Error| {
        Error::pac_evaluation(format!("could not start the QuickJS runtime: {error}"))
    };
    let runtime = Runtime::new().map_err(setup)?;
    runtime.set_memory_limit(MEMORY_LIMIT);
    runtime.set_max_stack_size(STACK_LIMIT);
    if let Some(deadline) = deadline {
        runtime.set_interrupt_handler(Some(Box::new(move || Instant::now() >= deadline)));
    }
    let context = Context::full(&runtime).map_err(setup)?;

    context.with(|ctx| {
        register_host_functions(&ctx, policy).map_err(|error| {
            Error::pac_evaluation(format!("could not install the PAC host functions: {error}"))
        })?;

        let mut options = EvalOptions::default();
        options.strict = false;
        ctx.eval_with_options::<(), _>(source, options)
            .catch(&ctx)
            .map_err(|error| failure("the PAC script failed to load", &ctx, error))?;

        let globals = ctx.globals();
        let mut callee = None;
        for name in ["FindProxyForURL", "FindProxyForURLEx"] {
            let value: Value = globals
                .get(name)
                .catch(&ctx)
                .map_err(|error| failure("reading the PAC entry point failed", &ctx, error))?;
            if let Some(function) = value.into_function() {
                callee = Some(function);
                break;
            }
        }
        let Some(callee) = callee else {
            return Err(Error::pac_evaluation(NO_ENTRY_POINT));
        };

        let returned: Value = callee
            .call((url, host))
            .catch(&ctx)
            .map_err(|error| failure("FindProxyForURL failed", &ctx, error))?;
        let Some(returned) = returned.as_string() else {
            return Err(Error::pac_invalid_result(format!(
                "a {} instead of a string",
                returned.type_name()
            )));
        };
        let text = returned
            .to_string()
            .catch(&ctx)
            .map_err(|error| failure("reading the FindProxyForURL answer failed", &ctx, error))?;

        Ok(text)
    })
}

fn failure<'js>(what: &str, ctx: &Ctx<'js>, error: CaughtError<'js>) -> Error {
    let detail = match error {
        CaughtError::Exception(exception) => exception.message().unwrap_or_default(),
        CaughtError::Value(value) => Coerced::<String>::from_js(ctx, value)
            .map_or_else(|_| "a value that is not a string".to_owned(), |text| text.0),
        CaughtError::Error(error) => error.to_string(),
    };
    Error::pac_evaluation(format!("{what}: {detail}"))
}

fn text(arg: Opt<Coerced<String>>) -> String {
    arg.0
        .map_or_else(|| String::from("undefined"), |text| text.0)
}

fn host_arg(arg: Opt<Value<'_>>) -> rquickjs::Result<(String, bool)> {
    let Some(value) = arg.0 else {
        return Ok((String::from("undefined"), false));
    };
    let is_string = value.is_string();
    let ctx = value.ctx().clone();
    Ok((Coerced::<String>::from_js(&ctx, value)?.0, is_string))
}

fn strict_text<'js>(
    ctx: &Ctx<'js>,
    function: &str,
    arg: Opt<Value<'js>>,
) -> rquickjs::Result<String> {
    match arg.0.as_ref().and_then(Value::as_string) {
        Some(text) => text.to_string(),
        None => Err(rquickjs::Exception::throw_type(
            ctx,
            &format!("{function} takes a string"),
        )),
    }
}

fn string_arg(arg: Opt<Value<'_>>) -> rquickjs::Result<Option<String>> {
    arg.0
        .and_then(|value| value.as_string().map(rquickjs::String::to_string))
        .transpose()
}

const MAX_RANGE_ARGS: usize = 7;

fn texts<'js>(args: Rest<Value<'js>>) -> rquickjs::Result<Option<Vec<String>>> {
    if args.0.len() > MAX_RANGE_ARGS {
        return Ok(None);
    }
    args.0
        .into_iter()
        .map(|value| Ok(Coerced::<String>::from_js(&value.ctx().clone(), value)?.0))
        .collect::<rquickjs::Result<_>>()
        .map(Some)
}

fn register_host_functions<'js>(ctx: &Ctx<'js>, policy: PacPolicy) -> rquickjs::Result<()> {
    let globals = ctx.globals();
    let bind = |name: &str, function: Function<'js>| globals.set(name, function);

    bind(
        "isPlainHostName",
        Function::new(
            ctx.clone(),
            |ctx: Ctx<'js>, host: Opt<Value<'js>>| -> rquickjs::Result<bool> {
                let host = strict_text(&ctx, "isPlainHostName", host)?;
                Ok(hostfn::is_plain_host_name(&host))
            },
        )?,
    )?;
    bind(
        "dnsDomainIs",
        Function::new(
            ctx.clone(),
            |ctx: Ctx<'js>,
             host: Opt<Value<'js>>,
             domain: Opt<Value<'js>>|
             -> rquickjs::Result<bool> {
                let host = strict_text(&ctx, "dnsDomainIs", host)?;
                let domain = strict_text(&ctx, "dnsDomainIs", domain)?;
                Ok(hostfn::dns_domain_is(&host, &domain))
            },
        )?,
    )?;
    bind(
        "localHostOrDomainIs",
        Function::new(ctx.clone(), |host, hostdom| {
            hostfn::local_host_or_domain_is(&text(host), &text(hostdom))
        })?,
    )?;
    bind(
        "isResolvable",
        Function::new(ctx.clone(), move |host| -> rquickjs::Result<bool> {
            Ok(string_arg(host)?.is_some_and(|host| hostfn::is_resolvable(&host, &policy)))
        })?,
    )?;
    bind(
        "isInNet",
        Function::new(
            ctx.clone(),
            move |host, pattern, mask| -> rquickjs::Result<bool> {
                let (host, is_string) = host_arg(host)?;
                let (pattern, mask) = (text(pattern), text(mask));
                Ok(if is_string {
                    hostfn::is_in_net(&host, &pattern, &mask, &policy)
                } else {
                    hostfn::is_in_net_unresolved(&host, &pattern, &mask)
                })
            },
        )?,
    )?;
    bind(
        "dnsResolve",
        Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, host| -> rquickjs::Result<Value<'js>> {
                let address =
                    string_arg(host)?.and_then(|host| hostfn::dns_resolve(&host, &policy));
                Ok(match address {
                    Some(address) => {
                        rquickjs::String::from_str(ctx, &address.to_string())?.into_value()
                    }
                    None => Value::new_null(ctx),
                })
            },
        )?,
    )?;
    bind(
        "myIpAddress",
        Function::new(ctx.clone(), move || {
            hostfn::my_ip_address(&policy).to_string()
        })?,
    )?;
    bind(
        "dnsDomainLevels",
        Function::new(
            ctx.clone(),
            |ctx: Ctx<'js>, host: Opt<Value<'js>>| -> rquickjs::Result<f64> {
                let host = strict_text(&ctx, "dnsDomainLevels", host)?;
                Ok(hostfn::dns_domain_levels(&host) as f64)
            },
        )?,
    )?;
    bind(
        "shExpMatch",
        Function::new(ctx.clone(), |text_arg, pattern| {
            hostfn::sh_exp_match(&text(text_arg), &text(pattern))
        })?,
    )?;
    bind(
        "weekdayRange",
        Function::new(ctx.clone(), move |args| {
            Ok::<_, rquickjs::Error>(
                texts(args)?.is_some_and(|args| hostfn::weekday_range(&args, &policy)),
            )
        })?,
    )?;
    bind(
        "dateRange",
        Function::new(ctx.clone(), move |args| {
            Ok::<_, rquickjs::Error>(
                texts(args)?.is_some_and(|args| hostfn::date_range(&args, &policy)),
            )
        })?,
    )?;
    bind(
        "timeRange",
        Function::new(ctx.clone(), move |args| {
            Ok::<_, rquickjs::Error>(
                texts(args)?.is_some_and(|args| hostfn::time_range(&args, &policy)),
            )
        })?,
    )?;
    bind(
        "alert",
        Function::new(ctx.clone(), |message| hostfn::alert(&text(message)))?,
    )?;
    bind(
        "convert_addr",
        Function::new(
            ctx.clone(),
            |ctx: Ctx<'js>, address: Opt<Value<'js>>| -> rquickjs::Result<f64> {
                let address = strict_text(&ctx, "convert_addr", address)?;
                Ok(f64::from(hostfn::convert_addr(&address)))
            },
        )?,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;

    fn steps(source: &str, url: &str, policy: PacPolicy) -> Result<Vec<ProxyStep>, Error> {
        let url = Url::parse(url).unwrap();
        let host = url.host_str().unwrap_or_default().to_owned();
        QuickJsEvaluator::new(policy).evaluate(&PacScript::new(source), &url, &host)
    }

    fn run_until(source: &str, budget: Duration) -> Result<Vec<ProxyStep>, Error> {
        run(
            source,
            "http://a/",
            "a",
            PacPolicy::new(),
            Some(Instant::now() + budget),
        )
    }

    #[test]
    fn a_constant_script_returns_direct() {
        let result = steps(
            "function FindProxyForURL(url, host) { return 'DIRECT'; }",
            "http://example.com/",
            PacPolicy::new(),
        )
        .unwrap();
        assert_eq!(result, vec![ProxyStep::Direct]);
    }

    #[test]
    fn only_a_string_host_is_looked_up_in_dns() {
        let policy = PacPolicy::new()
            .with_dns_resolution(true)
            .with_internal_addresses(true);
        let hits = |host: &str, expected: &str| {
            steps(
                &format!(
                    "function FindProxyForURL(url, host) {{
                        var named = {host};
                        var hits = [
                            isInNet(named, '127.0.0.0', '255.0.0.0'),
                            isResolvable(named),
                            dnsResolve(named) !== null,
                        ];
                        return hits.join(',') === '{expected}' ? 'DIRECT' : 'PROXY no:1';
                    }}"
                ),
                "http://example.com/",
                policy,
            )
            .unwrap()
                == [ProxyStep::Direct]
        };
        assert!(hits("'localhost'", "true,true,true"));
        assert!(hits(
            "({ toString: function () { return 'localhost'; } })",
            "false,false,false"
        ));
        assert!(hits(
            "({ toString: function () { return '127.0.0.1'; } })",
            "true,false,false"
        ));
        assert!(hits("null", "false,false,false"));
    }

    #[test]
    fn a_host_that_has_no_string_form_is_not_looked_up_and_not_converted() {
        let result = steps(
            "function FindProxyForURL(url, host) {
                var odd = [Symbol(), Object.create(null)];
                var hits = odd.map(function (named) {
                    return isResolvable(named) || dnsResolve(named) !== null;
                });
                return hits.join(',') === 'false,false' ? 'DIRECT' : 'PROXY no:1';
            }",
            "http://example.com/",
            PacPolicy::new().with_dns_resolution(true),
        )
        .unwrap();
        assert_eq!(result, vec![ProxyStep::Direct]);
    }

    #[test]
    fn a_domain_test_of_a_failed_lookup_is_an_error_not_a_direct_route() {
        for test in [
            "dnsDomainIs(dnsResolve(host), '')",
            "dnsDomainIs(host, dnsResolve(host))",
            "convert_addr(dnsResolve(host)) == 0",
        ] {
            let error = steps(
                &format!(
                    "function FindProxyForURL(url, host) {{
                        if ({test}) return 'DIRECT';
                        return 'PROXY p:1';
                    }}"
                ),
                "http://unresolvable.invalid/",
                PacPolicy::new(),
            )
            .unwrap_err();
            assert!(
                matches!(error, Error::PacEvaluation { .. }),
                "{test}: {error:?}"
            );
        }
    }

    #[test]
    fn an_undefined_host_or_domain_is_an_error_not_a_direct_route() {
        for test in [
            "isPlainHostName(undefined)",
            "dnsDomainIs(host, missing)",
            "dnsDomainIs(undefined, '')",
            "dnsDomainLevels(undefined) == 0",
        ] {
            let error = steps(
                &format!(
                    "function FindProxyForURL(url, host) {{
                        var missing;
                        if ({test}) return 'DIRECT';
                        return 'PROXY p:1';
                    }}"
                ),
                "http://example.com/",
                PacPolicy::new(),
            )
            .unwrap_err();
            assert!(
                matches!(error, Error::PacEvaluation { .. }),
                "{test}: {error:?}"
            );
        }
    }

    #[test]
    fn a_domain_level_count_of_a_failed_lookup_is_an_error_not_a_direct_route() {
        let error = steps(
            "function FindProxyForURL(url, host) {
                if (dnsDomainLevels(dnsResolve(host)) == 0) return 'DIRECT';
                return 'PROXY p:1';
            }",
            "http://unresolvable.invalid/",
            PacPolicy::new(),
        )
        .unwrap_err();
        assert!(matches!(error, Error::PacEvaluation { .. }), "{error:?}");
    }

    #[test]
    fn a_plain_host_name_test_of_a_failed_lookup_is_an_error_not_a_direct_route() {
        let error = steps(
            "function FindProxyForURL(url, host) {
                if (isPlainHostName(dnsResolve(host))) return 'DIRECT';
                return 'PROXY p:1';
            }",
            "http://unresolvable.invalid/",
            PacPolicy::new(),
        )
        .unwrap_err();
        assert!(matches!(error, Error::PacEvaluation { .. }), "{error:?}");
    }

    #[test]
    fn only_the_empty_answer_is_direct_among_answers_that_name_nothing() {
        let answer = |body: &str| {
            steps(
                &format!("function FindProxyForURL(url, host) {{ return {body}; }}"),
                "http://example.com/",
                PacPolicy::new(),
            )
        };
        assert_eq!(answer("''").unwrap(), [ProxyStep::Direct]);
        for body in [
            "'   '",
            "';'",
            "'NONSENSE'",
            "'PROXY'",
            "undefined",
            "null",
            "42",
            "[]",
            "[null]",
            "['DIRECT']",
            "new String('')",
            "{ toString() { return ''; } }",
        ] {
            assert!(
                matches!(answer(body), Err(Error::PacInvalidResult { .. })),
                "{body}"
            );
        }
    }

    #[test]
    fn a_script_loads_as_a_sloppy_script_as_browsers_load_it() {
        let result = steps(
            "function FindProxyForURL(url, host) {
                 ip = '10.0.0.1';
                 if (ip === '10.0.0.1' && 010 === 8) { return 'PROXY p.example:8080'; }
                 return 'DIRECT';
             }",
            "http://example.com/",
            PacPolicy::new(),
        )
        .unwrap();
        assert_eq!(result.len(), 1, "{result:?}");
        assert_ne!(result[0], ProxyStep::Direct);
    }

    #[test]
    fn a_zero_timeout_is_a_budget_of_nothing_not_the_absence_of_one() {
        let error = steps(
            "function FindProxyForURL(url, host) { return 'DIRECT'; }",
            "http://example.com/",
            PacPolicy::new().with_timeout(Some(Duration::ZERO)),
        )
        .unwrap_err();
        assert!(
            matches!(error, Error::PacTimeout { timeout } if timeout.is_zero()),
            "{error:?}"
        );
    }

    #[test]
    fn the_script_is_handed_a_sanitized_url_and_the_host() {
        let source = "function FindProxyForURL(url, host) {
                 if (url === 'http://example.net/a/b?q=1' && host === 'example.net') {
                     return 'DIRECT';
                 }
                 return 'PROXY leaked:1';
             }";
        let result = steps(
            source,
            "http://alice:hunter2@example.net/a/b?q=1#frag",
            PacPolicy::new(),
        )
        .unwrap();
        assert_eq!(result, vec![ProxyStep::Direct]);
    }

    #[test]
    fn the_plain_entry_point_wins_and_ex_runs_when_alone() {
        let both = "function FindProxyForURL(url, host) { return 'PROXY plain:1'; }
                    function FindProxyForURLEx(url, host) { return 'PROXY ex:1'; }";
        let result = steps(both, "http://example.com/", PacPolicy::new()).unwrap();
        assert_eq!(result[0].endpoint().unwrap().authority(), "plain:1");

        let ex = "function FindProxyForURLEx(url, host) { return 'PROXY ex:1'; }";
        let result = steps(ex, "http://example.com/", PacPolicy::new()).unwrap();
        assert_eq!(result[0].endpoint().unwrap().authority(), "ex:1");
    }

    #[test]
    fn every_host_function_is_bound() {
        let source = "function FindProxyForURL(url, host) {
                 alert('hello');
                 var used = [
                     isPlainHostName(host),
                     dnsDomainIs(host, '.example'),
                     localHostOrDomainIs(host, 'www.example'),
                     isResolvable(host),
                     isInNet(host, '10.0.0.0', '255.0.0.0'),
                     dnsResolve(host),
                     myIpAddress(),
                     dnsDomainLevels(host),
                     shExpMatch(url, 'http:*'),
                     weekdayRange('MON', 'FRI'),
                     dateRange('JAN', 'DEC'),
                     timeRange(0, 23),
                     convert_addr('127.0.0.1')
                 ];
                 return 'PROXY ok:' + used.length;
             }";
        let result = steps(source, "http://example.com/", PacPolicy::new()).unwrap();
        assert_eq!(result[0].endpoint().unwrap().port, 13);
    }

    #[test]
    fn an_argument_the_script_leaves_out_is_read_as_undefined() {
        let source = "function FindProxyForURL(url, host) {
                 function answer(call) {
                     try { return String(call()); }
                     catch (e) { return e instanceof TypeError ? 'T' : 'E'; }
                 }
                 function row(u) {
                     return [
                         answer(function () { return u.length ? isPlainHostName(u[0]) : isPlainHostName(); }),
                         answer(function () { return u.length ? dnsDomainIs(host, u[0]) : dnsDomainIs(host); }),
                         answer(function () { return u.length ? localHostOrDomainIs(host, u[0]) : localHostOrDomainIs(host); }),
                         answer(function () { return u.length ? shExpMatch('undefined', u[0]) : shExpMatch('undefined'); }),
                         answer(function () { return u.length ? isInNet(u[0], '0.0.0.0', '0.0.0.0') : isInNet(); }),
                         answer(function () { return u.length ? dnsResolve(u[0]) : dnsResolve(); }),
                         answer(function () { return u.length ? dnsDomainLevels(u[0]) : dnsDomainLevels(); }),
                         answer(function () { return u.length ? convert_addr(u[0]) : convert_addr(); })
                     ].join('-');
                 }
                 var left_out = row([]);
                 if (left_out !== row([undefined])) return 'PROXY mismatch:1';
                 return 'PROXY ' + left_out + ':1';
             }";
        let result = steps(source, "http://example.com/", PacPolicy::new()).unwrap();
        assert_eq!(
            result[0].endpoint().unwrap().authority(),
            "t-t-false-true-false-null-t-t:1"
        );
    }

    #[test]
    fn a_range_call_too_long_to_answer_converts_none_of_its_arguments() {
        let source = "function FindProxyForURL(url, host) {
                 var n = 0;
                 var o = { toString: function () { n++; return '1'; } };
                 var eight = [o, o, o, o, o, o, o, o];
                 var answers = [
                     weekdayRange.apply(null, eight),
                     dateRange.apply(null, eight),
                     timeRange.apply(null, eight)
                 ];
                 var before = n;
                 timeRange(o, o, o, o, o, o, o);
                 return 'PROXY ' + answers.join('-') + '-' + before + '-' + n + ':1';
             }";
        let result = steps(source, "http://example.com/", PacPolicy::new()).unwrap();
        assert_eq!(
            result[0].endpoint().unwrap().authority(),
            "false-false-false-0-7:1"
        );
    }

    #[test]
    fn each_host_function_receives_its_arguments_in_the_documented_order() {
        let source = "function FindProxyForURL(url, host) {
                 return 'PROXY ' + [
                     dnsDomainIs('www.corp.example', '.corp.example'),
                     localHostOrDomainIs('www', 'www.corp.example'),
                     isInNet('10.0.1.5', '10.0.0.0', '255.255.0.0'),
                     isInNet('10.0.1.5', '10.0.0.0', '255.255.255.0'),
                     shExpMatch('http://www.corp.example/x', 'http://*.corp.example/*')
                 ].map(String).join('-') + ':1';
             }";
        let result = steps(source, "http://example.com/", PacPolicy::new()).unwrap();
        assert_eq!(
            result[0].endpoint().unwrap().authority(),
            "true-true-true-false-true:1"
        );
    }

    #[test]
    fn the_policy_reaches_the_host_functions() {
        let source = "function FindProxyForURL(url, host) {
                 if (dnsResolve(host) != null) { return 'PROXY leaked:1'; }
                 if (weekdayRange('MON', 'FRI') && timeRange(9, 17) && dateRange('FEB')) {
                     return 'PROXY ' + myIpAddress() + ':1';
                 }
                 return 'DIRECT';
             }";
        let policy = PacPolicy::new()
            .with_my_ip_address("192.0.2.7".parse().unwrap())
            .with_now(UNIX_EPOCH + Duration::from_secs(1_709_214_307));
        let result = steps(source, "http://example.com/", policy).unwrap();
        assert_eq!(result[0].endpoint().unwrap().authority(), "192.0.2.7:1");
    }

    #[test]
    fn an_endless_loop_is_interrupted_at_the_deadline() {
        let started = Instant::now();
        let error = run_until(
            "function FindProxyForURL(url, host) { for (;;) {} }",
            Duration::from_millis(100),
        )
        .unwrap_err();
        assert!(matches!(error, Error::PacEvaluation { .. }), "{error:?}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_loop_split_across_calls_is_interrupted_too() {
        let started = Instant::now();
        let error = run_until(
            "function spin() { for (var i = 0; i < 1000; i++) {} }
             function FindProxyForURL(url, host) { for (;;) { spin(); } }",
            Duration::from_millis(100),
        )
        .unwrap_err();
        assert!(matches!(error, Error::PacEvaluation { .. }), "{error:?}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_backtracking_regular_expression_is_interrupted() {
        let started = Instant::now();
        let error = run_until(
            "function FindProxyForURL(url, host) {
                 return /^(a+)+$/.test('a'.repeat(40) + 'b') ? 'DIRECT' : 'PROXY p:1';
             }",
            Duration::from_millis(100),
        )
        .unwrap_err();
        assert!(matches!(error, Error::PacEvaluation { .. }), "{error:?}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn deep_nesting_is_an_error_not_an_abort() {
        let source = format!(
            "function FindProxyForURL(url, host) {{ return {}1{}; }}",
            "(".repeat(100_000),
            ")".repeat(100_000)
        );
        let error = steps(&source, "http://a/", PacPolicy::new()).unwrap_err();
        assert!(matches!(error, Error::PacEvaluation { .. }), "{error:?}");
    }

    #[test]
    fn unbounded_recursion_is_an_error() {
        let error = steps(
            "function boom(n) { return boom(n + 1); }
             function FindProxyForURL(url, host) { return boom(0); }",
            "http://a/",
            PacPolicy::new(),
        )
        .unwrap_err();
        assert!(matches!(error, Error::PacEvaluation { .. }), "{error:?}");
    }

    #[test]
    fn the_heap_is_bounded() {
        let error = steps(
            "function FindProxyForURL(url, host) {
                 var kept = new ArrayBuffer(128 * 1024 * 1024);
                 return kept.byteLength > 0 ? 'DIRECT' : 'PROXY p:1';
             }",
            "http://a/",
            PacPolicy::new().with_timeout(None),
        )
        .unwrap_err();
        assert!(matches!(error, Error::PacEvaluation { .. }), "{error:?}");
    }

    #[test]
    fn a_thrown_string_is_masked_and_sanitized_end_to_end() {
        let error = steps(
            "function FindProxyForURL(url, host) { \
                 throw 'leaked http://alice:hunter2@proxy.corp/x.pac\\nWARN forged line'; \
             }",
            "http://a/",
            PacPolicy::new(),
        )
        .unwrap_err();
        let display = error.to_string();
        let debug = format!("{error:?}");
        assert!(matches!(error, Error::PacEvaluation { .. }), "{error:?}");
        assert!(!display.contains("hunter2"), "{display}");
        assert!(!debug.contains("hunter2"), "{debug}");
        assert!(!display.contains('\n'), "{display}");
        assert!(display.contains("proxy.corp"), "{display}");
    }

    #[test]
    fn a_throwing_entry_point_getter_is_not_reported_as_a_missing_entry_point() {
        let error = steps(
            "Object.defineProperty(globalThis, 'FindProxyForURL', {
                 get: function () { throw new Error('tripwire'); }
             });",
            "http://a/",
            PacPolicy::new(),
        )
        .unwrap_err();
        assert!(!is_missing_entry_point(&error), "{error}");
        assert!(error.to_string().contains("tripwire"), "{error}");
    }

    fn is_missing_entry_point(error: &Error) -> bool {
        matches!(error, Error::PacEvaluation { reason } if reason == super::NO_ENTRY_POINT)
    }

    #[test]
    fn a_script_without_the_entry_point_is_an_error() {
        let error = steps("var x = 1;", "http://a/", PacPolicy::new()).unwrap_err();
        assert!(is_missing_entry_point(&error), "{error}");
    }

    #[test]
    fn an_entry_point_a_let_or_const_declares_is_not_on_the_global_object() {
        for declaration in ["let", "const"] {
            let source =
                format!("{declaration} FindProxyForURL = function () {{ return 'DIRECT'; }};");
            let error = steps(&source, "http://a/", PacPolicy::new()).unwrap_err();
            assert!(is_missing_entry_point(&error), "{error}");
        }
        assert!(
            steps(
                "var FindProxyForURL = function () { return 'DIRECT'; };",
                "http://a/",
                PacPolicy::new()
            )
            .is_ok()
        );
    }

    #[test]
    fn a_nonsense_return_value_is_an_error() {
        let error = steps(
            "function FindProxyForURL(url, host) { return 'GOPHER g:70'; }",
            "http://a/",
            PacPolicy::new(),
        )
        .unwrap_err();
        assert!(matches!(error, Error::PacInvalidResult { .. }), "{error:?}");
    }

    #[test]
    fn the_runtime_offers_no_way_out() {
        for name in [
            "fetch",
            "require",
            "XMLHttpRequest",
            "process",
            "std",
            "os",
            "WebAssembly",
        ] {
            let source = format!(
                "function FindProxyForURL(url, host) {{
                     return typeof {name} === 'undefined' ? 'DIRECT' : 'PROXY reachable:1';
                 }}"
            );
            assert_eq!(
                steps(&source, "http://a/", PacPolicy::new()).unwrap(),
                [ProxyStep::Direct],
                "{name}"
            );
        }
    }
}
