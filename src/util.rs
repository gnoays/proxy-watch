#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HostPortError {
    UnbalancedBracket,
    TextAfterBracket,
    PortOutOfRange { digits: usize },
    PortNotDigits { chars: usize, digits: usize },
}

impl std::fmt::Display for HostPortError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let plural = |n: usize| if n == 1 { "" } else { "s" };
        match *self {
            Self::UnbalancedBracket => f.write_str("unbalanced '[' in IPv6 literal"),
            Self::TextAfterBracket => f.write_str("unexpected trailing text after IPv6 literal"),
            Self::PortOutOfRange { digits } => write!(
                f,
                "invalid port: {digits}-digit number is out of the 0-65535 range"
            ),
            Self::PortNotDigits { chars, digits } => write!(
                f,
                "invalid port: {chars} character{} ({digits} ASCII digit{}, {} other), expected \
                 only ASCII digits 0-9",
                plural(chars),
                plural(digits),
                chars - digits,
            ),
        }
    }
}

pub(crate) fn split_host_port(input: &str) -> Result<(&str, Option<u16>), HostPortError> {
    if input.starts_with('[') {
        let Some(end) = input.find(']') else {
            return Err(HostPortError::UnbalancedBracket);
        };
        let host = &input[..=end];
        let rest = &input[end + 1..];
        if rest.is_empty() {
            return Ok((host, None));
        }
        let Some(port) = rest.strip_prefix(':') else {
            return Err(HostPortError::TextAfterBracket);
        };
        return Ok((host, parse_port(port)?));
    }

    match input.rfind(':') {
        Some(idx) if !input[..idx].contains(':') => {
            Ok((&input[..idx], parse_port(&input[idx + 1..])?))
        }
        _ => Ok((input, None)),
    }
}

fn parse_port(text: &str) -> Result<Option<u16>, HostPortError> {
    if text.is_empty() {
        return Ok(None);
    }
    port_from_digits(text)
        .map(Some)
        .ok_or_else(|| invalid_port(text))
}

pub(crate) fn port_from_digits(text: &str) -> Option<u16> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse::<u16>().ok()
}

fn invalid_port(text: &str) -> HostPortError {
    let chars = text.chars().count();
    let digits = text.chars().filter(char::is_ascii_digit).count();
    if digits == chars {
        HostPortError::PortOutOfRange { digits }
    } else {
        HostPortError::PortNotDigits { chars, digits }
    }
}

pub(crate) fn quote_if_not_credential_shaped(text: &str) -> String {
    if text.contains([':', '%', '@']) {
        return withheld_description(text);
    }
    format!("{text:?}")
}

fn withheld_description(text: &str) -> String {
    let len = text.chars().count();
    format!("<{len} characters, withheld: it may hold a user:password fragment>")
}

pub(crate) fn strip_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host)
}

pub(crate) fn glob_match(pattern: &str, text: &str) -> bool {
    let Some((first, after_first)) = pattern.split_once('*') else {
        return pattern == text;
    };
    let (middle, last) = after_first.rsplit_once('*').unwrap_or(("", after_first));
    let Some(mut rest) = text.strip_prefix(first) else {
        return false;
    };
    for part in middle.split('*') {
        match rest.find(part) {
            Some(idx) => rest = &rest[idx + part.len()..],
            None => return false,
        }
    }
    rest.ends_with(last)
}

pub(crate) fn percent_decode(input: &str) -> String {
    if !input.contains('%') {
        return input.to_owned();
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                out.push((hi * 16 + lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| input.to_owned())
}

pub(crate) const MASK: &str = "***";

pub(crate) fn redact_userinfo(input: &str) -> std::borrow::Cow<'_, str> {
    if !input.contains('@') {
        return std::borrow::Cow::Borrowed(input);
    }

    let mut out = String::with_capacity(input.len());
    let mut masked_any = false;
    for piece in input.split_inclusive(|c: char| c.is_ascii_whitespace()) {
        let word = piece.trim_end_matches(|c: char| c.is_ascii_whitespace());
        match userinfo_span(word, false) {
            Some((start, at)) => {
                out.push_str(&word[..start]);
                out.push_str(MASK);
                out.push_str(&piece[at..]);
                masked_any = true;
            }
            None => out.push_str(piece),
        }
    }
    if masked_any {
        std::borrow::Cow::Owned(out)
    } else {
        std::borrow::Cow::Borrowed(input)
    }
}

pub(crate) fn redact_offending_token(input: &str) -> String {
    let masked = masked_value(input);
    if stranded_userinfo_shaped(&masked) {
        return withheld_description(&masked);
    }
    masked.into_owned()
}

fn masked_value(value: &str) -> std::borrow::Cow<'_, str> {
    match userinfo_span(value, true) {
        Some((start, at)) => {
            std::borrow::Cow::Owned(format!("{}{MASK}{}", &value[..start], &value[at..]))
        }
        None => std::borrow::Cow::Borrowed(value),
    }
}

/// From the end of a leading `scheme://` (else the start) to the last `@`. Without a scheme,
/// a userinfo holding neither `:` nor `%` counts only under `colon_less_too`.
fn userinfo_span(value: &str, colon_less_too: bool) -> Option<(usize, usize)> {
    let at = value.rfind('@')?;
    let start = scheme_end(&value[..at]);
    let userinfo = &value[start..at];
    let masks = !userinfo.is_empty()
        && userinfo != MASK
        && (start > 0 || colon_less_too || userinfo.contains([':', '%']));
    masks.then_some((start, at))
}

fn stranded_userinfo_shaped(token: &str) -> bool {
    let rest = after_scheme(token);
    let rest = rest
        .rsplit_once('@')
        .map_or(rest, |(_, host_port)| host_port);
    let rest = rest.trim();
    let head = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let rest = if head.is_empty() { rest } else { head }.trim();
    if rest.parse::<std::net::Ipv6Addr>().is_ok() {
        return false;
    }
    let host = match rest.rsplit_once(':') {
        Some((head, port)) => {
            let digits = port.strip_prefix('-').unwrap_or(port);
            if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                head
            } else {
                rest
            }
        }
        None => rest,
    };
    let host = strip_brackets(host);
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        return false;
    }
    host.contains([':', '%'])
}

fn after_scheme(token: &str) -> &str {
    &token[scheme_end(token)..]
}

fn scheme_end(text: &str) -> usize {
    match text.find("://") {
        Some(at)
            if !text[..at].trim_start().contains(|c: char| {
                c.is_whitespace() || matches!(c, ':' | '%' | '@' | '/' | '?' | '#')
            }) =>
        {
            at + 3
        }
        _ => 0,
    }
}

/// Hidden and outside semver: the language bindings use it.
#[doc(hidden)]
#[must_use]
pub fn masked_url(text: &str) -> String {
    match url::Url::parse(text) {
        Ok(url) => MaskedUrl(&url).to_string(),
        Err(_) => redact_offending_token(text),
    }
}

#[cfg_attr(
    not(any(
        pac_quickjs,
        feature = "tracing",
        all(target_os = "linux", feature = "linux-gnome")
    )),
    allow(dead_code)
)]
pub(crate) const MAX_UNTRUSTED: usize = 256;

#[cfg_attr(
    not(any(
        pac_quickjs,
        feature = "tracing",
        all(target_os = "linux", feature = "linux-gnome")
    )),
    allow(dead_code)
)]
pub(crate) fn sanitized_char(c: char) -> char {
    if c.is_control() { '.' } else { c }
}

#[cfg_attr(
    not(any(
        pac_quickjs,
        feature = "tracing",
        all(target_os = "linux", feature = "linux-gnome")
    )),
    allow(dead_code)
)]
pub(crate) fn sanitize_untrusted(input: &str) -> String {
    let mut out = String::with_capacity(input.len().min(MAX_UNTRUSTED));
    for character in input.chars().take(MAX_UNTRUSTED) {
        out.push(sanitized_char(character));
    }
    if input.chars().nth(MAX_UNTRUSTED).is_some() {
        out.push('…');
    }
    out
}

#[cfg_attr(
    not(any(feature = "pac", all(target_os = "linux", feature = "linux-gnome"))),
    allow(dead_code)
)]
pub(crate) fn redact_and_sanitize_untrusted(input: &str) -> String {
    let (scanned, cut) = untrusted_scan_prefix(input);
    let controls_replaced: String = scanned.chars().map(sanitized_char).collect();
    let masked = redact_userinfo(&controls_replaced);
    let mut safe = sanitize_untrusted(&masked);
    if cut && masked.chars().nth(MAX_UNTRUSTED).is_none() {
        safe.push('…');
    }
    safe
}

#[cfg_attr(
    not(any(feature = "pac", all(target_os = "linux", feature = "linux-gnome"))),
    allow(dead_code)
)]
pub(crate) const MAX_UNTRUSTED_SCAN: usize = 64 * 1024;

#[cfg_attr(
    not(any(feature = "pac", all(target_os = "linux", feature = "linux-gnome"))),
    allow(dead_code)
)]
fn untrusted_scan_prefix(input: &str) -> (&str, bool) {
    if input.len() <= MAX_UNTRUSTED_SCAN {
        return (input, false);
    }
    let mut end = MAX_UNTRUSTED_SCAN;
    while !input.is_char_boundary(end) {
        end -= 1;
    }
    let word_start = input[..end].rfind(' ').map_or(0, |space| space + 1);
    let word = &input[word_start..end];
    if word.contains([':', '%']) {
        end = word_start;
    }
    (&input[..end], true)
}

pub(crate) fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

pub(crate) struct MaskedUrl<'a>(pub(crate) &'a url::Url);

impl std::fmt::Display for MaskedUrl<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let url = self.0;
        let text = url.as_str();
        if !url.has_authority() {
            return f.write_str(&masked_value(text));
        }
        let after_scheme = url.scheme().len() + "://".len();
        let rest = &text[after_scheme..];
        let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
        match authority.find('@') {
            Some(at) => write!(f, "{}{MASK}{}", &text[..after_scheme], &rest[at..]),
            None => f.write_str(text),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_host_port_cases() {
        assert_eq!(split_host_port("h:80"), Ok(("h", Some(80))));
        assert_eq!(split_host_port("h:"), Ok(("h", None)));
        assert_eq!(split_host_port("h"), Ok(("h", None)));
        assert_eq!(split_host_port("[::1]:8080"), Ok(("[::1]", Some(8080))));
        assert_eq!(split_host_port("[::1]"), Ok(("[::1]", None)));
        assert_eq!(split_host_port("::1"), Ok(("::1", None)));
        assert!(split_host_port("[::1").is_err());
        assert!(split_host_port("h:99999").is_err());
        assert!(split_host_port("h:abc").is_err());
    }

    #[test]
    fn a_signed_port_is_not_a_port_but_a_zero_padded_one_is() {
        assert!(split_host_port("h:+80").is_err());
        assert!(split_host_port("h:-80").is_err());
        assert_eq!(split_host_port("h:080"), Ok(("h", Some(80))));
        assert_eq!(split_host_port("h:00000"), Ok(("h", Some(0))));
    }

    #[test]
    fn invalid_port_reason_never_leaks_fragments_and_still_diagnoses() {
        let secret = "secr3t-must-never-appear";
        let at_secret = "hunter2";

        let error = split_host_port(&format!("bob:{secret}")).unwrap_err();
        assert_eq!(
            error,
            HostPortError::PortNotDigits {
                chars: secret.chars().count(),
                digits: 1
            }
        );
        assert!(!error.to_string().contains(secret), "{error}");

        let error = split_host_port(&format!("alice:{at_secret}@proxy.example")).unwrap_err();
        let reason = error.to_string();
        assert!(!reason.contains(at_secret), "{reason}");
        assert!(!reason.contains('@'), "{reason}");

        let error = split_host_port("h:99999999999999999999").unwrap_err();
        assert_eq!(error, HostPortError::PortOutOfRange { digits: 20 });
        assert!(
            !error.to_string().contains("99999999999999999999"),
            "{error}"
        );

        assert_eq!(
            split_host_port("h:abc"),
            Err(HostPortError::PortNotDigits {
                chars: 3,
                digits: 0
            })
        );
    }

    #[test]
    fn glob_cases() {
        assert!(glob_match("*", "anything"));
        assert!(glob_match("192.168.*", "192.168.0.1"));
        assert!(!glob_match("192.168.*", "10.0.0.1"));
        assert!(glob_match("www.*.com", "www.example.com"));
        assert!(!glob_match("www.*.com", "www.example.org"));
        assert!(glob_match("exact", "exact"));
        assert!(!glob_match("exact", "exacts"));
    }

    #[test]
    fn percent_decode_cases() {
        assert_eq!(percent_decode("plain"), "plain");
        assert_eq!(percent_decode("p%40ss"), "p@ss");
        assert_eq!(percent_decode("100%"), "100%");
        assert_eq!(percent_decode("%4"), "%4");
        assert_eq!(percent_decode("p%4"), "p%4");
        assert_eq!(percent_decode("%zz"), "%zz");
        assert_eq!(percent_decode("p%FFss"), "p%FFss");
        assert_eq!(percent_decode("%E3%81%82"), "あ");
    }

    #[test]
    fn redact_userinfo_without_at_sign_is_borrowed_unchanged() {
        let input = "http://proxy.example:8080/pac.js";
        match redact_userinfo(input) {
            std::borrow::Cow::Borrowed(s) => assert_eq!(s, input),
            std::borrow::Cow::Owned(s) => panic!("expected a borrow, got an allocation: {s:?}"),
        }
    }

    #[test]
    fn masked_url_shows_neither_the_user_name_nor_the_password() {
        for text in [
            "http://alice:pw@proxy.example:3128/",
            "http://token@proxy.example:3128/",
            "http://alice%3Ahunter2@proxy.example:3128/",
            "http://alice%253Ahunter2@proxy.example:3128/",
            "http://alice%3Ahunter2:pw@proxy.example:3128/",
            "http://:pw@proxy.example:3128/",
        ] {
            assert_eq!(masked_url(text), "http://***@proxy.example:3128/", "{text}");
        }
    }

    #[test]
    fn masked_url_masks_a_url_without_an_authority() {
        for text in [
            "pac:u:secret@wpad.example/proxy.pac",
            "pac:u:se/cret@wpad.example/proxy.pac",
            "pac:u:se?cret@wpad.example/proxy.pac",
            "pac:u:se#cret@wpad.example/proxy.pac",
        ] {
            let masked = masked_url(text);
            assert!(!masked.contains("cret"), "{text} -> {masked}");
            assert!(
                masked.ends_with("@wpad.example/proxy.pac"),
                "{text} -> {masked}"
            );
        }
    }

    #[test]
    fn masked_url_leaves_text_without_credentials_alone() {
        for text in [
            "direct",
            "http://proxy.example:3128/",
            "pac:wpad.example/proxy.pac",
        ] {
            assert_eq!(masked_url(text), text);
        }
    }

    #[test]
    fn redact_offending_token_masks_everything_before_the_last_at_sign() {
        for (input, expected) in [
            (
                "http://alice:hunter2@proxy.corp:8080",
                "http://***@proxy.corp:8080",
            ),
            ("http://token@proxy.corp:8080", "http://***@proxy.corp:8080"),
            ("alice:hunter2@proxy.corp:8080", "***@proxy.corp:8080"),
            ("token@proxy.corp:8080", "***@proxy.corp:8080"),
            ("http=alice:hunter2@h:99999", "***@h:99999"),
            (
                "socksProxy=http://alice:hunter2@bad host:1080",
                "socksProxy=http://***@bad host:1080",
            ),
            (
                "http://alice%3Ahunter2@proxy.corp:8080",
                "http://***@proxy.corp:8080",
            ),
            (
                "http://alice%253Ahunter2@proxy.corp:8080",
                "http://***@proxy.corp:8080",
            ),
            ("http://アリス%3Aひみつ@host", "http://***@host"),
            (
                "http://alice:se@cret pw@proxy.corp:8080",
                "http://***@proxy.corp:8080",
            ),
            (
                "http://alice:my pass@bad host:8080",
                "http://***@bad host:8080",
            ),
            (
                "http://alice:aa\tbb@proxy.corp:8080",
                "http://***@proxy.corp:8080",
            ),
            (
                "http://alice:aa://bb@cc@proxy.corp:8080",
                "http://***@proxy.corp:8080",
            ),
            ("alice:aa://bb@proxy.corp:8080", "***@proxy.corp:8080"),
            ("alice:pw@//a:b@host", "***@host"),
            ("http://alice:hun/te?r&2#x//y@host", "http://***@host"),
            ("alice:hunter2@proxy1 bob:swordfish@proxy2", "***@proxy2"),
            ("comment ***@ noreply@host", "***@host"),
            ("http://***@host", "http://***@host"),
            ("alice my pass://x@host", "***@host"),
            ("secret/pass://x@host", "***@host"),
            ("secret?pass://x@host", "***@host"),
        ] {
            assert_eq!(redact_offending_token(input), expected, "{input:?}");
        }
    }

    #[test]
    fn redact_offending_token_withholds_a_user_password_pair_it_has_no_at_sign_to_mask_up_to() {
        for input in [
            "http://[bob:hunter2]:8080",
            "http://bob:hunter2",
            "bob:hunter2:more",
            "alice:aa://bb",
            "//alice:hunter2",
            "alice%3Ahunter2",
            "bob::8080",
            "bob%3A:8080",
            "http://alice:pw@ho:st",
            " //alice:hunter2",
            "\t/alice:hunter2",
            " ?alice:hunter2",
        ] {
            assert_eq!(
                redact_offending_token(input),
                withheld_description(&masked_value(input)),
                "{input:?}"
            );
        }
    }

    #[test]
    fn redact_offending_token_still_names_an_address_without_a_user() {
        for input in [
            "http://proxy.corp:99999",
            "https=h:-1",
            "http://[::1]:8080",
            "proxy.corp",
            "::1",
            " ::1 ",
            "//proxy.corp:8080",
            "/pac.js",
            "10.0.0.0/8",
        ] {
            assert_eq!(redact_offending_token(input), input);
        }
    }

    #[test]
    fn redact_userinfo_masks_each_word_up_to_its_last_at_sign() {
        for (input, expected) in [
            (
                "PROXY http://alice:pw@host:8080; DIRECT",
                "PROXY http://***@host:8080; DIRECT",
            ),
            (
                "fetch http://token@wpad.corp/proxy.pac failed",
                "fetch http://***@wpad.corp/proxy.pac failed",
            ),
            ("alice%3Ahunter2@proxy.corp:8080", "***@proxy.corp:8080"),
            ("alice:p@ssw@rd@proxy.corp:8080", "***@proxy.corp:8080"),
            (
                "http://alice:pw@proxy.corp/x?next=http://bob:pw@evil.example",
                "http://***@evil.example",
            ),
            (
                "alice:pw http://bob:secret@proxy.corp:8080",
                "alice:pw http://***@proxy.corp:8080",
            ),
            (
                "alice:hunter2@proxy1 bob:swordfish@proxy2",
                "***@proxy1 ***@proxy2",
            ),
            (
                "alice:hunter2@proxy1\tbob:swordfish@proxy2",
                "***@proxy1\t***@proxy2",
            ),
            (
                "alice:hunter2@proxy1\nbob:swordfish@proxy2",
                "***@proxy1\n***@proxy2",
            ),
            (
                "alice:hunter2@proxy1\rbob:swordfish@proxy2",
                "***@proxy1\r***@proxy2",
            ),
            ("http://alice%3@host", "http://***@host"),
        ] {
            assert_eq!(redact_userinfo(input), expected, "{input:?}");
        }
    }

    #[test]
    fn redact_userinfo_leaves_an_address_without_a_scheme_or_a_delimiter_alone() {
        for input in [
            "contact foo@example.com/path?x=1",
            "alice@proxy.corp:8080",
            "git@github.com:org/repo",
        ] {
            assert_eq!(redact_userinfo(input), input);
        }
    }

    #[test]
    fn fnv1a_answers_the_published_vectors_for_the_algorithm_it_names() {
        assert_eq!(fnv1a(b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(fnv1a(b"a"), 0xaf63_dc4c_8601_ec8c);
        assert_eq!(fnv1a(b"foobar"), 0x8594_4171_f739_67e8);
    }

    #[test]
    fn redact_and_sanitize_masks_a_password_holding_a_control_character() {
        for (input, secret) in [
            ("connect to alice:my\tpass@host failed", "my.pass"),
            ("PROXY alice:my\npass@host:8080", "my.pass"),
        ] {
            let safe = redact_and_sanitize_untrusted(input);
            assert!(!safe.contains(secret), "{safe}");
            assert!(safe.contains("***"), "{safe}");
        }
    }

    #[test]
    fn redact_and_sanitize_masks_a_percent_encoded_space_inside_a_password() {
        let safe = redact_and_sanitize_untrusted("PROXY http://alice:my%20pass@host:8080");
        assert!(!safe.contains("my%20pass"), "{safe}");
        assert!(!safe.contains("my pass"), "{safe}");
        assert_eq!(safe, "PROXY http://***@host:8080");
    }

    #[test]
    fn redact_and_sanitize_masks_across_two_credentials_a_control_character_had_separated() {
        assert_eq!(
            redact_and_sanitize_untrusted("alice:secret1@host1\nbob:secret2@host2"),
            "***@host2"
        );
        assert_eq!(
            redact_and_sanitize_untrusted("alice:secret1@host1 bob:secret2@host2"),
            "***@host1 ***@host2"
        );
    }

    #[test]
    fn a_password_that_reaches_past_the_bound_is_masked_before_the_cut_can_take_its_at_sign() {
        let password = "s".repeat(MAX_UNTRUSTED);
        let safe = redact_and_sanitize_untrusted(&format!("alice:{password}@host"));
        assert_eq!(safe, "***@host");
        assert!(!safe.contains("ss"), "{safe}");
    }

    #[test]
    fn a_password_cut_by_the_scan_bound_is_left_out_with_its_user_name() {
        let password = "s".repeat(MAX_UNTRUSTED_SCAN);
        let safe = redact_and_sanitize_untrusted(&format!("near alice:{password}@host"));
        assert_eq!(safe, "near …");
        let safe = redact_and_sanitize_untrusted(&format!("alice%3A{password}@host"));
        assert_eq!(safe, "…");

        let safe = redact_and_sanitize_untrusted(&"@".repeat(MAX_UNTRUSTED_SCAN * 2));
        assert_eq!(safe, format!("{}…", "@".repeat(MAX_UNTRUSTED)));
    }

    #[test]
    fn text_before_the_scan_bound_is_masked_and_marked_as_cut() {
        let tail = format!(" bob:{}@far", "p".repeat(MAX_UNTRUSTED_SCAN));
        let safe = redact_and_sanitize_untrusted(&format!("alice:pw@near{tail}"));
        assert_eq!(safe, "***@near …");
    }

    #[test]
    fn sanitize_untrusted_replaces_control_characters() {
        assert_eq!(sanitize_untrusted("a\nb\tc\rd"), "a.b.c.d");
        assert_eq!(sanitize_untrusted("plain text"), "plain text");
    }

    #[test]
    fn sanitize_untrusted_truncates_long_input() {
        let long = "y".repeat(MAX_UNTRUSTED + 100);
        let sanitized = sanitize_untrusted(&long);
        assert_eq!(sanitized.chars().count(), MAX_UNTRUSTED + 1);
        assert!(sanitized.ends_with('…'), "{sanitized}");
        assert!(!sanitized.contains("yyy…y"), "{sanitized}");
    }

    #[test]
    fn sanitize_untrusted_leaves_short_input_unmarked() {
        let short = "y".repeat(MAX_UNTRUSTED);
        assert_eq!(sanitize_untrusted(&short), short);
    }

    #[test]
    fn a_pathological_token_does_not_stall_the_error_that_rejects_it() {
        let input = "@// ".repeat(40_000);
        let start = std::time::Instant::now();
        let masked = redact_offending_token(&input);
        let elapsed = start.elapsed();
        assert_eq!(masked, "***@// ");
        assert!(
            elapsed < std::time::Duration::from_secs(20),
            "masking {} bytes took {elapsed:?}",
            input.len()
        );
    }

    #[test]
    fn the_same_token_without_spaces_does_not_stall_it_either() {
        let input = "@//".repeat(40_000);

        let start = std::time::Instant::now();
        let masked = redact_offending_token(&input);
        let elapsed = start.elapsed();
        assert_eq!(masked, "***@//");
        assert!(
            elapsed < std::time::Duration::from_secs(20),
            "masking {} bytes took {elapsed:?}",
            input.len()
        );

        let start = std::time::Instant::now();
        let sentence = redact_and_sanitize_untrusted(&input);
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(20),
            "sanitising {} bytes took {elapsed:?}",
            input.len()
        );
        assert_eq!(sentence.chars().count(), MAX_UNTRUSTED + 1, "{sentence}");
    }
}
