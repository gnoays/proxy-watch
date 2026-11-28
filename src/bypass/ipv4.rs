use std::net::Ipv4Addr;

use url::Host;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Ipv4Reading<'a> {
    /// Four decimal octets without leading zeros.
    Strict(Ipv4Addr),
    /// Four parts that only a URL parser reads, such as `010.1.2.0` or `0x0a.0.0.0`.
    Folded(Ipv4Addr),
    /// Any other spelling a URL parser reads as an IPv4 address, such as `10.1` or `10.`.
    /// It carries the text and not that address: `10.1` is `10.0.0.1` to a URL parser and
    /// `10.1.0.0` once padded on the right.
    Short(&'a str),
    NotAnAddress,
}

pub(super) fn read_ipv4(text: &str) -> Ipv4Reading<'_> {
    if let Ok(v4) = text.parse::<Ipv4Addr>() {
        return Ipv4Reading::Strict(v4);
    }
    if text.chars().any(super::is_forbidden_host_char) {
        return Ipv4Reading::NotAnAddress;
    }
    match crate::endpoint::parse_host(text) {
        Ok(Host::Ipv4(v4))
            if text.split('.').count() == 4 && !text.split('.').any(str::is_empty) =>
        {
            Ipv4Reading::Folded(v4)
        }
        Ok(Host::Ipv4(_)) => Ipv4Reading::Short(text),
        _ => Ipv4Reading::NotAnAddress,
    }
}

/// One to three decimal octets without leading zeros, padded with zero octets on the
/// right: `169.254` is `169.254.0.0`.
pub(super) fn pad_short_ipv4(text: &str) -> Option<Ipv4Addr> {
    let mut octets = [0u8; 4];
    let mut parts = text.split('.');
    for octet in octets.iter_mut().take(3) {
        let Some(part) = parts.next() else { break };
        if part.is_empty()
            || !part.bytes().all(|b| b.is_ascii_digit())
            || part.len() > 1 && part.starts_with('0')
        {
            return None;
        }
        *octet = part.parse().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(Ipv4Addr::from(octets))
}

/// One or two decimal digits up to 32. A leading zero is read: `08` is 8.
pub(super) fn ipv4_prefix_len(text: &str) -> Option<u8> {
    if text.is_empty() || text.len() > 2 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok().filter(|len| *len <= 32)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::{Ipv4Reading, ipv4_prefix_len, pad_short_ipv4, read_ipv4};

    #[test]
    fn read_ipv4_keeps_apart_what_a_url_parser_folds() {
        let v4 = Ipv4Addr::new;
        for (text, expected) in [
            ("10.1.2.3", Ipv4Reading::Strict(v4(10, 1, 2, 3))),
            ("0.0.0.0", Ipv4Reading::Strict(v4(0, 0, 0, 0))),
            ("010.1.2.0", Ipv4Reading::Folded(v4(8, 1, 2, 0))),
            ("0x0a.0.0.0", Ipv4Reading::Folded(v4(10, 0, 0, 0))),
            ("1.2.3.010", Ipv4Reading::Folded(v4(1, 2, 3, 8))),
            ("1.2.3.07", Ipv4Reading::Folded(v4(1, 2, 3, 7))),
            ("10.1", Ipv4Reading::Short("10.1")),
            ("10", Ipv4Reading::Short("10")),
            ("169.254", Ipv4Reading::Short("169.254")),
            ("192.168.1", Ipv4Reading::Short("192.168.1")),
            ("0xa.1", Ipv4Reading::Short("0xa.1")),
            ("10.", Ipv4Reading::Short("10.")),
            ("1.2.3.4.", Ipv4Reading::Short("1.2.3.4.")),
            ("1.2.3.08", Ipv4Reading::NotAnAddress),
            ("300.1", Ipv4Reading::NotAnAddress),
            ("1.2.3.4.5", Ipv4Reading::NotAnAddress),
            ("1..2.3", Ipv4Reading::NotAnAddress),
            ("example.com", Ipv4Reading::NotAnAddress),
            ("1.2.3%2e4", Ipv4Reading::NotAnAddress),
            ("", Ipv4Reading::NotAnAddress),
        ] {
            assert_eq!(read_ipv4(text), expected, "{text:?}");
        }
    }

    #[test]
    fn pad_short_ipv4_pads_decimal_octets_on_the_right() {
        let v4 = Ipv4Addr::new;
        for (text, expected) in [
            ("10", Some(v4(10, 0, 0, 0))),
            ("10.1", Some(v4(10, 1, 0, 0))),
            ("169.254", Some(v4(169, 254, 0, 0))),
            ("192.168.1", Some(v4(192, 168, 1, 0))),
            ("0.1", Some(v4(0, 1, 0, 0))),
            ("010.1", None),
            ("10.01", None),
            ("0xa.1", None),
            ("256.1", None),
            ("+1.2", None),
            ("10.", None),
            (".10", None),
            ("1.2.3.4", None),
            ("", None),
        ] {
            assert_eq!(pad_short_ipv4(text), expected, "{text:?}");
        }
    }

    #[test]
    fn ipv4_prefix_len_reads_one_or_two_digits_up_to_32() {
        for (text, expected) in [
            ("0", Some(0)),
            ("8", Some(8)),
            ("08", Some(8)),
            ("32", Some(32)),
            ("33", None),
            ("99", None),
            ("008", None),
            ("+8", None),
            ("", None),
        ] {
            assert_eq!(ipv4_prefix_len(text), expected, "{text:?}");
        }
    }
}
