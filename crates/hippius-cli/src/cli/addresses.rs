//! IP addresses and CIDR networks given on the command line or in a file, checked before they
//! are sent, so `999.1.1.1` or `10.0.0.0/33` is refused with the flag or the line that holds it
//! rather than stored where it matches nothing.

use std::net::IpAddr;

/// The refusal of an [`ip_or_cidr`].
pub(crate) const IP_OR_CIDR: &str =
    "an IP address or a CIDR network, such as `203.0.113.7` or `203.0.113.0/24`";

/// Whether `text` is an IPv4 or IPv6 address, or one followed by `/` and a prefix length of at
/// most 32 or 128, written in decimal with no leading zero (`/08` is refused, so each prefix
/// has one spelling). Host bits set past the prefix (`10.0.0.5/24`) are left to the server,
/// which may store the network or refuse it. The standard library's parser refuses an IPv4
/// part with a leading zero, which some readers take as octal.
pub(crate) fn is_ip_or_cidr(text: &str) -> bool {
    let (address, prefix) = match text.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix)),
        None => (text, None),
    };
    let Ok(address) = address.parse::<IpAddr>() else {
        return false;
    };
    let Some(prefix) = prefix else {
        return true;
    };
    let most = if address.is_ipv4() { 32 } else { 128 };
    (1..=3).contains(&prefix.len())
        && prefix.bytes().all(|b| b.is_ascii_digit())
        && (prefix == "0" || !prefix.starts_with('0'))
        && prefix.parse::<u8>().is_ok_and(|length| length <= most)
}

/// The value parser of a flag that takes an [`is_ip_or_cidr`].
pub(crate) fn ip_or_cidr(text: &str) -> Result<String, String> {
    if is_ip_or_cidr(text) {
        Ok(text.to_owned())
    } else {
        Err(IP_OR_CIDR.to_owned())
    }
}

/// The value parser of a flag that takes one IP address, IPv4 or IPv6, sent as typed.
pub(crate) fn ip_address(text: &str) -> Result<String, String> {
    match text.parse::<IpAddr>() {
        Ok(_) => Ok(text.to_owned()),
        Err(_) => Err("an IP address, such as `203.0.113.7` or `2001:db8::7`".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_or_a_network_with_a_prefix_in_range() {
        for good in [
            "10.0.0.1",
            "10.0.0.0/8",
            "0.0.0.0/0",
            "203.0.113.7/32",
            "2001:db8::1",
            "2001:db8::/32",
            "::/0",
            "::1/128",
        ] {
            assert!(is_ip_or_cidr(good), "{good}");
            assert_eq!(ip_or_cidr(good).as_deref(), Ok(good));
        }
        for bad in [
            "",
            "999.1.1.1",
            "10.0.0",
            "010.0.0.1",
            "10.0.0.0/33",
            "2001:db8::/129",
            "10.0.0.0/",
            "10.0.0.0/08",
            "10.0.0.0/-1",
            "10.0.0.0/+8",
            "10.0.0.0/8/8",
            "10.0.0.0/0008",
            "not-an-ip",
            "\u{feff}10.0.0.1",
            " 10.0.0.1",
        ] {
            assert!(!is_ip_or_cidr(bad), "{bad:?}");
            assert_eq!(ip_or_cidr(bad).unwrap_err(), IP_OR_CIDR);
        }
    }

    #[test]
    fn an_ip_address_has_no_prefix() {
        for good in ["1.2.3.4", "2001:db8::7"] {
            assert_eq!(ip_address(good).as_deref(), Ok(good));
        }
        for bad in ["999.1.1.1", "10.0.0.0/8", "example.com", ""] {
            assert!(ip_address(bad).is_err(), "{bad}");
        }
    }
}
