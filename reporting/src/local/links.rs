//! Strict link display policy. No DNS lookups or network operations.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(PartialEq)]
struct Origin {
    secure: bool,
    host: String,
    port: u16,
}

fn parse(value: &str) -> Option<Origin> {
    if value.contains(['\\', '#']) || value.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let (scheme, rest) = value.split_once("://")?;
    let secure = match scheme.to_ascii_lowercase().as_str() {
        "https" => true,
        "http" => false,
        _ => return None,
    };
    let authority = rest.split(['/', '?']).next()?;
    if !authority.is_ascii() || authority.contains(['%', '@']) {
        return None;
    }
    let (host, suffix) = if let Some(inner) = authority.strip_prefix('[') {
        let (addr, end) = inner.split_once(']')?;
        (addr.parse::<Ipv6Addr>().ok()?.to_string(), end)
    } else {
        let (host, end) = authority.split_at(authority.find(':').unwrap_or(authority.len()));
        let host = host.strip_suffix('.').unwrap_or(host);
        if host.len() > 253
            || host.split('.').any(|part| {
                part.is_empty()
                    || part.len() > 63
                    || part.starts_with('-')
                    || part.ends_with('-')
                    || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return None;
        }
        (host.to_ascii_lowercase(), end)
    };
    let port = if suffix.is_empty() {
        if secure {
            443
        } else {
            80
        }
    } else {
        let p = suffix.strip_prefix(':')?;
        if !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        p.parse::<u16>().ok().filter(|p| *p != 0)?
    };
    Some(Origin { secure, host, port })
}

fn global4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_documentation()
        || a == 0
        || a >= 224
        || matches!(
            (a, b, c),
            (100, 64..=127, _) | (192, 0, 0) | (192, 88, 99) | (198, 18..=19, _)
        ))
}

fn global(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => global4(a),
        IpAddr::V6(a) => {
            if let Some(mapped) = a.to_ipv4_mapped() {
                return global4(mapped);
            }
            let [a, b, ..] = a.segments();
            (0x2000..=0x3fff).contains(&a)
                && !matches!(
                    (a, b),
                    (0x2001, 0..=0x1ff | 0xdb8) | (0x2002, _) | (0x3fff, 0..=0xfff)
                )
        }
    }
}

pub(super) fn allowed(value: &str, trusted: Option<&str>, required: bool) -> bool {
    let Some(link) = parse(value) else {
        return false;
    };
    if trusted.and_then(parse).is_some_and(|origin| origin == link) {
        return true;
    }
    if required || !link.secure {
        return false;
    }
    if let Ok(addr) = link.host.parse::<IpAddr>() {
        return global(addr);
    }
    let Some((_, last)) = link.host.rsplit_once('.') else {
        return false;
    };
    !matches!(last, "local" | "localhost")
        && !last.bytes().all(|b| b.is_ascii_digit())
        && !last
            .strip_prefix("0x")
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
}
