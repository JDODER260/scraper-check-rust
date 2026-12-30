//! Internet addresses, and small, fixed piles of networks.

use crate::data::NETWORKS;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

static LOCAL: LazyLock<Networks> = LazyLock::new(|| Networks::new(&NETWORKS.local, true));
static NOT_LOCAL: LazyLock<Networks> = LazyLock::new(|| Networks::new(&NETWORKS.local_except, true));

/// An IPv4 address dressed as IPv6 is undressed.
pub(crate) fn plain(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(six) => six.to_ipv4_mapped().map_or(address, IpAddr::V4),
        IpAddr::V4(_) => address,
    }
}

/// The address, or None. A zone (%eth0) is left out.
pub(crate) fn parse(text: &str) -> Option<IpAddr> {
    let text = text.trim();
    if text.len() > 100 {
        return None;
    }
    match text.split_once('%') {
        Some((start, zone)) if !zone.is_empty() && !zone.contains(['/', '%']) => start.parse::<Ipv6Addr>().ok().map(|six| plain(six.into())),
        Some(_) => None,
        None => text.parse().ok().map(plain),
    }
}

/// What the lists go by: the number, or for IPv6 the one of its /64.
pub(crate) fn number(address: IpAddr) -> u64 {
    match address {
        IpAddr::V4(four) => u32::from(four).into(),
        IpAddr::V6(six) => (u128::from(six) >> 64) as u64,
    }
}

/// How an address is written down: itself, or for IPv6 its /64 (one home, or one server).
pub(crate) fn name(address: IpAddr) -> String {
    match address {
        IpAddr::V4(four) => four.to_string(),
        IpAddr::V6(six) => format!("{}/64", Ipv6Addr::from(u128::from(six) >> 64 << 64)),
    }
}

/// This computer or a private network: the proxy beside the site, a health check, tests.
pub(crate) fn is_local(address: IpAddr) -> bool {
    LOCAL.has(address) && !NOT_LOCAL.has(address)
}

/// The first and last address of 203.0.113.0/24, or of one address. None for anything else.
pub(crate) fn range(text: &str) -> Option<(IpAddr, IpAddr)> {
    let text = text.trim();
    let (start, size) = match text.split_once('/') {
        Some((start, size)) if (1..=3).contains(&size.len()) && size.bytes().all(|b| b.is_ascii_digit()) => (start, Some(size.parse::<u32>().ok()?)),
        Some(_) => return None,
        None => (text, None),
    };
    match start.parse().ok()? {
        IpAddr::V4(four) => {
            let free = u32::MAX.checked_shr(size.unwrap_or(32)).unwrap_or(0);
            let number = u32::from(four);
            (size.unwrap_or(0) <= 32).then(|| (Ipv4Addr::from(number & !free).into(), Ipv4Addr::from(number | free).into()))
        }
        IpAddr::V6(six) => {
            let free = u128::MAX.checked_shr(size.unwrap_or(128)).unwrap_or(0);
            let number = u128::from(six);
            (size.unwrap_or(0) <= 128).then(|| (Ipv6Addr::from(number & !free).into(), Ipv6Addr::from(number | free).into()))
        }
    }
}

/// A small, fixed pile of networks: of the settings, or of this computer's own.
pub(crate) struct Networks {
    ranges: Vec<(IpAddr, IpAddr)>,
    whole: bool,
}

impl Networks {
    /// IPv6 ones count by their /64, unless `whole`.
    pub fn new(networks: &[String], whole: bool) -> Self {
        Self { ranges: networks.iter().filter_map(|text| range(text)).collect(), whole }
    }

    pub fn has(&self, address: IpAddr) -> bool {
        self.ranges.iter().any(|&(first, last)| {
            first.is_ipv4() == address.is_ipv4()
                && if self.whole || address.is_ipv4() { first <= address && address <= last } else { (number(first)..=number(last)).contains(&number(address)) }
        })
    }
}
