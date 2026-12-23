// SPDX-FileCopyrightText: 2023 Greenbone AG
//
// SPDX-License-Identifier: GPL-2.0-or-later WITH x11vnc-openssl-exception

use super::{scanner_preference::ScanPreference, target::Target, vt::VT};

/// Results from an internal buffer size in src/attack.c
const MAX_SCAN_ID_LEN: usize = 86;

type ScanId = String;

/// Struct for creating and getting a scan
#[derive(Default, Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scan {
    #[serde(default)]
    /// Unique ID of a scan
    pub scan_id: ScanId,
    /// Information about the target to scan
    pub target: Target,
    #[serde(default, alias = "scanner_preferences")]
    /// Configuration options for a scan
    pub scan_preferences: Vec<ScanPreference>,
    /// List of VTs to execute for the target
    #[serde(default)]
    pub vts: Vec<VT>,
}

impl Scan {
    pub fn validate(&self) -> Result<(), String> {
        if self.scan_id.len() > MAX_SCAN_ID_LEN {
            return Err("scan_id is too long; only 86 characters are allowed".into());
        }

        if !self
            .scan_id
            .bytes()
            .all(|b| matches!(b, b' '..=b'~') && b != b'/')
        {
            return Err("scan_id can only contain printable ASCII characters except '/'".into());
        }

        for p in self
            .target
            .ports
            .iter()
            .chain(self.target.alive_test_ports.iter())
        {
            for r in p.range.iter() {
                if r.start == 0 {
                    return Err("invalid port; 0 is a reserved port number".into());
                }

                if r.start > u16::MAX as usize || r.end.is_some_and(|x| x > u16::MAX as usize) {
                    return Err("invalid port; ports cannot be higher than 65535".into());
                }

                if let Some(end) = r.end
                    && end < r.start
                {
                    return Err(format!(
                        "invalid port range; start {} is larger than end {}",
                        r.start, end
                    ));
                }
            }
        }

        for h in self.target.hosts.iter() {
            Self::validate_host(h)?;
        }

        for h in self.target.excluded_hosts.iter() {
            Self::validate_host(h)?;
        }

        for c in self.target.credentials.iter() {
            if let Some(hosts) = c.hosts.as_ref() {
                for h in hosts {
                    Self::validate_host(h)?;
                }
            }
            c.validate()?;
        }

        Ok(())
    }

    fn validate_host(s: &str) -> Result<(), String> {
        use std::net::{Ipv4Addr, Ipv6Addr};

        let decimal = |s: &str| {
            (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                .then(|| s.parse::<u32>().ok())
                .flatten()
        };

        if s.parse::<Ipv4Addr>().is_ok() || s.parse::<Ipv6Addr>().is_ok() {
            return Ok(());
        }

        // CIDR: 192.168.0.0/24, 2001:db8::/64
        if let Some((addr, prefix)) = s.split_once('/') {
            let prefix = decimal(prefix);
            return if addr.parse::<Ipv4Addr>().is_ok() {
                match prefix {
                    Some(1..=30) => Ok(()),
                    _ => Err(format!("IPv4 CIDR prefix must be between 1 and 30: {s:?}")),
                }
            } else if addr.parse::<Ipv6Addr>().is_ok() {
                match prefix {
                    Some(1..=128) => Ok(()),
                    _ => Err(format!("IPv6 CIDR prefix must be between 1 and 128: {s:?}")),
                }
            } else {
                Err(format!(
                    "not a valid IP address, network or hostname: {s:?}"
                ))
            };
        }

        // Ranges: 192.168.0.1-20, 192.168.0.1-192.168.1.20, ::1-ff, ::1-::ff
        if let Some((first, last)) = s.split_once('-') {
            if let Ok(first) = first.parse::<Ipv4Addr>() {
                let last = if let Ok(last) = last.parse::<Ipv4Addr>() {
                    last
                } else {
                    match decimal(last) {
                        Some(end @ 0..=255) => {
                            let [a, b, c, _] = first.octets();
                            Ipv4Addr::new(a, b, c, end as u8)
                        }
                        _ => {
                            return Err(format!(
                                "range end must be an IPv4 address or a number between 0 and 255: {s:?}"
                            ));
                        }
                    }
                };
                return if first <= last {
                    Ok(())
                } else {
                    Err(format!(
                        "range start must not be greater than range end: {s:?}"
                    ))
                };
            }
            if let Ok(first) = first.parse::<Ipv6Addr>() {
                let last = if let Ok(last) = last.parse::<Ipv6Addr>() {
                    last
                } else if (1..=4).contains(&last.len())
                    && last.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    let mut segments = first.segments();
                    segments[7] = u16::from_str_radix(last, 16).expect("at most 4 hex digits");
                    Ipv6Addr::from(segments)
                } else {
                    return Err(format!(
                        "range end must be an IPv6 address or 1 to 4 hex digits: {s:?}"
                    ));
                };
                return if first <= last {
                    Ok(())
                } else {
                    Err(format!(
                        "range start must not be greater than range end: {s:?}"
                    ))
                };
            }
        }

        // Hostname
        let name = s.strip_suffix('.').unwrap_or(s);
        if name.is_empty() || name.len() > 253 {
            return Err(format!(
                "hostname must be between 1 and 253 characters long: {s:?}"
            ));
        }
        let labels: Vec<&str> = name.split('.').collect();
        if labels
            .last()
            .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(format!(
                "not a valid IP address, network or hostname: {s:?}"
            ));
        }
        let valid_label = |l: &&str| {
            (1..=63).contains(&l.len())
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        };
        if !labels.iter().all(valid_label) {
            return Err(format!(
                "not a valid IP address, network or hostname: {s:?}"
            ));
        }
        Ok(())
    }
}
