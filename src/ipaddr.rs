//! IPv4/IPv6 address parsing and formatting — a faithful port of the
//! corresponding helpers in `windivert_helper.c`
//! (`WinDivertHelperParseIPv4Address`, `WinDivertHelperParseIPv6Address`,
//! `WinDivertFormatIPv4Addr`, `WinDivertFormatIPv6Addr`).
//!
//! The 4×`u32` representation produced/consumed here is byte-identical to the
//! upstream one on little-endian hosts (the only targets WinDivert supports),
//! so addresses embedded in compiled filters match what the kernel driver
//! expects.

#[inline]
fn is_xdigit(c: u8) -> bool {
    c.is_ascii_hexdigit()
}

#[inline]
fn hexval(c: u8) -> u16 {
    if c.is_ascii_digit() {
        (c - b'0') as u16
    } else {
        (c.to_ascii_lowercase() - b'a') as u16 + 0x0A
    }
}

/// Parse a decimal integer at `b[pos..]`, mirroring `WinDivertAToI` with
/// `size == 1`: consumes digits, requires at least one, and reports whether the
/// value fits in 32 bits. Returns `(low32, fits_in_u32, new_pos)`.
fn ator_dec(b: &[u8], mut pos: usize) -> Option<(u32, bool, usize)> {
    let start = pos;
    let mut n: u128 = 0;
    while pos < b.len() && b[pos].is_ascii_digit() {
        n = n * 10 + (b[pos] - b'0') as u128;
        pos += 1;
    }
    if pos == start {
        return None;
    }
    Some((n as u32, n <= u32::MAX as u128, pos))
}

/// Port of `WinDivertHelperParseIPv4Address`. Returns the address packed so the
/// first textual octet occupies the most-significant byte (e.g. `1.2.3.4` ->
/// `0x01020304`).
pub fn parse_ipv4(s: &str) -> Option<u32> {
    let b = s.as_bytes();
    let mut pos = 0usize;
    let mut addr: u32 = 0;
    for i in 0..4 {
        let (part, fits, newpos) = ator_dec(b, pos)?;
        if !fits || part > u8::MAX as u32 {
            return None;
        }
        pos = newpos;
        if i != 3 {
            if pos >= b.len() || b[pos] != b'.' {
                return None;
            }
            pos += 1;
        }
        addr |= part << (8 * (3 - i));
    }
    if pos != b.len() {
        return None;
    }
    Some(addr)
}

fn finalize_ipv6(
    laddr: &[u16; 8],
    raddr: &[u16; 8],
    j: usize,
    ipv4: bool,
    ipv4_addr: u32,
) -> Option<[u32; 4]> {
    let mut addr = [0u32; 4];
    for i in 0..4 {
        let mut k = 2 * i + j;
        let mut l = k + 1;
        if k >= 8 {
            k -= 8;
        }
        if l >= 8 {
            l -= 8;
        }
        addr[3 - i] = (laddr[2 * i + 1] as u32)
            | ((laddr[2 * i] as u32) << 16)
            | (raddr[l] as u32)
            | ((raddr[k] as u32) << 16);
    }
    if ipv4 {
        if addr[3] != 0
            || addr[2] != 0
            || addr[0] != 0
            || (addr[1] != 0x0000FFFF && addr[1] != 0)
        {
            return None;
        }
        addr[0] = ipv4_addr;
    }
    Some(addr)
}

/// Port of `WinDivertHelperParseIPv6Address`.
pub fn parse_ipv6(s: &str) -> Option<[u32; 4]> {
    let b = s.as_bytes();
    let mut pos = 0usize;
    let mut laddr = [0u16; 8];
    let mut raddr = [0u16; 8];
    let mut left = true;
    let mut ipv4 = false;
    let mut ipv4_addr = 0u32;
    let mut i = 0usize;
    let mut j = 0usize;

    // Leading "::".
    if pos < b.len() && b[pos] == b':' {
        pos += 1;
        if !(pos < b.len() && b[pos] == b':') {
            return None;
        }
        left = false;
        pos += 1;
        if pos >= b.len() {
            return finalize_ipv6(&laddr, &raddr, j, ipv4, ipv4_addr);
        }
    }

    let mut k = 0usize;
    while k < 8 {
        if pos < b.len() && b[pos] == b':' {
            if !left {
                return None;
            }
            left = false;
            pos += 1;
            if pos >= b.len() {
                break;
            }
        }

        // IPv4-mapped tail.
        if i < 6 {
            if let Ok(rest) = core::str::from_utf8(&b[pos..]) {
                if let Some(v4) = parse_ipv4(rest) {
                    ipv4 = true;
                    ipv4_addr = v4;
                    j += 2;
                    return finalize_ipv6(&laddr, &raddr, j, ipv4, ipv4_addr);
                }
            }
        }

        // Collect up to 4 hex digits.
        let mut l = 0usize;
        let mut part: u16 = 0;
        while l < 4 && pos < b.len() && is_xdigit(b[pos]) {
            part = part.wrapping_mul(16).wrapping_add(hexval(b[pos]));
            pos += 1;
            l += 1;
        }
        if l == 0 {
            return None;
        }
        if !(pos >= b.len() || b[pos] == b':') {
            return None;
        }
        if left {
            laddr[i] = part;
            i += 1;
        } else {
            raddr[j] = part;
            j += 1;
        }
        if pos >= b.len() {
            if !left || k == 7 {
                break;
            }
            return None;
        }
        pos += 1;
        k += 1;
    }

    finalize_ipv6(&laddr, &raddr, j, ipv4, ipv4_addr)
}

/// Port of `WinDivertFormatIPv4Addr` (no overflow possible into a `String`).
pub fn format_ipv4(addr: u32) -> String {
    format!(
        "{}.{}.{}.{}",
        (addr >> 24) & 0xFF,
        (addr >> 16) & 0xFF,
        (addr >> 8) & 0xFF,
        addr & 0xFF
    )
}

/// Port of `WinDivertFormatIPv6Addr`, including `::` zero-run compression and
/// the IPv4-mapped special case.
pub fn format_ipv6(addr32: &[u32; 4]) -> String {
    // IPv4-mapped special case.
    if addr32[3] == 0 && addr32[2] == 0 && addr32[1] == 0x0000FFFF {
        return format_ipv4(addr32[0]);
    }

    // Reinterpret the four little-endian words as eight hextets.
    let mut addr = [0u16; 8];
    for n in 0..4 {
        addr[2 * n] = (addr32[n] & 0xFFFF) as u16;
        addr[2 * n + 1] = (addr32[n] >> 16) as u16;
    }

    // Find the longest run of zero hextets (scanning high index -> low).
    let mut z_curr: i32 = 7;
    let mut z_count: i32 = 0;
    let mut z_start: i32 = -1;
    let mut z_max: i32 = -1;
    for i in (0..8).rev() {
        if addr[i as usize] == 0 {
            z_count += 1;
            if z_count > z_max {
                z_start = z_curr;
            }
            if z_count > z_max {
                z_max = z_count;
            }
        } else {
            z_curr = i - 1;
            z_count = 0;
        }
    }

    let mut out = String::new();
    let mut i: i32 = 7;
    while i >= 0 {
        if i == z_start {
            out.push_str(if i == 7 { "::" } else { ":" });
            i -= z_max - 1;
            i -= 1;
            continue;
        }
        out.push_str(&format!("{:x}", addr[i as usize]));
        if i != 0 {
            out.push(':');
        }
        i -= 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_roundtrip() {
        let a = parse_ipv4("192.168.1.200").unwrap();
        assert_eq!(a, 0xC0A801C8);
        assert_eq!(format_ipv4(a), "192.168.1.200");
    }

    #[test]
    fn ipv4_rejects() {
        assert!(parse_ipv4("256.1.1.1").is_none());
        assert!(parse_ipv4("1.2.3").is_none());
        assert!(parse_ipv4("1.2.3.4.5").is_none());
        assert!(parse_ipv4("1.2.3.4x").is_none());
    }

    #[test]
    fn ipv6_basic_roundtrip() {
        let a = parse_ipv6("2001:db8::1").unwrap();
        let s = format_ipv6(&a);
        // Re-parse the formatted form and confirm it matches.
        let b = parse_ipv6(&s).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn ipv6_loopback() {
        let a = parse_ipv6("::1").unwrap();
        assert_eq!(format_ipv6(&a), "::1");
    }

    #[test]
    fn ipv6_all_zero() {
        let a = parse_ipv6("::").unwrap();
        assert_eq!(a, [0, 0, 0, 0]);
        assert_eq!(format_ipv6(&a), "::");
    }

    #[test]
    fn ipv6_mapped_ipv4() {
        let a = parse_ipv6("::ffff:1.2.3.4").unwrap();
        // IPv4-mapped: should format back to the dotted-quad special case.
        assert_eq!(format_ipv6(&a), "1.2.3.4");
    }
}
