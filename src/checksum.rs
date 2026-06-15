//! Checksum and TTL helpers — a faithful port of the corresponding routines in
//! `windivert_shared.c` (`WinDivertHelperCalcChecksums`,
//! `WinDivertInitPseudoHeader`, `WinDivertCalcChecksum`,
//! `WinDivertHelperDecrementTTL`).
//!
//! The Internet checksum is endian-neutral: summing 16-bit words read in the
//! host's native order and storing the folded one's-complement result natively
//! produces the correct big-endian on-wire value (the two interpretations
//! differ only by a byte swap that cancels out on store/reload). We therefore
//! read and write the relevant 16-bit fields in native order, reproducing the C
//! code bit-for-bit on the little-endian targets WinDivert runs on.

use crate::address::Address;
use crate::packet::{parse, HeaderOffsets};
use crate::types::{
    ipproto, WINDIVERT_HELPER_NO_ICMP_CHECKSUM, WINDIVERT_HELPER_NO_ICMPV6_CHECKSUM,
    WINDIVERT_HELPER_NO_IP_CHECKSUM, WINDIVERT_HELPER_NO_TCP_CHECKSUM,
    WINDIVERT_HELPER_NO_UDP_CHECKSUM,
};

#[inline]
fn rd_u16_ne(buf: &[u8], off: usize) -> u16 {
    u16::from_ne_bytes([buf[off], buf[off + 1]])
}

#[inline]
fn wr_u16_ne(buf: &mut [u8], off: usize, v: u16) {
    let b = v.to_ne_bytes();
    buf[off] = b[0];
    buf[off + 1] = b[1];
}

/// Generic one's-complement checksum over an optional pseudo-header followed by
/// `data`. Mirrors `WinDivertCalcChecksum`.
fn calc_checksum(pseudo: &[u8], data: &[u8]) -> u16 {
    let mut sum: u32 = 0;

    let mut i = 0;
    while i + 2 <= pseudo.len() {
        sum += rd_u16_ne(pseudo, i) as u32;
        i += 2;
    }

    let mut j = 0;
    while j + 2 <= data.len() {
        sum += rd_u16_ne(data, j) as u32;
        j += 2;
    }
    if data.len() & 1 == 1 {
        // Trailing odd byte: the C code adds `(UINT16)data8[len-1]`, i.e. the
        // byte in the low 8 bits.
        sum += data[data.len() - 1] as u32;
    }

    sum = (sum & 0xFFFF) + (sum >> 16);
    sum += sum >> 16;
    !(sum as u16)
}

/// Build the IPv4 pseudo-header (12 bytes). Returns the populated slice length.
fn init_pseudo_v4(buf: &[u8], ip_off: usize, protocol: u8, len: usize, out: &mut [u8; 40]) -> usize {
    out[0..4].copy_from_slice(&buf[ip_off + 12..ip_off + 16]); // SrcAddr (raw/network)
    out[4..8].copy_from_slice(&buf[ip_off + 16..ip_off + 20]); // DstAddr (raw/network)
    out[8] = 0; // Zero
    out[9] = protocol; // Protocol
    out[10..12].copy_from_slice(&(len as u16).to_be_bytes()); // htons(Length)
    12
}

/// Build the IPv6 pseudo-header (40 bytes).
fn init_pseudo_v6(buf: &[u8], ip6_off: usize, protocol: u8, len: usize, out: &mut [u8; 40]) -> usize {
    out[0..16].copy_from_slice(&buf[ip6_off + 8..ip6_off + 24]); // SrcAddr
    out[16..32].copy_from_slice(&buf[ip6_off + 24..ip6_off + 40]); // DstAddr
    out[32..36].copy_from_slice(&(len as u32).to_be_bytes()); // htonl(Length)
    out[36] = 0;
    out[37] = 0;
    out[38] = 0;
    out[39] = protocol; // 3 zero bytes + NextHdr
    40
}

/// Port of `WinDivertHelperCalcChecksums`. Computes and writes the IPv4, ICMP,
/// ICMPv6, TCP and UDP checksums in place (subject to `flags`), updating
/// `addr`'s checksum bits where the C code does. Returns `false` exactly where
/// the C returns `FALSE`.
pub fn calc_checksums(
    packet: &mut [u8],
    mut addr: Option<&mut Address>,
    flags: u64,
) -> bool {
    let info = match parse(packet) {
        Some(i) => i,
        None => return false,
    };
    let HeaderOffsets {
        ip,
        ipv6,
        icmp,
        icmpv6,
        tcp,
        udp,
    } = info.headers;

    // IPv4 header checksum.
    if let Some(ip_off) = ip {
        if flags & WINDIVERT_HELPER_NO_IP_CHECKSUM == 0 {
            let ihl = (packet[ip_off] & 0x0F) as usize * 4;
            wr_u16_ne(packet, ip_off + 10, 0);
            let cs = calc_checksum(&[], &packet[ip_off..ip_off + ihl]);
            wr_u16_ne(packet, ip_off + 10, cs);
            if let Some(a) = addr.as_deref_mut() {
                a.set_ip_checksum(true);
            }
        }
    }

    let payload_len = info.payload_length;
    let truncated = info.truncated || info.mf || info.frag_off != 0;

    if let Some(icmp_off) = icmp {
        if flags & WINDIVERT_HELPER_NO_ICMP_CHECKSUM != 0 {
            return true;
        }
        if truncated {
            return false;
        }
        let len = payload_len + 8;
        wr_u16_ne(packet, icmp_off + 2, 0);
        let cs = calc_checksum(&[], &packet[icmp_off..icmp_off + len]);
        wr_u16_ne(packet, icmp_off + 2, cs);
        return true;
    }

    if let Some(icmpv6_off) = icmpv6 {
        if flags & WINDIVERT_HELPER_NO_ICMPV6_CHECKSUM != 0 {
            return true;
        }
        if truncated {
            return false;
        }
        let len = payload_len + 8;
        let mut pseudo = [0u8; 40];
        let plen = init_pseudo_v6(packet, ipv6.unwrap(), ipproto::ICMPV6, len, &mut pseudo);
        wr_u16_ne(packet, icmpv6_off + 2, 0);
        let cs = calc_checksum(&pseudo[..plen], &packet[icmpv6_off..icmpv6_off + len]);
        wr_u16_ne(packet, icmpv6_off + 2, cs);
        return true;
    }

    if let Some(tcp_off) = tcp {
        if flags & WINDIVERT_HELPER_NO_TCP_CHECKSUM != 0 {
            return true;
        }
        if truncated {
            return false;
        }
        let thl = (packet[tcp_off + 12] >> 4) as usize * 4;
        let len = payload_len + thl;
        let mut pseudo = [0u8; 40];
        let plen = match (ip, ipv6) {
            (Some(ip_off), _) => init_pseudo_v4(packet, ip_off, ipproto::TCP, len, &mut pseudo),
            (None, Some(ip6_off)) => {
                init_pseudo_v6(packet, ip6_off, ipproto::TCP, len, &mut pseudo)
            }
            _ => return true,
        };
        wr_u16_ne(packet, tcp_off + 16, 0);
        let cs = calc_checksum(&pseudo[..plen], &packet[tcp_off..tcp_off + len]);
        wr_u16_ne(packet, tcp_off + 16, cs);
        if let Some(a) = addr.as_deref_mut() {
            a.set_tcp_checksum(true);
        }
        return true;
    }

    if let Some(udp_off) = udp {
        if flags & WINDIVERT_HELPER_NO_UDP_CHECKSUM != 0 {
            return true;
        }
        if truncated {
            return false;
        }
        let len = payload_len + 8;
        let mut pseudo = [0u8; 40];
        let plen = match (ip, ipv6) {
            (Some(ip_off), _) => init_pseudo_v4(packet, ip_off, ipproto::UDP, len, &mut pseudo),
            (None, Some(ip6_off)) => {
                init_pseudo_v6(packet, ip6_off, ipproto::UDP, len, &mut pseudo)
            }
            _ => return true,
        };
        wr_u16_ne(packet, udp_off + 6, 0);
        let mut cs = calc_checksum(&pseudo[..plen], &packet[udp_off..udp_off + len]);
        if cs == 0 {
            cs = 0xFFFF;
        }
        wr_u16_ne(packet, udp_off + 6, cs);
        if let Some(a) = addr.as_deref_mut() {
            a.set_udp_checksum(true);
        }
        return true;
    }

    true
}

/// Port of `WinDivertHelperDecrementTTL`.
pub fn decrement_ttl(packet: &mut [u8]) -> bool {
    if packet.len() < 20 {
        return false;
    }
    let version = packet[0] >> 4;
    match version {
        4 => {
            if packet[8] <= 1 {
                return false;
            }
            packet[8] -= 1;
            // Incremental checksum update.
            let cs = rd_u16_ne(packet, 10);
            let cs = if cs >= 0xFFFE { cs - 0xFFFE } else { cs + 1 };
            wr_u16_ne(packet, 10, cs);
            true
        }
        6 => {
            if packet.len() < 40 {
                return false;
            }
            if packet[7] <= 1 {
                return false;
            }
            packet[7] -= 1;
            true
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verify_ip_checksum(buf: &[u8], ip_off: usize) -> u16 {
        let ihl = (buf[ip_off] & 0x0F) as usize * 4;
        let mut sum: u32 = 0;
        let mut i = 0;
        while i + 2 <= ihl {
            sum += rd_u16_ne(buf, ip_off + i) as u32;
            i += 2;
        }
        sum = (sum & 0xFFFF) + (sum >> 16);
        sum += sum >> 16;
        sum as u16
    }

    #[test]
    fn ipv4_checksum_verifies() {
        let mut p = vec![0u8; 40];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&40u16.to_be_bytes());
        p[8] = 64;
        p[9] = ipproto::UDP;
        p[12..16].copy_from_slice(&[1, 2, 3, 4]);
        p[16..20].copy_from_slice(&[5, 6, 7, 8]);
        assert!(calc_checksums(&mut p, None, 0));
        // Standard verification: summing all header words (incl. checksum)
        // folds to 0xFFFF.
        assert_eq!(verify_ip_checksum(&p, 0), 0xFFFF);
    }

    #[test]
    fn ttl_decrement_v4() {
        let mut p = vec![0u8; 40];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&40u16.to_be_bytes());
        p[8] = 64;
        p[9] = ipproto::UDP;
        calc_checksums(&mut p, None, 0);
        let before = rd_u16_ne(&p, 10);
        assert!(decrement_ttl(&mut p));
        assert_eq!(p[8], 63);
        // checksum changed by the incremental rule
        assert_ne!(before, rd_u16_ne(&p, 10));
        // and still verifies
        assert_eq!(verify_ip_checksum(&p, 0), 0xFFFF);
    }

    #[test]
    fn ttl_zero_fails() {
        let mut p = vec![0u8; 40];
        p[0] = 0x45;
        p[8] = 1;
        assert!(!decrement_ttl(&mut p));
    }
}
