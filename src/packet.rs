//! Packet parsing — a faithful port of `WinDivertHelperParsePacketEx` from
//! `windivert_shared.c`.
//!
//! Rather than reinterpreting the raw buffer as a chain of `#[repr(C)]` structs
//! (which would be unsound for unaligned headers), the parser records the byte
//! *offset* of each header it recognises. The resulting [`HeaderOffsets`] /
//! [`ParsedPacket`] carry exactly the information the C `WINDIVERT_PACKET`
//! out-struct does, and the offset-walking logic mirrors the C control flow
//! line for line (including the points where the C returns `FALSE` versus the
//! points where it `goto`s the exit label and still returns a populated
//! struct).

use crate::types::ipproto;
use crate::wire;

const SIZEOF_IPHDR: usize = 20;
const SIZEOF_IPV6HDR: usize = 40;
const SIZEOF_ICMPHDR: usize = 8;
const SIZEOF_ICMPV6HDR: usize = 8;
const SIZEOF_TCPHDR: usize = 20;
const SIZEOF_UDPHDR: usize = 8;

/// Byte offsets (into the packet buffer) of each header that was recognised.
/// `None` means the corresponding header is absent. Mirrors the
/// `IPHeader`/`IPv6Header`/... pointer fields of `WINDIVERT_PACKET`.
#[derive(Copy, Clone, Default, Debug, PartialEq, Eq)]
pub struct HeaderOffsets {
    pub ip: Option<usize>,
    pub ipv6: Option<usize>,
    pub icmp: Option<usize>,
    pub icmpv6: Option<usize>,
    pub tcp: Option<usize>,
    pub udp: Option<usize>,
}

/// The fully-parsed view of a packet, equivalent to `WINDIVERT_PACKET`.
#[derive(Copy, Clone, Debug)]
pub struct ParsedPacket {
    pub headers: HeaderOffsets,
    pub protocol: u8,
    pub fragment: bool,
    pub mf: bool,
    pub frag_off: u16,
    pub truncated: bool,
    pub extended: bool,
    /// Offset of the payload, or `None` when the payload length is zero
    /// (matching the C code, which sets `Payload = NULL` in that case).
    pub payload: Option<usize>,
    /// `HeaderLength`: bytes of headers before the payload.
    pub header_length: usize,
    /// `PayloadLength`: bytes of payload.
    pub payload_length: usize,
}

/// Parse a packet. Returns `None` exactly where the C
/// `WinDivertHelperParsePacketEx` returns `FALSE` (buffer absent/too short, not
/// IPv4/IPv6, or a malformed IP header); otherwise returns the populated
/// structure — including the cases where the C code jumps to its exit label
/// because an expected transport header is missing or malformed.
pub fn parse(packet: &[u8]) -> Option<ParsedPacket> {
    let packet_total = packet.len();
    if packet_total < SIZEOF_IPHDR {
        return None;
    }

    let mut headers = HeaderOffsets::default();
    let mut protocol: u8;
    let mut frag_off: u16 = 0;
    let mut mf = false;
    let mut fragment = false;

    let total_len: usize;
    let packet_len: usize;
    let mut data_off: usize;
    let mut data_len: usize;

    let version = wire::rd_u8(packet, 0) >> 4;
    match version {
        4 => {
            let ihl = (wire::rd_u8(packet, 0) & 0x0F) as usize;
            if packet_total < SIZEOF_IPHDR || ihl < 5 {
                return None;
            }
            total_len = wire::rd_u16_be(packet, 2) as usize;
            protocol = wire::rd_u8(packet, 9);
            let header_len = ihl * 4;
            if total_len < header_len || packet_total < header_len {
                return None;
            }
            frag_off = wire::ipv4_frag_off(packet, 0);
            mf = wire::ipv4_mf(packet, 0);
            fragment = mf || frag_off != 0;
            packet_len = total_len.min(packet_total);
            headers.ip = Some(0);
            data_off = header_len;
            data_len = packet_len - header_len;
        }
        6 => {
            if packet_total < SIZEOF_IPV6HDR {
                return None;
            }
            protocol = wire::rd_u8(packet, 6);
            total_len = wire::rd_u16_be(packet, 4) as usize + SIZEOF_IPV6HDR;
            packet_len = total_len.min(packet_total);
            headers.ipv6 = Some(0);
            data_off = SIZEOF_IPV6HDR;
            data_len = packet_len - SIZEOF_IPV6HDR;

            // Walk the IPv6 extension-header chain.
            while frag_off == 0 && data_len >= 2 {
                let mut header_len = wire::rd_u8(packet, data_off + 1) as usize;
                let mut is_ext_header = true;
                match protocol {
                    ipproto::FRAGMENT => {
                        header_len = 8;
                        if fragment || data_len < header_len {
                            is_ext_header = false;
                        } else {
                            frag_off = wire::ipv6_frag_off(packet, data_off);
                            mf = wire::ipv6_frag_mf(packet, data_off);
                            fragment = true;
                        }
                    }
                    ipproto::AH => {
                        header_len += 2;
                        header_len *= 4;
                    }
                    ipproto::HOPOPTS
                    | ipproto::DSTOPTS
                    | ipproto::ROUTING
                    | ipproto::MH => {
                        header_len += 1;
                        header_len *= 8;
                    }
                    _ => {
                        is_ext_header = false;
                    }
                }
                if !is_ext_header || data_len < header_len {
                    break;
                }
                protocol = wire::rd_u8(packet, data_off);
                data_off += header_len;
                data_len -= header_len;
            }
        }
        _ => return None,
    }

    // Parse the transport header (skipped entirely for fragments).
    if frag_off == 0 {
        match protocol {
            ipproto::TCP => {
                if data_len >= SIZEOF_TCPHDR && (wire::rd_u8(packet, data_off + 12) >> 4) >= 5 {
                    headers.tcp = Some(data_off);
                    let mut header_len = (wire::rd_u8(packet, data_off + 12) >> 4) as usize * 4;
                    if header_len > data_len {
                        header_len = data_len;
                    }
                    data_off += header_len;
                    data_len -= header_len;
                }
                // else: tcp_header stays NULL, fall through to exit.
            }
            ipproto::UDP => {
                if data_len >= SIZEOF_UDPHDR {
                    headers.udp = Some(data_off);
                    data_off += SIZEOF_UDPHDR;
                    data_len -= SIZEOF_UDPHDR;
                }
            }
            ipproto::ICMP => {
                if headers.ip.is_some() && data_len >= SIZEOF_ICMPHDR {
                    headers.icmp = Some(data_off);
                    data_off += SIZEOF_ICMPHDR;
                    data_len -= SIZEOF_ICMPHDR;
                }
            }
            ipproto::ICMPV6 => {
                if headers.ipv6.is_some() && data_len >= SIZEOF_ICMPV6HDR {
                    headers.icmpv6 = Some(data_off);
                    data_off += SIZEOF_ICMPV6HDR;
                    data_len -= SIZEOF_ICMPV6HDR;
                }
            }
            _ => {}
        }
    }

    let payload = if data_len == 0 { None } else { Some(data_off) };
    Some(ParsedPacket {
        headers,
        protocol,
        fragment,
        mf,
        frag_off,
        truncated: total_len > packet_total,
        extended: total_len < packet_total,
        payload,
        header_length: packet_len - data_len,
        payload_length: data_len,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_tcp() -> Vec<u8> {
        let mut p = vec![0u8; 60];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&60u16.to_be_bytes());
        p[8] = 64;
        p[9] = ipproto::TCP;
        p[12..16].copy_from_slice(&[10, 0, 0, 1]);
        p[16..20].copy_from_slice(&[10, 0, 0, 2]);
        p[20..22].copy_from_slice(&1111u16.to_be_bytes());
        p[22..24].copy_from_slice(&80u16.to_be_bytes());
        p[32] = 0x50; // data offset 5
        p
    }

    #[test]
    fn parses_ipv4_tcp() {
        let p = ipv4_tcp();
        let info = parse(&p).unwrap();
        assert_eq!(info.headers.ip, Some(0));
        assert_eq!(info.headers.tcp, Some(20));
        assert_eq!(info.protocol, ipproto::TCP);
        assert!(!info.fragment);
        assert_eq!(info.header_length, 40);
        assert_eq!(info.payload_length, 20);
        assert_eq!(info.payload, Some(40));
        assert!(!info.truncated);
    }

    #[test]
    fn too_short_is_none() {
        assert!(parse(&[0u8; 10]).is_none());
    }

    #[test]
    fn bad_version_is_none() {
        let mut p = vec![0u8; 40];
        p[0] = 0x35; // version 3
        assert!(parse(&p).is_none());
    }

    #[test]
    fn truncated_flag() {
        let mut p = ipv4_tcp();
        // claim a longer total length than the buffer holds
        p[2..4].copy_from_slice(&100u16.to_be_bytes());
        let info = parse(&p).unwrap();
        assert!(info.truncated);
    }

    #[test]
    fn udp_payload() {
        let mut p = vec![0u8; 40];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&40u16.to_be_bytes());
        p[9] = ipproto::UDP;
        // UDP header at 20, payload 12 bytes
        let info = parse(&p).unwrap();
        assert_eq!(info.headers.udp, Some(20));
        assert_eq!(info.payload_length, 12);
    }

    #[test]
    fn fragment_skips_transport() {
        let mut p = vec![0u8; 40];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&40u16.to_be_bytes());
        p[9] = ipproto::TCP;
        // set a non-zero fragment offset (field is bytes 6-7, big-endian, low 13 bits)
        p[6..8].copy_from_slice(&10u16.to_be_bytes());
        let info = parse(&p).unwrap();
        assert!(info.fragment);
        assert_eq!(info.headers.tcp, None);
        assert!(info.frag_off != 0);
    }
}
