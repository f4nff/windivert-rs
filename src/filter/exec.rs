//! Filter execution — a faithful port of `WinDivertCompare128` and
//! `WinDivertExecuteFilter` from `windivert_shared.c`.
//!
//! Header fields are read by byte offset using the `*_be` helpers (which return
//! the host value of a network-order field, exactly like the C `ntoh*` calls),
//! so the logic is endianness-independent and sound on unaligned buffers.

use crate::address::{DataFlow, DataNetwork, DataReflect, DataSocket};
use crate::filter::device::*;
use crate::hash::hash_packet;
use crate::packet::HeaderOffsets;
use crate::types::ipproto;
use crate::wire::{rd_u16_be, rd_u16_le, rd_u32_be, rd_u8};

/// Inputs to [`execute_filter`], mirroring the long argument list of the C
/// `WinDivertExecuteFilter`.
pub struct EvalContext<'a> {
    pub layer: u32,
    pub timestamp: i64,
    pub event: u32,
    /// `ipv4 = !addr.IPv6` (as the C passes it).
    pub ipv4: bool,
    pub outbound: bool,
    pub loopback: bool,
    pub impostor: bool,
    pub fragment: bool,
    pub packet: &'a [u8],
    pub header_len: usize,
    pub payload_len: usize,
    pub h: HeaderOffsets,
    pub protocol: u8,
    pub network: Option<DataNetwork>,
    pub flow: Option<DataFlow>,
    pub socket: Option<DataSocket>,
    pub reflect: Option<DataReflect>,
}

/// Port of `WinDivertCompare128`. Compares two sign+magnitude 128-bit values
/// (`a`/`b` little-word-first), returning -1/0/1.
pub fn compare128(neg_a: bool, a: &[u32; 4], neg_b: bool, b: &[u32; 4], big: bool) -> i32 {
    if neg_a && !neg_b {
        return -1;
    }
    if !neg_a && neg_b {
        return 1;
    }
    let neg = if neg_a { -1 } else { 1 };
    if big {
        for i in (1..4).rev() {
            if a[i] < b[i] {
                return -neg;
            }
            if a[i] > b[i] {
                return neg;
            }
        }
    }
    if a[0] < b[0] {
        return -neg;
    }
    if a[0] > b[0] {
        return neg;
    }
    0
}

/// `WinDivertGetData`: bounds-checked window read. `min`/`max`/`idx`/`size` are
/// signed to allow negative indices (counted from `max`).
fn get_data(packet: &[u8], min: i64, max: i64, idx: i64, size: i64) -> Option<&[u8]> {
    let idx = idx + if idx < 0 { max } else { min };
    if idx < min || idx > max - size {
        return None;
    }
    let start = idx as usize;
    Some(&packet[start..start + size as usize])
}

/// Result of [`execute_filter`]: `1` accept, `0` reject, `-1` error (malformed
/// program or field/layer mismatch).
pub fn execute_filter(filter: &[Filter], ctx: &EvalContext) -> i32 {
    let mut random64: u64 = 0;
    let mut ip: usize = 0;
    let mut ttl = FILTER_MAXLEN + 1;

    while ttl != 0 {
        ttl -= 1;
        let f = match filter.get(ip) {
            Some(f) => f,
            None => return -1,
        };
        let field = f.field();
        let mut result = true;
        let mut big = false;
        let mut neg = false;
        let mut val = [0u32; 4];

        if !validate_field(ctx.layer, field) {
            return -1;
        }

        // First pass: presence checks for header-dependent fields.
        match field {
            FIELD_RANDOM8 | FIELD_RANDOM16 | FIELD_RANDOM32 => {
                if random64 == 0 {
                    random64 = hash_packet(ctx.timestamp as u64, ctx.packet, &ctx.h);
                    random64 |= 0xFF00000000000000;
                }
            }
            FIELD_IP_HDRLENGTH..=FIELD_IP_DSTADDR => {
                result = ctx.h.ip.is_some();
            }
            FIELD_IPV6_TRAFFICCLASS..=FIELD_IPV6_DSTADDR => {
                result = ctx.h.ipv6.is_some();
            }
            FIELD_ICMP_TYPE..=FIELD_ICMP_BODY => {
                result = ctx.h.icmp.is_some();
            }
            FIELD_ICMPV6_TYPE..=FIELD_ICMPV6_BODY => {
                result = ctx.h.icmpv6.is_some();
            }
            FIELD_TCP_SRCPORT..=FIELD_TCP_PAYLOADLENGTH | FIELD_TCP_PAYLOAD..=FIELD_TCP_PAYLOAD32 => {
                result = ctx.h.tcp.is_some();
            }
            FIELD_UDP_SRCPORT..=FIELD_UDP_PAYLOADLENGTH | FIELD_UDP_PAYLOAD..=FIELD_UDP_PAYLOAD32 => {
                result = ctx.h.udp.is_some();
            }
            _ => {}
        }

        if result {
            // Second pass: extract the field value.
            match field {
                FIELD_ZERO => val[0] = 0,
                FIELD_EVENT => val[0] = ctx.event,
                FIELD_LENGTH => val[0] = ctx.packet.len() as u32,
                FIELD_TIMESTAMP => {
                    big = true;
                    neg = ctx.timestamp < 0;
                    let q = ctx.timestamp.unsigned_abs();
                    val[0] = q as u32;
                    val[1] = (q >> 32) as u32;
                }
                FIELD_RANDOM8 => val[0] = ((random64 >> 32) as u32 >> 16) & 0xFF,
                FIELD_RANDOM16 => val[0] = (random64 >> 32) as u32 & 0xFFFF,
                FIELD_RANDOM32 => val[0] = random64 as u32,
                FIELD_PACKET => match get_data(ctx.packet, 0, ctx.packet.len() as i64, f.arg[1] as i32 as i64, 1) {
                    Some(d) => val[0] = d[0] as u32,
                    None => result = false,
                },
                FIELD_PACKET16 => match get_data(ctx.packet, 0, ctx.packet.len() as i64, f.arg[1] as i32 as i64, 2) {
                    Some(d) => val[0] = rd_u16_be(d, 0) as u32,
                    None => result = false,
                },
                FIELD_PACKET32 => match get_data(ctx.packet, 0, ctx.packet.len() as i64, f.arg[1] as i32 as i64, 4) {
                    Some(d) => val[0] = rd_u32_be(d, 0),
                    None => result = false,
                },
                FIELD_TCP_PAYLOAD | FIELD_UDP_PAYLOAD => {
                    let (min, max) = (ctx.header_len as i64, (ctx.header_len + ctx.payload_len) as i64);
                    match get_data(ctx.packet, min, max, f.arg[1] as i32 as i64, 1) {
                        Some(d) => val[0] = d[0] as u32,
                        None => result = false,
                    }
                }
                FIELD_TCP_PAYLOAD16 | FIELD_UDP_PAYLOAD16 => {
                    let (min, max) = (ctx.header_len as i64, (ctx.header_len + ctx.payload_len) as i64);
                    match get_data(ctx.packet, min, max, f.arg[1] as i32 as i64, 2) {
                        Some(d) => val[0] = rd_u16_be(d, 0) as u32,
                        None => result = false,
                    }
                }
                FIELD_TCP_PAYLOAD32 | FIELD_UDP_PAYLOAD32 => {
                    let (min, max) = (ctx.header_len as i64, (ctx.header_len + ctx.payload_len) as i64);
                    match get_data(ctx.packet, min, max, f.arg[1] as i32 as i64, 4) {
                        Some(d) => val[0] = rd_u32_be(d, 0),
                        None => result = false,
                    }
                }
                FIELD_INBOUND => val[0] = (!ctx.outbound) as u32,
                FIELD_OUTBOUND => val[0] = ctx.outbound as u32,
                FIELD_FRAGMENT => val[0] = ctx.fragment as u32,
                FIELD_IFIDX => match ctx.layer {
                    0 | 1 => val[0] = ctx.network.as_ref().unwrap().if_idx,
                    _ => return -1,
                },
                FIELD_SUBIFIDX => val[0] = ctx.network.as_ref().unwrap().sub_if_idx,
                FIELD_LOOPBACK => val[0] = ctx.loopback as u32,
                FIELD_IMPOSTOR => val[0] = ctx.impostor as u32,
                FIELD_IP => val[0] = ctx.h.ip.is_some() as u32,
                FIELD_IPV6 => val[0] = ctx.h.ipv6.is_some() as u32,
                FIELD_ICMP => {
                    val[0] = match ctx.layer {
                        0 | 1 => ctx.h.icmp.is_some() as u32,
                        3 => (ctx.ipv4 && ctx.socket.as_ref().unwrap().protocol == ipproto::ICMP) as u32,
                        2 => (ctx.ipv4 && ctx.flow.as_ref().unwrap().protocol == ipproto::ICMP) as u32,
                        _ => return -1,
                    }
                }
                FIELD_ICMPV6 => {
                    val[0] = match ctx.layer {
                        0 | 1 => ctx.h.icmpv6.is_some() as u32,
                        3 => (!ctx.ipv4 && ctx.socket.as_ref().unwrap().protocol == ipproto::ICMPV6) as u32,
                        2 => (!ctx.ipv4 && ctx.flow.as_ref().unwrap().protocol == ipproto::ICMPV6) as u32,
                        _ => return -1,
                    }
                }
                FIELD_TCP => {
                    val[0] = match ctx.layer {
                        0 | 1 => ctx.h.tcp.is_some() as u32,
                        3 => (ctx.socket.as_ref().unwrap().protocol == ipproto::TCP) as u32,
                        2 => (ctx.flow.as_ref().unwrap().protocol == ipproto::TCP) as u32,
                        _ => return -1,
                    }
                }
                FIELD_UDP => {
                    val[0] = match ctx.layer {
                        0 | 1 => ctx.h.udp.is_some() as u32,
                        3 => (ctx.socket.as_ref().unwrap().protocol == ipproto::UDP) as u32,
                        2 => (ctx.flow.as_ref().unwrap().protocol == ipproto::UDP) as u32,
                        _ => return -1,
                    }
                }
                FIELD_IP_HDRLENGTH => val[0] = (rd_u8(ctx.packet, ctx.h.ip.unwrap()) & 0x0F) as u32,
                FIELD_IP_TOS => val[0] = rd_u8(ctx.packet, ctx.h.ip.unwrap() + 1) as u32,
                FIELD_IP_LENGTH => val[0] = rd_u16_be(ctx.packet, ctx.h.ip.unwrap() + 2) as u32,
                FIELD_IP_ID => val[0] = rd_u16_be(ctx.packet, ctx.h.ip.unwrap() + 4) as u32,
                FIELD_IP_DF => val[0] = ((rd_u16_le(ctx.packet, ctx.h.ip.unwrap() + 6) & 0x0040) != 0) as u32,
                FIELD_IP_MF => val[0] = ((rd_u16_le(ctx.packet, ctx.h.ip.unwrap() + 6) & 0x0020) != 0) as u32,
                FIELD_IP_FRAGOFF => {
                    let raw = rd_u16_le(ctx.packet, ctx.h.ip.unwrap() + 6) & 0xFF1F;
                    val[0] = raw.swap_bytes() as u32;
                }
                FIELD_IP_TTL => val[0] = rd_u8(ctx.packet, ctx.h.ip.unwrap() + 8) as u32,
                FIELD_IP_PROTOCOL => val[0] = rd_u8(ctx.packet, ctx.h.ip.unwrap() + 9) as u32,
                FIELD_IP_CHECKSUM => val[0] = rd_u16_be(ctx.packet, ctx.h.ip.unwrap() + 10) as u32,
                FIELD_IP_SRCADDR => {
                    big = true;
                    val[1] = 0x0000FFFF;
                    val[0] = rd_u32_be(ctx.packet, ctx.h.ip.unwrap() + 12);
                }
                FIELD_IP_DSTADDR => {
                    big = true;
                    val[1] = 0x0000FFFF;
                    val[0] = rd_u32_be(ctx.packet, ctx.h.ip.unwrap() + 16);
                }
                FIELD_IPV6_TRAFFICCLASS => {
                    let o = ctx.h.ipv6.unwrap();
                    let b0 = rd_u8(ctx.packet, o);
                    let b1 = rd_u8(ctx.packet, o + 1);
                    val[0] = (((b0 & 0x0F) << 4) | (b1 >> 4)) as u32;
                }
                FIELD_IPV6_FLOWLABEL => {
                    let o = ctx.h.ipv6.unwrap();
                    let b1 = rd_u8(ctx.packet, o + 1);
                    let rest = rd_u16_be(ctx.packet, o + 2);
                    val[0] = (((b1 & 0x0F) as u32) << 16) | (rest as u32);
                }
                FIELD_IPV6_LENGTH => val[0] = rd_u16_be(ctx.packet, ctx.h.ipv6.unwrap() + 4) as u32,
                FIELD_IPV6_NEXTHDR => val[0] = rd_u8(ctx.packet, ctx.h.ipv6.unwrap() + 6) as u32,
                FIELD_IPV6_HOPLIMIT => val[0] = rd_u8(ctx.packet, ctx.h.ipv6.unwrap() + 7) as u32,
                FIELD_IPV6_SRCADDR => {
                    big = true;
                    let o = ctx.h.ipv6.unwrap() + 8;
                    val[3] = rd_u32_be(ctx.packet, o);
                    val[2] = rd_u32_be(ctx.packet, o + 4);
                    val[1] = rd_u32_be(ctx.packet, o + 8);
                    val[0] = rd_u32_be(ctx.packet, o + 12);
                }
                FIELD_IPV6_DSTADDR => {
                    big = true;
                    let o = ctx.h.ipv6.unwrap() + 24;
                    val[3] = rd_u32_be(ctx.packet, o);
                    val[2] = rd_u32_be(ctx.packet, o + 4);
                    val[1] = rd_u32_be(ctx.packet, o + 8);
                    val[0] = rd_u32_be(ctx.packet, o + 12);
                }
                FIELD_ICMP_TYPE => val[0] = rd_u8(ctx.packet, ctx.h.icmp.unwrap()) as u32,
                FIELD_ICMP_CODE => val[0] = rd_u8(ctx.packet, ctx.h.icmp.unwrap() + 1) as u32,
                FIELD_ICMP_CHECKSUM => val[0] = rd_u16_be(ctx.packet, ctx.h.icmp.unwrap() + 2) as u32,
                FIELD_ICMP_BODY => val[0] = rd_u32_be(ctx.packet, ctx.h.icmp.unwrap() + 4),
                FIELD_ICMPV6_TYPE => val[0] = rd_u8(ctx.packet, ctx.h.icmpv6.unwrap()) as u32,
                FIELD_ICMPV6_CODE => val[0] = rd_u8(ctx.packet, ctx.h.icmpv6.unwrap() + 1) as u32,
                FIELD_ICMPV6_CHECKSUM => val[0] = rd_u16_be(ctx.packet, ctx.h.icmpv6.unwrap() + 2) as u32,
                FIELD_ICMPV6_BODY => val[0] = rd_u32_be(ctx.packet, ctx.h.icmpv6.unwrap() + 4),
                FIELD_TCP_SRCPORT => val[0] = rd_u16_be(ctx.packet, ctx.h.tcp.unwrap()) as u32,
                FIELD_TCP_DSTPORT => val[0] = rd_u16_be(ctx.packet, ctx.h.tcp.unwrap() + 2) as u32,
                FIELD_TCP_SEQNUM => val[0] = rd_u32_be(ctx.packet, ctx.h.tcp.unwrap() + 4),
                FIELD_TCP_ACKNUM => val[0] = rd_u32_be(ctx.packet, ctx.h.tcp.unwrap() + 8),
                FIELD_TCP_HDRLENGTH => val[0] = (rd_u8(ctx.packet, ctx.h.tcp.unwrap() + 12) >> 4) as u32,
                FIELD_TCP_URG => val[0] = bit(ctx.packet, ctx.h.tcp.unwrap(), 13, 5),
                FIELD_TCP_ACK => val[0] = bit(ctx.packet, ctx.h.tcp.unwrap(), 13, 4),
                FIELD_TCP_PSH => val[0] = bit(ctx.packet, ctx.h.tcp.unwrap(), 13, 3),
                FIELD_TCP_RST => val[0] = bit(ctx.packet, ctx.h.tcp.unwrap(), 13, 2),
                FIELD_TCP_SYN => val[0] = bit(ctx.packet, ctx.h.tcp.unwrap(), 13, 1),
                FIELD_TCP_FIN => val[0] = bit(ctx.packet, ctx.h.tcp.unwrap(), 13, 0),
                FIELD_TCP_WINDOW => val[0] = rd_u16_be(ctx.packet, ctx.h.tcp.unwrap() + 14) as u32,
                FIELD_TCP_CHECKSUM => val[0] = rd_u16_be(ctx.packet, ctx.h.tcp.unwrap() + 16) as u32,
                FIELD_TCP_URGPTR => val[0] = rd_u16_be(ctx.packet, ctx.h.tcp.unwrap() + 18) as u32,
                FIELD_TCP_PAYLOADLENGTH => val[0] = ctx.payload_len as u32,
                FIELD_UDP_SRCPORT => val[0] = rd_u16_be(ctx.packet, ctx.h.udp.unwrap()) as u32,
                FIELD_UDP_DSTPORT => val[0] = rd_u16_be(ctx.packet, ctx.h.udp.unwrap() + 2) as u32,
                FIELD_UDP_LENGTH => val[0] = rd_u16_be(ctx.packet, ctx.h.udp.unwrap() + 4) as u32,
                FIELD_UDP_CHECKSUM => val[0] = rd_u16_be(ctx.packet, ctx.h.udp.unwrap() + 6) as u32,
                FIELD_UDP_PAYLOADLENGTH => val[0] = ctx.payload_len as u32,
                FIELD_LOCALADDR => {
                    big = true;
                    match ctx.layer {
                        0 => extract_net_addr(ctx, &mut val, ctx.outbound),
                        2 => val = ctx.flow.as_ref().unwrap().local_addr,
                        3 => val = ctx.socket.as_ref().unwrap().local_addr,
                        _ => return -1,
                    }
                }
                FIELD_REMOTEADDR => {
                    big = true;
                    match ctx.layer {
                        0 => extract_net_addr(ctx, &mut val, !ctx.outbound),
                        2 => val = ctx.flow.as_ref().unwrap().remote_addr,
                        3 => val = ctx.socket.as_ref().unwrap().remote_addr,
                        _ => return -1,
                    }
                }
                FIELD_LOCALPORT => match ctx.layer {
                    0 => val[0] = net_port(ctx, ctx.outbound),
                    2 => val[0] = ctx.flow.as_ref().unwrap().local_port as u32,
                    3 => val[0] = ctx.socket.as_ref().unwrap().local_port as u32,
                    _ => return -1,
                },
                FIELD_REMOTEPORT => match ctx.layer {
                    0 => val[0] = net_port(ctx, !ctx.outbound),
                    2 => val[0] = ctx.flow.as_ref().unwrap().remote_port as u32,
                    3 => val[0] = ctx.socket.as_ref().unwrap().remote_port as u32,
                    _ => return -1,
                },
                FIELD_PROTOCOL => match ctx.layer {
                    0 => val[0] = ctx.protocol as u32,
                    2 => val[0] = ctx.flow.as_ref().unwrap().protocol as u32,
                    3 => val[0] = ctx.socket.as_ref().unwrap().protocol as u32,
                    _ => return -1,
                },
                FIELD_PROCESSID => match ctx.layer {
                    2 => val[0] = ctx.flow.as_ref().unwrap().process_id,
                    3 => val[0] = ctx.socket.as_ref().unwrap().process_id,
                    4 => val[0] = ctx.reflect.as_ref().unwrap().process_id,
                    _ => return -1,
                },
                FIELD_ENDPOINTID => {
                    big = true;
                    let q = match ctx.layer {
                        2 => ctx.flow.as_ref().unwrap().endpoint_id,
                        3 => ctx.socket.as_ref().unwrap().endpoint_id,
                        _ => return -1,
                    };
                    val[0] = q as u32;
                    val[1] = (q >> 32) as u32;
                }
                FIELD_PARENTENDPOINTID => {
                    big = true;
                    let q = match ctx.layer {
                        2 => ctx.flow.as_ref().unwrap().parent_endpoint_id,
                        3 => ctx.socket.as_ref().unwrap().parent_endpoint_id,
                        _ => return -1,
                    };
                    val[0] = q as u32;
                    val[1] = (q >> 32) as u32;
                }
                FIELD_LAYER => val[0] = ctx.reflect.as_ref().unwrap().layer,
                FIELD_PRIORITY => {
                    let p = ctx.reflect.as_ref().unwrap().priority;
                    neg = p < 0;
                    val[0] = (p as i32).unsigned_abs();
                }
                _ => return -1,
            }
        }

        if result {
            let cmp = compare128(neg, &val, f.neg(), &f.arg, big);
            result = match f.test() {
                TEST_EQ => cmp == 0,
                TEST_NEQ => cmp != 0,
                TEST_LT => cmp < 0,
                TEST_LEQ => cmp <= 0,
                TEST_GT => cmp > 0,
                TEST_GEQ => cmp >= 0,
                _ => return -1,
            };
        }

        let next = if result { f.success() } else { f.failure() };
        match next {
            RESULT_ACCEPT => return 1,
            RESULT_REJECT => return 0,
            _ => ip = next as usize,
        }
    }

    -1
}

/// Read TCP flag bit: `byte_off` within the TCP header, `bit` position.
#[inline]
fn bit(packet: &[u8], tcp_off: usize, byte_off: usize, bit: u32) -> u32 {
    ((rd_u8(packet, tcp_off + byte_off) >> bit) & 1) as u32
}

/// Network-layer local/remote address extraction (the `outbound` flag selects
/// src vs dst). Mirrors the C `LOCALADDR`/`REMOTEADDR` network cases.
fn extract_net_addr(ctx: &EvalContext, val: &mut [u32; 4], use_src: bool) {
    if let Some(o) = ctx.h.ip {
        val[3] = 0;
        val[2] = 0;
        val[1] = 0x0000FFFF;
        val[0] = rd_u32_be(ctx.packet, o + if use_src { 12 } else { 16 });
    } else if let Some(o) = ctx.h.ipv6 {
        let base = o + if use_src { 8 } else { 24 };
        val[3] = rd_u32_be(ctx.packet, base);
        val[2] = rd_u32_be(ctx.packet, base + 4);
        val[1] = rd_u32_be(ctx.packet, base + 8);
        val[0] = rd_u32_be(ctx.packet, base + 12);
    } else {
        *val = [0; 4];
    }
}

/// Network-layer local/remote port extraction.
fn net_port(ctx: &EvalContext, use_src: bool) -> u32 {
    if let Some(o) = ctx.h.tcp {
        rd_u16_be(ctx.packet, o + if use_src { 0 } else { 2 }) as u32
    } else if let Some(o) = ctx.h.udp {
        rd_u16_be(ctx.packet, o + if use_src { 0 } else { 2 }) as u32
    } else if let Some(o) = ctx.h.icmp {
        if use_src {
            rd_u8(ctx.packet, o) as u32
        } else {
            0
        }
    } else if let Some(o) = ctx.h.icmpv6 {
        if use_src {
            rd_u8(ctx.packet, o) as u32
        } else {
            0
        }
    } else {
        0
    }
}
