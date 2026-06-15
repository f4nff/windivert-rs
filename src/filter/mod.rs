//! The WinDivert filter engine: compiler (string -> `WINDIVERT_FILTER[]`),
//! executor (evaluate a compiled program against a packet/address), and the
//! low-level instruction representation.

pub mod compile;
pub mod device;
pub mod exec;
pub mod analyze;
pub mod serialize;

pub use compile::{compile_to_filters, CompileError};
pub use device::Filter;
pub use exec::{execute_filter, EvalContext};
pub use analyze::analyze_filter;
pub use serialize::{deserialize_filter, serialize_filter};

use crate::address::Address;
use crate::packet::parse;

/// High-level evaluation matching `WinDivertHelperEvalFilter`: compile `filter`
/// for `addr`'s layer, build an evaluation context from the packet + address,
/// and run the program. Returns `Ok(true)`/`Ok(false)` for accept/reject and
/// `Err(())` for an invalid filter or invalid packet/layer combination.
pub fn eval_filter(filter: &str, packet: Option<&[u8]>, addr: &Address) -> Result<bool, ()> {
    let layer = addr.layer() as u32;

    // Build context fields from the packet (network layers) or address.
    let mut ctx_packet: &[u8] = &[];
    let mut header_len = 0usize;
    let mut payload_len = 0usize;
    let mut h = crate::packet::HeaderOffsets::default();
    let mut protocol = 0u8;
    let mut fragment = false;

    match layer {
        0 | 1 => {
            // NETWORK / NETWORK_FORWARD
            let p = packet.ok_or(())?;
            let info = parse(p).ok_or(())?;
            ctx_packet = p;
            h = info.headers;
            protocol = info.protocol;
            payload_len = info.payload_length;
            header_len = info.header_length;
            fragment = info.fragment;
            // IPv6 flag must agree with what was parsed.
            if (addr.ipv6() && h.ipv6.is_none()) || (!addr.ipv6() && h.ip.is_none()) {
                return Err(());
            }
        }
        2 | 3 => {
            // FLOW / SOCKET: packet must be absent.
            if packet.is_some() {
                return Err(());
            }
        }
        4 => {} // REFLECT
        _ => return Err(()),
    }

    let object = compile_to_filters(filter, layer).map_err(|_| ())?;

    // Extract the per-layer data payloads from the address union.
    let (network, flow, socket, reflect) = unsafe {
        match layer {
            0 | 1 => (Some(addr.data.network), None, None, None),
            2 => (None, Some(addr.data.flow), None, None),
            3 => (None, None, Some(addr.data.socket), None),
            4 => (None, None, None, Some(addr.data.reflect)),
            _ => (None, None, None, None),
        }
    };

    let ctx = EvalContext {
        layer,
        timestamp: addr.timestamp,
        event: addr.event() as u32,
        ipv4: !addr.ipv6(),
        outbound: addr.outbound(),
        loopback: addr.loopback(),
        impostor: addr.impostor(),
        fragment,
        packet: ctx_packet,
        header_len,
        payload_len,
        h,
        protocol,
        network,
        flow,
        socket,
        reflect,
    };

    match execute_filter(&object, &ctx) {
        1 => Ok(true),
        0 => Ok(false),
        _ => Err(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ipproto;

    // IPv4 + TCP, src 10.0.0.1:1111 -> dst 10.0.0.2:80, 20 bytes payload.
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
        p[32] = 0x50;
        p
    }

    fn net_addr_outbound() -> Address {
        let mut a = Address::zeroed();
        a.set_layer(0); // NETWORK
        a.set_outbound(true);
        a
    }

    fn eval(filter: &str) -> bool {
        let p = ipv4_tcp();
        eval_filter(filter, Some(&p), &net_addr_outbound()).unwrap()
    }

    #[test]
    fn matches_protocol() {
        assert!(eval("tcp"));
        assert!(!eval("udp"));
        assert!(eval("ip"));
        assert!(!eval("ipv6"));
        assert!(eval("true"));
        assert!(!eval("false"));
    }

    #[test]
    fn matches_ports() {
        assert!(eval("tcp.DstPort == 80"));
        assert!(!eval("tcp.DstPort == 443"));
        assert!(eval("tcp.SrcPort == 1111"));
        assert!(eval("tcp.DstPort == 80 and tcp.SrcPort == 1111"));
        assert!(!eval("tcp.DstPort == 80 and tcp.SrcPort == 2222"));
        assert!(eval("tcp.DstPort == 80 or tcp.DstPort == 443"));
    }

    #[test]
    fn matches_addresses() {
        assert!(eval("ip.SrcAddr == 10.0.0.1"));
        assert!(eval("ip.DstAddr == 10.0.0.2"));
        assert!(!eval("ip.SrcAddr == 10.0.0.99"));
        // outbound: localAddr is the source.
        assert!(eval("localAddr == 10.0.0.1"));
        assert!(eval("remoteAddr == 10.0.0.2"));
        assert!(eval("localPort == 1111"));
        assert!(eval("remotePort == 80"));
    }

    #[test]
    fn matches_fields() {
        assert!(eval("ip.TTL == 64"));
        assert!(eval("ip.TTL >= 32"));
        assert!(!eval("ip.TTL < 10"));
        assert!(eval("ip.Protocol == 6"));
        assert!(eval("outbound"));
        assert!(!eval("inbound"));
        assert!(eval("ip.Length == 60"));
    }

    #[test]
    fn matches_payload_index() {
        // First payload byte is at offset 40; packet is zeroed there.
        assert!(eval("tcp.Payload[0] == 0"));
        // packet[9] is the protocol byte = 6 (TCP).
        assert!(eval("packet[9] == 6"));
    }

    #[test]
    fn complex_filter() {
        assert!(eval("tcp and tcp.DstPort == 80 and ip.SrcAddr == 10.0.0.1"));
        assert!(!eval("udp or (tcp and tcp.DstPort == 443)"));
        assert!(eval("(tcp ? tcp.DstPort == 80 : false)"));
    }

    #[test]
    fn ipv6_packet() {
        // Minimal IPv6 + TCP.
        let mut p = vec![0u8; 60];
        p[0] = 0x60; // version 6
        p[4..6].copy_from_slice(&20u16.to_be_bytes()); // payload length
        p[6] = ipproto::TCP; // next header
        p[7] = 64; // hop limit
        // TCP at offset 40
        p[40..42].copy_from_slice(&5555u16.to_be_bytes());
        p[42..44].copy_from_slice(&443u16.to_be_bytes());
        p[52] = 0x50;
        let mut a = Address::zeroed();
        a.set_layer(0);
        a.set_outbound(true);
        a.set_ipv6(true);
        assert!(eval_filter("ipv6", Some(&p), &a).unwrap());
        assert!(eval_filter("tcp.DstPort == 443", Some(&p), &a).unwrap());
        assert!(!eval_filter("ip", Some(&p), &a).unwrap());
    }
}

