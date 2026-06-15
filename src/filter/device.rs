//! The low-level compiled-filter representation (`WINDIVERT_FILTER`) and the
//! field/test/result constants from `windivert_device.h`, plus the
//! `WinDivertValidateField` field-vs-layer permission table from
//! `windivert_shared.c`.
//!
//! The [`Filter`] struct is `#[repr(C)]` with the exact 24-byte layout the
//! kernel driver expects, so a compiled program can be shipped verbatim over
//! the IOCTL interface.

#![allow(non_upper_case_globals)]

// ---- Field identifiers (WINDIVERT_FILTER_FIELD_*) -------------------------
pub const FIELD_ZERO: u32 = 0;
pub const FIELD_INBOUND: u32 = 1;
pub const FIELD_OUTBOUND: u32 = 2;
pub const FIELD_IFIDX: u32 = 3;
pub const FIELD_SUBIFIDX: u32 = 4;
pub const FIELD_IP: u32 = 5;
pub const FIELD_IPV6: u32 = 6;
pub const FIELD_ICMP: u32 = 7;
pub const FIELD_TCP: u32 = 8;
pub const FIELD_UDP: u32 = 9;
pub const FIELD_ICMPV6: u32 = 10;
pub const FIELD_IP_HDRLENGTH: u32 = 11;
pub const FIELD_IP_TOS: u32 = 12;
pub const FIELD_IP_LENGTH: u32 = 13;
pub const FIELD_IP_ID: u32 = 14;
pub const FIELD_IP_DF: u32 = 15;
pub const FIELD_IP_MF: u32 = 16;
pub const FIELD_IP_FRAGOFF: u32 = 17;
pub const FIELD_IP_TTL: u32 = 18;
pub const FIELD_IP_PROTOCOL: u32 = 19;
pub const FIELD_IP_CHECKSUM: u32 = 20;
pub const FIELD_IP_SRCADDR: u32 = 21;
pub const FIELD_IP_DSTADDR: u32 = 22;
pub const FIELD_IPV6_TRAFFICCLASS: u32 = 23;
pub const FIELD_IPV6_FLOWLABEL: u32 = 24;
pub const FIELD_IPV6_LENGTH: u32 = 25;
pub const FIELD_IPV6_NEXTHDR: u32 = 26;
pub const FIELD_IPV6_HOPLIMIT: u32 = 27;
pub const FIELD_IPV6_SRCADDR: u32 = 28;
pub const FIELD_IPV6_DSTADDR: u32 = 29;
pub const FIELD_ICMP_TYPE: u32 = 30;
pub const FIELD_ICMP_CODE: u32 = 31;
pub const FIELD_ICMP_CHECKSUM: u32 = 32;
pub const FIELD_ICMP_BODY: u32 = 33;
pub const FIELD_ICMPV6_TYPE: u32 = 34;
pub const FIELD_ICMPV6_CODE: u32 = 35;
pub const FIELD_ICMPV6_CHECKSUM: u32 = 36;
pub const FIELD_ICMPV6_BODY: u32 = 37;
pub const FIELD_TCP_SRCPORT: u32 = 38;
pub const FIELD_TCP_DSTPORT: u32 = 39;
pub const FIELD_TCP_SEQNUM: u32 = 40;
pub const FIELD_TCP_ACKNUM: u32 = 41;
pub const FIELD_TCP_HDRLENGTH: u32 = 42;
pub const FIELD_TCP_URG: u32 = 43;
pub const FIELD_TCP_ACK: u32 = 44;
pub const FIELD_TCP_PSH: u32 = 45;
pub const FIELD_TCP_RST: u32 = 46;
pub const FIELD_TCP_SYN: u32 = 47;
pub const FIELD_TCP_FIN: u32 = 48;
pub const FIELD_TCP_WINDOW: u32 = 49;
pub const FIELD_TCP_CHECKSUM: u32 = 50;
pub const FIELD_TCP_URGPTR: u32 = 51;
pub const FIELD_TCP_PAYLOADLENGTH: u32 = 52;
pub const FIELD_UDP_SRCPORT: u32 = 53;
pub const FIELD_UDP_DSTPORT: u32 = 54;
pub const FIELD_UDP_LENGTH: u32 = 55;
pub const FIELD_UDP_CHECKSUM: u32 = 56;
pub const FIELD_UDP_PAYLOADLENGTH: u32 = 57;
pub const FIELD_LOOPBACK: u32 = 58;
pub const FIELD_IMPOSTOR: u32 = 59;
pub const FIELD_PROCESSID: u32 = 60;
pub const FIELD_LOCALADDR: u32 = 61;
pub const FIELD_REMOTEADDR: u32 = 62;
pub const FIELD_LOCALPORT: u32 = 63;
pub const FIELD_REMOTEPORT: u32 = 64;
pub const FIELD_PROTOCOL: u32 = 65;
pub const FIELD_ENDPOINTID: u32 = 66;
pub const FIELD_PARENTENDPOINTID: u32 = 67;
pub const FIELD_LAYER: u32 = 68;
pub const FIELD_PRIORITY: u32 = 69;
pub const FIELD_EVENT: u32 = 70;
pub const FIELD_PACKET: u32 = 71;
pub const FIELD_PACKET16: u32 = 72;
pub const FIELD_PACKET32: u32 = 73;
pub const FIELD_TCP_PAYLOAD: u32 = 74;
pub const FIELD_TCP_PAYLOAD16: u32 = 75;
pub const FIELD_TCP_PAYLOAD32: u32 = 76;
pub const FIELD_UDP_PAYLOAD: u32 = 77;
pub const FIELD_UDP_PAYLOAD16: u32 = 78;
pub const FIELD_UDP_PAYLOAD32: u32 = 79;
pub const FIELD_LENGTH: u32 = 80;
pub const FIELD_TIMESTAMP: u32 = 81;
pub const FIELD_RANDOM8: u32 = 82;
pub const FIELD_RANDOM16: u32 = 83;
pub const FIELD_RANDOM32: u32 = 84;
pub const FIELD_FRAGMENT: u32 = 85;
pub const FIELD_MAX: u32 = FIELD_FRAGMENT;

// ---- Test operators (WINDIVERT_FILTER_TEST_*) -----------------------------
pub const TEST_EQ: u32 = 0;
pub const TEST_NEQ: u32 = 1;
pub const TEST_LT: u32 = 2;
pub const TEST_LEQ: u32 = 3;
pub const TEST_GT: u32 = 4;
pub const TEST_GEQ: u32 = 5;
pub const TEST_MAX: u32 = TEST_GEQ;

// ---- Misc -----------------------------------------------------------------
pub const FILTER_MAXLEN: usize = 256;
pub const RESULT_ACCEPT: u16 = 0x7FFE;
pub const RESULT_REJECT: u16 = 0x7FFF;

// ---- Layer flag bits (for the validation table) ---------------------------
const FLAG_NETWORK: u8 = 1 << 0;
const FLAG_NETWORK_FORWARD: u8 = 1 << 1;
const FLAG_FLOW: u8 = 1 << 2;
const FLAG_SOCKET: u8 = 1 << 3;
const FLAG_REFLECT: u8 = 1 << 4;

const LNMFSR: u8 = FLAG_NETWORK | FLAG_NETWORK_FORWARD | FLAG_FLOW | FLAG_SOCKET | FLAG_REFLECT;
const LNMFS_: u8 = FLAG_NETWORK | FLAG_NETWORK_FORWARD | FLAG_FLOW | FLAG_SOCKET;
const LN_FS_: u8 = FLAG_NETWORK | FLAG_FLOW | FLAG_SOCKET;
const LNM___: u8 = FLAG_NETWORK | FLAG_NETWORK_FORWARD;
const L__FSR: u8 = FLAG_FLOW | FLAG_SOCKET | FLAG_REFLECT;
const L__FS_: u8 = FLAG_FLOW | FLAG_SOCKET;
const L____R: u8 = FLAG_REFLECT;

/// The field-vs-layer permission table, indexed by field id (0..=85). Mirrors
/// the `flags[]` array in `WinDivertValidateField`.
static FIELD_LAYER_FLAGS: [u8; 86] = [
    LNMFSR, // ZERO
    LN_FS_, // INBOUND
    LN_FS_, // OUTBOUND
    LNM___, // IFIDX
    LNM___, // SUBIFIDX
    LNMFS_, // IP
    LNMFS_, // IPV6
    LNMFS_, // ICMP
    LNMFS_, // TCP
    LNMFS_, // UDP
    LNMFS_, // ICMPV6
    LNM___, // IP_HDRLENGTH
    LNM___, // IP_TOS
    LNM___, // IP_LENGTH
    LNM___, // IP_ID
    LNM___, // IP_DF
    LNM___, // IP_MF
    LNM___, // IP_FRAGOFF
    LNM___, // IP_TTL
    LNM___, // IP_PROTOCOL
    LNM___, // IP_CHECKSUM
    LNM___, // IP_SRCADDR
    LNM___, // IP_DSTADDR
    LNM___, // IPV6_TRAFFICCLASS
    LNM___, // IPV6_FLOWLABEL
    LNM___, // IPV6_LENGTH
    LNM___, // IPV6_NEXTHDR
    LNM___, // IPV6_HOPLIMIT
    LNM___, // IPV6_SRCADDR
    LNM___, // IPV6_DSTADDR
    LNM___, // ICMP_TYPE
    LNM___, // ICMP_CODE
    LNM___, // ICMP_CHECKSUM
    LNM___, // ICMP_BODY
    LNM___, // ICMPV6_TYPE
    LNM___, // ICMPV6_CODE
    LNM___, // ICMPV6_CHECKSUM
    LNM___, // ICMPV6_BODY
    LNM___, // TCP_SRCPORT
    LNM___, // TCP_DSTPORT
    LNM___, // TCP_SEQNUM
    LNM___, // TCP_ACKNUM
    LNM___, // TCP_HDRLENGTH
    LNM___, // TCP_URG
    LNM___, // TCP_ACK
    LNM___, // TCP_PSH
    LNM___, // TCP_RST
    LNM___, // TCP_SYN
    LNM___, // TCP_FIN
    LNM___, // TCP_WINDOW
    LNM___, // TCP_CHECKSUM
    LNM___, // TCP_URGPTR
    LNM___, // TCP_PAYLOADLENGTH
    LNM___, // UDP_SRCPORT
    LNM___, // UDP_DSTPORT
    LNM___, // UDP_LENGTH
    LNM___, // UDP_CHECKSUM
    LNM___, // UDP_PAYLOADLENGTH
    LN_FS_, // LOOPBACK
    LNM___, // IMPOSTOR
    L__FSR, // PROCESSID
    LN_FS_, // LOCALADDR
    LN_FS_, // REMOTEADDR
    LN_FS_, // LOCALPORT
    LN_FS_, // REMOTEPORT
    LN_FS_, // PROTOCOL
    L__FS_, // ENDPOINTID
    L__FS_, // PARENTENDPOINTID
    L____R, // LAYER
    L____R, // PRIORITY
    LNMFSR, // EVENT
    LNM___, // PACKET
    LNM___, // PACKET16
    LNM___, // PACKET32
    LNM___, // TCP_PAYLOAD
    LNM___, // TCP_PAYLOAD16
    LNM___, // TCP_PAYLOAD32
    LNM___, // UDP_PAYLOAD
    LNM___, // UDP_PAYLOAD16
    LNM___, // UDP_PAYLOAD32
    LNM___, // LENGTH
    LNMFSR, // TIMESTAMP
    LNM___, // RANDOM8
    LNM___, // RANDOM16
    LNM___, // RANDOM32
    LNM___, // FRAGMENT
];

/// Port of `WinDivertValidateField`.
#[inline]
pub fn validate_field(layer: u32, field: u32) -> bool {
    if field > FIELD_MAX {
        return false;
    }
    (FIELD_LAYER_FLAGS[field as usize] & (1u8 << layer)) != 0
}

/// The compiled filter instruction (`WINDIVERT_FILTER`), 24 bytes, matching the
/// driver's expected layout. The two bit-field words are stored as raw `u32`s
/// with accessors so the in-memory representation is unambiguous.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Filter {
    /// `field:11 | test:5 | success:16`
    pub word0: u32,
    /// `failure:16 | neg:1 | reserved:15`
    pub word1: u32,
    pub arg: [u32; 4],
}

impl Filter {
    #[inline]
    pub fn new(field: u32, test: u32, success: u16, failure: u16, neg: bool, arg: [u32; 4]) -> Self {
        let word0 = (field & 0x7FF) | ((test & 0x1F) << 11) | ((success as u32) << 16);
        let word1 = (failure as u32) | (if neg { 1u32 << 16 } else { 0 });
        Filter { word0, word1, arg }
    }
    #[inline]
    pub fn field(&self) -> u32 {
        self.word0 & 0x7FF
    }
    #[inline]
    pub fn test(&self) -> u32 {
        (self.word0 >> 11) & 0x1F
    }
    #[inline]
    pub fn success(&self) -> u16 {
        (self.word0 >> 16) as u16
    }
    #[inline]
    pub fn failure(&self) -> u16 {
        (self.word1 & 0xFFFF) as u16
    }
    #[inline]
    pub fn neg(&self) -> bool {
        (self.word1 >> 16) & 1 != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::size_of;

    #[test]
    fn filter_is_24_bytes() {
        assert_eq!(size_of::<Filter>(), 24);
    }

    #[test]
    fn filter_bitfields_roundtrip() {
        let f = Filter::new(FIELD_IP_TTL, TEST_GEQ, RESULT_ACCEPT, 3, true, [42, 0, 0, 0]);
        assert_eq!(f.field(), FIELD_IP_TTL);
        assert_eq!(f.test(), TEST_GEQ);
        assert_eq!(f.success(), RESULT_ACCEPT);
        assert_eq!(f.failure(), 3);
        assert!(f.neg());
        assert_eq!(f.arg[0], 42);
    }

    #[test]
    fn validate_examples() {
        // ip.SrcAddr only at network layers.
        assert!(validate_field(0, FIELD_IP_SRCADDR)); // NETWORK
        assert!(!validate_field(2, FIELD_IP_SRCADDR)); // FLOW
        // priority only at reflect.
        assert!(validate_field(4, FIELD_PRIORITY));
        assert!(!validate_field(0, FIELD_PRIORITY));
        // zero everywhere.
        for l in 0..=4 {
            assert!(validate_field(l, FIELD_ZERO));
        }
        // out of range.
        assert!(!validate_field(0, 999));
    }
}
