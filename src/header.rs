//! Protocol header structures (IPv4/IPv6/ICMP/ICMPv6/TCP/UDP).
//!
//! These are `#[repr(C)]` and byte-for-byte identical to the structures in
//! `windivert.h`. They serve two purposes:
//!
//! 1. They are the pointer types handed back across the FFI boundary by
//!    [`crate::packet`] (`WinDivertHelperParsePacket`), so callers can read
//!    `hdr->Field` exactly as with the C library.
//! 2. The accessor methods reproduce the C `GET_*`/`SET_*` macros.
//!
//! All multi-byte scalar fields hold data in *network byte order* exactly as it
//! appears on the wire (just like the C structs); callers apply `ntoh*` where
//! appropriate. Accessors use unaligned reads/writes so they are sound even
//! when a header sits at an unaligned offset inside a packet buffer.

use core::ptr::{addr_of, addr_of_mut, read_unaligned, write_unaligned};

#[repr(C)]
#[derive(Clone, Copy)]
pub struct IpHdr {
    pub version_ihl: u8, // HdrLength:4 (low nibble), Version:4 (high nibble)
    pub tos: u8,
    pub length: u16,
    pub id: u16,
    pub frag_off0: u16,
    pub ttl: u8,
    pub protocol: u8,
    pub checksum: u16,
    pub src_addr: u32,
    pub dst_addr: u32,
}

impl IpHdr {
    #[inline]
    pub fn version(&self) -> u8 {
        self.version_ihl >> 4
    }
    #[inline]
    pub fn hdr_length(&self) -> u8 {
        self.version_ihl & 0x0F
    }
    #[inline]
    pub fn get_frag_off(&self) -> u16 {
        self.frag_off0 & 0xFF1F
    }
    #[inline]
    pub fn get_mf(&self) -> bool {
        (self.frag_off0 & 0x0020) != 0
    }
    #[inline]
    pub fn get_df(&self) -> bool {
        (self.frag_off0 & 0x0040) != 0
    }
    #[inline]
    pub fn get_reserved(&self) -> bool {
        (self.frag_off0 & 0x0080) != 0
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Ipv6Hdr {
    pub b0: u8, // TrafficClass0:4 (low), Version:4 (high)
    pub b1: u8, // FlowLabel0:4 (low), TrafficClass1:4 (high)
    pub flow_label1: u16,
    pub length: u16,
    pub next_hdr: u8,
    pub hop_limit: u8,
    pub src_addr: [u32; 4],
    pub dst_addr: [u32; 4],
}

impl Ipv6Hdr {
    #[inline]
    pub fn version(&self) -> u8 {
        self.b0 >> 4
    }
    #[inline]
    pub fn get_traffic_class(&self) -> u8 {
        ((self.b0 & 0x0F) << 4) | (self.b1 >> 4)
    }
    /// Matches `WINDIVERT_IPV6HDR_GET_FLOWLABEL` (returns the raw value; callers
    /// apply `ntohl`).
    #[inline]
    pub fn get_flow_label(&self) -> u32 {
        (((self.b1 & 0x0F) as u32) << 16) | (self.flow_label1 as u32)
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct IcmpHdr {
    pub typ: u8,
    pub code: u8,
    pub checksum: u16,
    pub body: u32,
}

pub type Icmpv6Hdr = IcmpHdr;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct TcpHdr {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq_num: u32,
    pub ack_num: u32,
    pub flags0: u16, // Reserved1:4|HdrLength:4|Fin|Syn|Rst|Psh|Ack|Urg|Reserved2:2
    pub window: u16,
    pub checksum: u16,
    pub urg_ptr: u16,
}

impl TcpHdr {
    #[inline]
    pub fn hdr_length(&self) -> u8 {
        ((self.flags0 >> 4) & 0x0F) as u8
    }
    #[inline]
    pub fn fin(&self) -> u8 {
        ((self.flags0 >> 8) & 1) as u8
    }
    #[inline]
    pub fn syn(&self) -> u8 {
        ((self.flags0 >> 9) & 1) as u8
    }
    #[inline]
    pub fn rst(&self) -> u8 {
        ((self.flags0 >> 10) & 1) as u8
    }
    #[inline]
    pub fn psh(&self) -> u8 {
        ((self.flags0 >> 11) & 1) as u8
    }
    #[inline]
    pub fn ack(&self) -> u8 {
        ((self.flags0 >> 12) & 1) as u8
    }
    #[inline]
    pub fn urg(&self) -> u8 {
        ((self.flags0 >> 13) & 1) as u8
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct UdpHdr {
    pub src_port: u16,
    pub dst_port: u16,
    pub length: u16,
    pub checksum: u16,
}

/// IPv6 fragment extension header (`WINDIVERT_IPV6FRAGHDR`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Ipv6FragHdr {
    pub next_hdr: u8,
    pub reserved: u8,
    pub frag_off0: u16,
    pub id: u32,
}

impl Ipv6FragHdr {
    #[inline]
    pub fn get_frag_off(&self) -> u16 {
        self.frag_off0 & 0xF8FF
    }
    #[inline]
    pub fn get_mf(&self) -> bool {
        (self.frag_off0 & 0x0100) != 0
    }
}

/// Unaligned read of a `u16` checksum-style field via a raw field pointer.
#[inline]
pub unsafe fn read_u16(p: *const u16) -> u16 {
    read_unaligned(p)
}
/// Unaligned write of a `u16` field via a raw field pointer.
#[inline]
pub unsafe fn write_u16(p: *mut u16, v: u16) {
    write_unaligned(p, v)
}

// Helpers used by the in-place checksum routine that mutates headers through
// raw pointers (the headers may be unaligned within the packet buffer).
#[inline]
pub unsafe fn ip_checksum_ptr(p: *mut IpHdr) -> *mut u16 {
    addr_of_mut!((*p).checksum)
}
#[inline]
pub unsafe fn ip_hdr_length(p: *const IpHdr) -> u8 {
    read_unaligned(addr_of!((*p).version_ihl)) & 0x0F
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::size_of;

    #[test]
    fn sizes_match_c() {
        assert_eq!(size_of::<IpHdr>(), 20);
        assert_eq!(size_of::<Ipv6Hdr>(), 40);
        assert_eq!(size_of::<IcmpHdr>(), 8);
        assert_eq!(size_of::<TcpHdr>(), 20);
        assert_eq!(size_of::<UdpHdr>(), 8);
        assert_eq!(size_of::<Ipv6FragHdr>(), 8);
    }

    #[test]
    fn ip_bitfields() {
        // version=4, ihl=5  ->  0x45
        let h = IpHdr {
            version_ihl: 0x45,
            tos: 0,
            length: 0,
            id: 0,
            frag_off0: 0,
            ttl: 0,
            protocol: 0,
            checksum: 0,
            src_addr: 0,
            dst_addr: 0,
        };
        assert_eq!(h.version(), 4);
        assert_eq!(h.hdr_length(), 5);
    }

    #[test]
    fn tcp_flags() {
        // wire flags byte (byte13) with SYN+ACK set -> bits 1 and 4 -> 0x12
        // data offset (byte12 high nibble) = 5 -> byte12 = 0x50
        // in-memory little-endian u16 = byte12 | byte13<<8 = 0x50 | 0x1200 = 0x1250
        let h = TcpHdr {
            src_port: 0,
            dst_port: 0,
            seq_num: 0,
            ack_num: 0,
            flags0: 0x1250,
            window: 0,
            checksum: 0,
            urg_ptr: 0,
        };
        assert_eq!(h.hdr_length(), 5);
        assert_eq!(h.syn(), 1);
        assert_eq!(h.ack(), 1);
        assert_eq!(h.fin(), 0);
        assert_eq!(h.rst(), 0);
    }
}
