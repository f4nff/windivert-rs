//! `WINDIVERT_ADDRESS` and the per-layer data payloads.
//!
//! Layout is byte-for-byte identical to `windivert.h`. The upstream library
//! enforces this with compile-time assertions inside `WinDivertOpen`
//! (`sizeof(WINDIVERT_ADDRESS) == 80`, `offsetof(...Flow.Protocol) == 56`,
//! etc.); the unit tests at the bottom of this module reproduce those checks.

use crate::types::Layer;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DataNetwork {
    pub if_idx: u32,
    pub sub_if_idx: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DataFlow {
    pub endpoint_id: u64,
    pub parent_endpoint_id: u64,
    pub process_id: u32,
    pub local_addr: [u32; 4],
    pub remote_addr: [u32; 4],
    pub local_port: u16,
    pub remote_port: u16,
    pub protocol: u8,
}

pub type DataSocket = DataFlow;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DataReflect {
    pub timestamp: i64,
    pub process_id: u32,
    pub layer: u32, // WINDIVERT_LAYER
    pub flags: u64,
    pub priority: i16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union AddressData {
    pub network: DataNetwork,
    pub flow: DataFlow,
    pub socket: DataSocket,
    pub reflect: DataReflect,
    pub reserved3: [u8; 64],
}

/// `WINDIVERT_ADDRESS`.
///
/// The packed bit-field word from the C definition (Layer/Event/flags/Reserved1)
/// is represented as a single `u32` plus accessor methods that match the
/// little-endian (MSVC) bit ordering exactly.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Address {
    pub timestamp: i64,
    bits: u32,
    pub reserved2: u32,
    pub data: AddressData,
}

// Bit positions inside `bits`, matching the C bit-field declaration order.
const SHIFT_LAYER: u32 = 0; // 8 bits
const SHIFT_EVENT: u32 = 8; // 8 bits
const BIT_SNIFFED: u32 = 16;
const BIT_OUTBOUND: u32 = 17;
const BIT_LOOPBACK: u32 = 18;
const BIT_IMPOSTOR: u32 = 19;
const BIT_IPV6: u32 = 20;
const BIT_IP_CHECKSUM: u32 = 21;
const BIT_TCP_CHECKSUM: u32 = 22;
const BIT_UDP_CHECKSUM: u32 = 23;

#[inline]
fn get_bit(w: u32, b: u32) -> bool {
    (w >> b) & 1 != 0
}
#[inline]
fn set_bit(w: &mut u32, b: u32, v: bool) {
    if v {
        *w |= 1 << b;
    } else {
        *w &= !(1 << b);
    }
}

impl Address {
    pub fn zeroed() -> Address {
        // Safety: all-zero is a valid bit pattern for every member.
        unsafe { core::mem::zeroed() }
    }

    #[inline]
    pub fn layer(&self) -> u8 {
        ((self.bits >> SHIFT_LAYER) & 0xFF) as u8
    }
    #[inline]
    pub fn set_layer(&mut self, v: u8) {
        self.bits = (self.bits & !(0xFF << SHIFT_LAYER)) | ((v as u32) << SHIFT_LAYER);
    }
    #[inline]
    pub fn event(&self) -> u8 {
        ((self.bits >> SHIFT_EVENT) & 0xFF) as u8
    }
    #[inline]
    pub fn set_event(&mut self, v: u8) {
        self.bits = (self.bits & !(0xFF << SHIFT_EVENT)) | ((v as u32) << SHIFT_EVENT);
    }

    #[inline]
    pub fn sniffed(&self) -> bool {
        get_bit(self.bits, BIT_SNIFFED)
    }
    #[inline]
    pub fn set_sniffed(&mut self, v: bool) {
        set_bit(&mut self.bits, BIT_SNIFFED, v);
    }
    #[inline]
    pub fn outbound(&self) -> bool {
        get_bit(self.bits, BIT_OUTBOUND)
    }
    #[inline]
    pub fn set_outbound(&mut self, v: bool) {
        set_bit(&mut self.bits, BIT_OUTBOUND, v);
    }
    #[inline]
    pub fn loopback(&self) -> bool {
        get_bit(self.bits, BIT_LOOPBACK)
    }
    #[inline]
    pub fn set_loopback(&mut self, v: bool) {
        set_bit(&mut self.bits, BIT_LOOPBACK, v);
    }
    #[inline]
    pub fn impostor(&self) -> bool {
        get_bit(self.bits, BIT_IMPOSTOR)
    }
    #[inline]
    pub fn set_impostor(&mut self, v: bool) {
        set_bit(&mut self.bits, BIT_IMPOSTOR, v);
    }
    #[inline]
    pub fn ipv6(&self) -> bool {
        get_bit(self.bits, BIT_IPV6)
    }
    #[inline]
    pub fn set_ipv6(&mut self, v: bool) {
        set_bit(&mut self.bits, BIT_IPV6, v);
    }
    #[inline]
    pub fn ip_checksum(&self) -> bool {
        get_bit(self.bits, BIT_IP_CHECKSUM)
    }
    #[inline]
    pub fn set_ip_checksum(&mut self, v: bool) {
        set_bit(&mut self.bits, BIT_IP_CHECKSUM, v);
    }
    #[inline]
    pub fn tcp_checksum(&self) -> bool {
        get_bit(self.bits, BIT_TCP_CHECKSUM)
    }
    #[inline]
    pub fn set_tcp_checksum(&mut self, v: bool) {
        set_bit(&mut self.bits, BIT_TCP_CHECKSUM, v);
    }
    #[inline]
    pub fn udp_checksum(&self) -> bool {
        get_bit(self.bits, BIT_UDP_CHECKSUM)
    }
    #[inline]
    pub fn set_udp_checksum(&mut self, v: bool) {
        set_bit(&mut self.bits, BIT_UDP_CHECKSUM, v);
    }

    #[inline]
    pub fn layer_enum(&self) -> Option<Layer> {
        Layer::from_u32(self.layer() as u32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, size_of};

    // Field offset of an owned, aligned value (avoids the 1.77+ `offset_of!`).
    fn off<T, U>(base: &T, field: *const U) -> usize {
        field as usize - (base as *const T as usize)
    }

    #[test]
    fn layout_matches_c() {
        assert_eq!(size_of::<Address>(), 80);
        assert_eq!(align_of::<Address>(), 8);
        assert_eq!(size_of::<DataNetwork>(), 8);
        assert_eq!(size_of::<AddressData>(), 64);

        let f = DataFlow {
            endpoint_id: 0,
            parent_endpoint_id: 0,
            process_id: 0,
            local_addr: [0; 4],
            remote_addr: [0; 4],
            local_port: 0,
            remote_port: 0,
            protocol: 0,
        };
        // offsetof(WINDIVERT_DATA_FLOW, Protocol) == 56
        assert_eq!(off(&f, &f.protocol), 56);

        let r = DataReflect {
            timestamp: 0,
            process_id: 0,
            layer: 0,
            flags: 0,
            priority: 0,
        };
        // offsetof(WINDIVERT_DATA_REFLECT, Priority) == 24
        assert_eq!(off(&r, &r.priority), 24);

        // The union (Reserved3) starts at offset 16 within the address.
        let a = Address::zeroed();
        assert_eq!(off(&a, &a.data), 16);
    }

    #[test]
    fn bitfields_roundtrip() {
        let mut a = Address::zeroed();
        a.set_layer(3);
        a.set_event(7);
        a.set_outbound(true);
        a.set_ipv6(true);
        a.set_tcp_checksum(true);
        assert_eq!(a.layer(), 3);
        assert_eq!(a.event(), 7);
        assert!(a.outbound());
        assert!(!a.sniffed());
        assert!(a.ipv6());
        assert!(a.tcp_checksum());
        assert!(!a.udp_checksum());
        // Verify exact packed value: layer 3 | event 7<<8 | outbound bit17 |
        // ipv6 bit20 | tcp bit22
        let expect = 3u32 | (7 << 8) | (1 << 17) | (1 << 20) | (1 << 22);
        assert_eq!(a.bits, expect);
    }
}
