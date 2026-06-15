//! Low-level, bounds-checked readers used to decode packet fields by byte
//! offset. Using offsets (rather than casting the buffer to a `#[repr(C)]`
//! struct reference) keeps every read sound even when a header is unaligned,
//! while exactly reproducing the numeric results of the C code.
//!
//! Convention:
//! * `*_be` readers return the *host* value of a network-order field — i.e. the
//!   result the C code obtains via `ntohs`/`ntohl` applied to a raw field read.
//! * `*_le` readers reproduce a raw native-endian field read on a little-endian
//!   host, used for the handful of in-memory bit-field words.

#[inline]
pub fn rd_u8(buf: &[u8], off: usize) -> u8 {
    buf[off]
}

#[inline]
pub fn rd_u16_be(buf: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([buf[off], buf[off + 1]])
}

#[inline]
pub fn rd_u32_be(buf: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
pub fn rd_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

/// Real IPv4 fragment offset (in 8-byte units), matching
/// `ntohs(WINDIVERT_IPHDR_GET_FRAGOFF(ip))`.
#[inline]
pub fn ipv4_frag_off(buf: &[u8], ip_off: usize) -> u16 {
    let fo0 = rd_u16_le(buf, ip_off + 6);
    (fo0 & 0xFF1F).swap_bytes()
}

#[inline]
pub fn ipv4_mf(buf: &[u8], ip_off: usize) -> bool {
    (rd_u16_le(buf, ip_off + 6) & 0x0020) != 0
}

/// Real IPv6 fragment offset, matching
/// `ntohs(WINDIVERT_IPV6FRAGHDR_GET_FRAGOFF(frag))`.
#[inline]
pub fn ipv6_frag_off(buf: &[u8], frag_off: usize) -> u16 {
    let fo0 = rd_u16_le(buf, frag_off + 2);
    (fo0 & 0xF8FF).swap_bytes()
}

#[inline]
pub fn ipv6_frag_mf(buf: &[u8], frag_off: usize) -> bool {
    (rd_u16_le(buf, frag_off + 2) & 0x0100) != 0
}
