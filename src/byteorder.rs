//! Network/host byte-order conversion helpers.
//!
//! WinDivert always converts to/from *big-endian* (network order) regardless of
//! host endianness. We therefore implement these against the big-endian
//! representation explicitly rather than relying on the host being
//! little-endian (which is what the original C `BYTESWAP*` macros effectively
//! assumed for the exported helpers).

#[inline]
pub fn ntohs(x: u16) -> u16 {
    u16::from_be(x)
}
#[inline]
pub fn htons(x: u16) -> u16 {
    x.to_be()
}
#[inline]
pub fn ntohl(x: u32) -> u32 {
    u32::from_be(x)
}
#[inline]
pub fn htonl(x: u32) -> u32 {
    x.to_be()
}
#[inline]
pub fn ntohll(x: u64) -> u64 {
    u64::from_be(x)
}
#[inline]
pub fn htonll(x: u64) -> u64 {
    x.to_be()
}

/// Reverse a 128-bit IPv6 address represented as four 32-bit words.
///
/// Mirrors `WinDivertByteSwap128`: word order is reversed *and* each word is
/// byte-swapped, which converts between the in-memory layout and network order.
#[inline]
pub fn byteswap128(input: &[u32; 4]) -> [u32; 4] {
    [
        (input[3] as u32).swap_bytes(),
        (input[2] as u32).swap_bytes(),
        (input[1] as u32).swap_bytes(),
        (input[0] as u32).swap_bytes(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        assert_eq!(ntohs(htons(0x1234)), 0x1234);
        assert_eq!(ntohl(htonl(0xDEAD_BEEF)), 0xDEAD_BEEF);
        assert_eq!(ntohll(htonll(0x0123_4567_89AB_CDEF)), 0x0123_4567_89AB_CDEF);
    }

    #[test]
    fn swap128_is_involution() {
        let a = [0x0001_0203u32, 0x0405_0607, 0x0809_0A0B, 0x0C0D_0E0F];
        assert_eq!(byteswap128(&byteswap128(&a)), a);
    }
}
