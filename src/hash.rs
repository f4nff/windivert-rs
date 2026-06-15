//! Packet hashing — a faithful port of `windivert_hash.c`.
//!
//! This is a specialised, seeded variant of 64-bit xxHash (single fixed
//! 32-byte round, seeded with header bytes). Header words are read in
//! little-endian order, reproducing the behaviour of the original C code on the
//! little-endian x86/x64 targets WinDivert runs on. All arithmetic is wrapping.

use crate::packet::HeaderOffsets;

const PRIME64_1: u64 = 11400714785074694791;
const PRIME64_2: u64 = 14029467366897019727;
const PRIME64_3: u64 = 1609587929392839161;
const PRIME64_4: u64 = 9650029242287828579;

// SHA-256 IV, used as fixed per-lane padding.
const PADDING64: [u64; 9] = [
    0x428A2F9871374491,
    0xB5C0FBCFE9B5DBA5,
    0x3956C25B59F111F1,
    0x923F82A4AB1C5ED5,
    0xD807AA9812835B01,
    0x243185BE550C7DC3,
    0x72BE5D7480DEB1FE,
    0x9BDC06A7C19BF174,
    0xE49B69C1EFBE4786,
];

#[inline]
fn rotl64(x: u64, r: u32) -> u64 {
    x.rotate_left(r)
}

#[inline]
fn round(acc: u64, input: u64) -> u64 {
    let mut acc = acc.wrapping_add(input.wrapping_mul(PRIME64_2));
    acc = rotl64(acc, 31);
    acc.wrapping_mul(PRIME64_1)
}

#[inline]
fn merge_round(acc: u64, val: u64) -> u64 {
    let val = round(0, val);
    let acc = acc ^ val;
    acc.wrapping_mul(PRIME64_1).wrapping_add(PRIME64_4)
}

#[inline]
fn avalanche(mut h: u64) -> u64 {
    h ^= h >> 33;
    h = h.wrapping_mul(PRIME64_2);
    h ^= h >> 29;
    h = h.wrapping_mul(PRIME64_3);
    h ^= h >> 32;
    h
}

#[inline]
fn rd_u64(p: &[u8], off: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&p[off..off + 8]);
    u64::from_le_bytes(b)
}

#[inline]
fn rd_u32(p: &[u8], off: usize) -> u32 {
    let mut b = [0u8; 4];
    b.copy_from_slice(&p[off..off + 4]);
    u32::from_le_bytes(b)
}

/// Compute the WinDivert packet hash.
///
/// `packet` is the raw packet bytes; `h` carries the byte offsets of any parsed
/// headers (as produced by [`crate::packet::parse`]). Returns 0 when the packet
/// has neither an IPv4 nor IPv6 header, matching the C contract.
pub fn hash_packet(seed: u64, packet: &[u8], h: &HeaderOffsets) -> u64 {
    let mut v = [0u64; 4];
    let v1;
    let mut v2;
    let v3;
    let v4;
    let mut i: usize;

    v1 = seed ^ PADDING64[0];

    if let Some(ip) = h.ip {
        v2 = rd_u64(packet, ip) ^ PADDING64[1];
        v3 = rd_u64(packet, ip + 8) ^ PADDING64[2];
        v4 = (rd_u32(packet, ip + 16) as u64) ^ PADDING64[3];
        i = 0;
    } else if let Some(ip6) = h.ipv6 {
        v2 = rd_u64(packet, ip6) ^ PADDING64[1];
        v3 = rd_u64(packet, ip6 + 8) ^ PADDING64[2];
        v4 = rd_u64(packet, ip6 + 16) ^ PADDING64[3];
        v[0] = rd_u64(packet, ip6 + 24) ^ PADDING64[4];
        v[1] = rd_u64(packet, ip6 + 32) ^ PADDING64[5];
        i = 2;
    } else {
        return 0;
    }

    if let Some(tcp) = h.tcp {
        v[i] = rd_u64(packet, tcp) ^ PADDING64[i + 4];
        i += 1;
        v[i] = rd_u64(packet, tcp + 8) ^ PADDING64[i + 4];
        i += 1;
        if i <= 3 {
            v[i] = (rd_u32(packet, tcp + 16) as u64) ^ PADDING64[i + 4];
            i += 1;
        } else {
            v2 ^= (rd_u32(packet, tcp + 16) as u64) << 32;
        }
    } else if let Some(udp) = h.udp {
        v[i] = rd_u64(packet, udp) ^ PADDING64[i + 4];
        i += 1;
    } else if let Some(icmp) = h.icmp {
        v[i] = rd_u64(packet, icmp) ^ PADDING64[i + 4];
        i += 1;
    } else if let Some(icmpv6) = h.icmpv6 {
        v[i] = rd_u64(packet, icmpv6) ^ PADDING64[i + 4];
        i += 1;
    }

    while i <= 3 {
        v[i] = seed ^ PADDING64[i + 4];
        i += 1;
    }

    let v1 = round(v[0], v1);
    let v2 = round(v[1], v2);
    let v3 = round(v[2], v3);
    let v4 = round(v[3], v4);

    let mut h64 = rotl64(v1, 1)
        .wrapping_add(rotl64(v2, 7))
        .wrapping_add(rotl64(v3, 12))
        .wrapping_add(rotl64(v4, 18));
    h64 = merge_round(h64, v1);
    h64 = merge_round(h64, v2);
    h64 = merge_round(h64, v3);
    h64 = merge_round(h64, v4);
    h64 = h64.wrapping_add(32);
    avalanche(h64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::parse;

    // A minimal IPv4 + TCP packet.
    fn sample() -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x45; // v4, ihl 5
        p[2] = 0; // length hi
        p[3] = 40; // length lo
        p[8] = 64; // ttl
        p[9] = 6; // TCP
        // src/dst addr
        p[12..16].copy_from_slice(&[192, 168, 0, 1]);
        p[16..20].copy_from_slice(&[192, 168, 0, 2]);
        // TCP header at offset 20
        p[20..22].copy_from_slice(&1234u16.to_be_bytes()); // src port
        p[22..24].copy_from_slice(&80u16.to_be_bytes()); // dst port
        p[32] = 0x50; // data offset 5
        p
    }

    #[test]
    fn deterministic_and_seed_sensitive() {
        let p = sample();
        let info = parse(&p).unwrap();
        let a = hash_packet(0, &p, &info.headers);
        let b = hash_packet(0, &p, &info.headers);
        let c = hash_packet(1, &p, &info.headers);
        assert_eq!(a, b);
        assert_ne!(a, c, "different seeds should (almost always) differ");
    }

    #[test]
    fn no_ip_hashes_to_zero() {
        let empty = HeaderOffsets::default();
        assert_eq!(hash_packet(0, &[], &empty), 0);
    }
}
