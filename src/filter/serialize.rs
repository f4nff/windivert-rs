//! Serialization of compiled filter programs to/from the textual `@WinDiv_...`
//! object format, ported from `WinDivertSerialize*` / `WinDivertDeserialize*`.
//!
//! This is the precompiled representation accepted by `WinDivertHelperCompileFilter`
//! (object output) and by the `@`-prefixed fast path of the compiler.

use crate::filter::device::*;

const DIGITS: &[u8; 64] =
    b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz+=";

fn encode_digit(dig: u8, fin: bool) -> char {
    DIGITS[((dig & 0x1F) as usize) + if fin { 32 } else { 0 }] as char
}

/// `WinDivertSerializeNumber`: variable-length base-32, high digit first, the
/// final digit flagged via the upper alphabet half.
fn serialize_number(out: &mut String, val: u32) {
    let mut mask: u32 = 0xC0000000;
    let mut dig: u32 = 6;
    while (mask & val) == 0 && dig != 0 {
        mask = if dig == 6 { 0x3E000000 } else { mask >> 5 };
        dig -= 1;
    }
    loop {
        let fin = dig == 0;
        let digit = ((mask & val) >> (5 * dig)) as u8;
        out.push(encode_digit(digit, fin));
        if fin {
            break;
        }
        mask = if dig == 6 { 0x3E000000 } else { mask >> 5 };
        dig -= 1;
    }
}

fn serialize_label(out: &mut String, label: u16) {
    match label {
        RESULT_ACCEPT => out.push('A'),
        RESULT_REJECT => out.push('X'),
        _ => {
            out.push('L');
            serialize_number(out, label as u32);
        }
    }
}

fn serialize_test(out: &mut String, f: &Filter) {
    out.push('_');
    serialize_number(out, f.field());
    serialize_number(out, f.test());
    serialize_number(out, f.neg() as u32);
    serialize_number(out, f.arg[0]);
    match f.field() {
        FIELD_IPV6_SRCADDR | FIELD_IPV6_DSTADDR | FIELD_LOCALADDR | FIELD_REMOTEADDR => {
            for i in 1..4 {
                serialize_number(out, f.arg[i]);
            }
        }
        FIELD_ENDPOINTID | FIELD_PARENTENDPOINTID | FIELD_TIMESTAMP => {
            serialize_number(out, f.arg[1]);
        }
        FIELD_PACKET | FIELD_PACKET16 | FIELD_PACKET32 | FIELD_TCP_PAYLOAD
        | FIELD_TCP_PAYLOAD16 | FIELD_TCP_PAYLOAD32 | FIELD_UDP_PAYLOAD
        | FIELD_UDP_PAYLOAD16 | FIELD_UDP_PAYLOAD32 => {
            let idx = (f.arg[1] as i32).wrapping_add(u16::MAX as i32);
            serialize_number(out, idx as u32);
        }
        _ => {}
    }
    serialize_label(out, f.success());
    serialize_label(out, f.failure());
}

/// `WinDivertSerializeFilter`: produce the full `@WinDiv_...` string for a
/// compiled program.
pub fn serialize_filter(filter: &[Filter]) -> String {
    let mut out = String::new();
    out.push_str("@WinDiv_");
    serialize_number(&mut out, 0); // version
    serialize_number(&mut out, filter.len() as u32); // length
    for f in filter {
        serialize_test(&mut out, f);
    }
    out
}

// ---- Deserialization ------------------------------------------------------

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn get(&mut self) -> Option<u8> {
        let c = self.data.get(self.pos).copied();
        if c.is_some() {
            self.pos += 1;
        }
        c
    }
}

fn decode_digit(c: u8) -> Option<(u8, bool)> {
    match c {
        b'0'..=b'9' => Some((c - b'0', false)),
        b'A'..=b'V' => Some((c - b'A' + 10, false)),
        b'W'..=b'Z' => Some((c - b'W', true)),
        b'a'..=b'z' => Some((c - b'a' + 4, true)),
        b'+' => Some((30, true)),
        b'=' => Some((31, true)),
        _ => None,
    }
}

fn deserialize_number(cur: &mut Cursor, max_len: u32) -> Option<u32> {
    let mut val: u32 = 0;
    for _ in 0..max_len {
        if (val & 0xF8000000) != 0 {
            return None; // overflow
        }
        val <<= 5;
        let c = cur.get()?;
        let (digit, fin) = decode_digit(c)?;
        val += digit as u32;
        if fin {
            return Some(val);
        }
    }
    None
}

fn deserialize_label(cur: &mut Cursor) -> Option<u16> {
    match cur.get()? {
        b'A' => Some(RESULT_ACCEPT),
        b'X' => Some(RESULT_REJECT),
        b'L' => {
            let v = deserialize_number(cur, 2)?;
            if v > FILTER_MAXLEN as u32 {
                return None;
            }
            Some(v as u16)
        }
        _ => None,
    }
}

fn deserialize_test(cur: &mut Cursor) -> Option<Filter> {
    if cur.get()? != b'_' {
        return None;
    }
    let field = deserialize_number(cur, 2)?;
    if field > FIELD_MAX {
        return None;
    }
    let test = deserialize_number(cur, 2)?;
    if test > TEST_MAX {
        return None;
    }
    let neg = deserialize_number(cur, 1)?;
    if neg > 1 {
        return None;
    }
    let mut arg = [0u32; 4];
    arg[0] = deserialize_number(cur, 7)?;
    match field {
        FIELD_IPV6_SRCADDR | FIELD_IPV6_DSTADDR | FIELD_LOCALADDR | FIELD_REMOTEADDR => {
            for i in 1..4 {
                arg[i] = deserialize_number(cur, 7)?;
            }
        }
        FIELD_ENDPOINTID | FIELD_PARENTENDPOINTID | FIELD_TIMESTAMP => {
            arg[1] = deserialize_number(cur, 7)?;
        }
        FIELD_IP_SRCADDR | FIELD_IP_DSTADDR => {
            arg[1] = 0x0000FFFF;
        }
        FIELD_PACKET | FIELD_PACKET16 | FIELD_PACKET32 | FIELD_TCP_PAYLOAD
        | FIELD_TCP_PAYLOAD16 | FIELD_TCP_PAYLOAD32 | FIELD_UDP_PAYLOAD
        | FIELD_UDP_PAYLOAD16 | FIELD_UDP_PAYLOAD32 => {
            let v = deserialize_number(cur, 7)?;
            arg[1] = (v as i32).wrapping_sub(u16::MAX as i32) as u32;
        }
        _ => {}
    }
    let success = deserialize_label(cur)?;
    let failure = deserialize_label(cur)?;
    Some(Filter::new(field, test, success, failure, neg != 0, arg))
}

fn deserialize_header(cur: &mut Cursor) -> Option<usize> {
    for &m in b"@WinDiv_" {
        if cur.get()? != m {
            return None;
        }
    }
    let version = deserialize_number(cur, 4)?;
    if version != 0 {
        return None;
    }
    let length = deserialize_number(cur, 2)?;
    if length == 0 || length > FILTER_MAXLEN as u32 {
        return None;
    }
    Some(length as usize)
}

/// `WinDivertDeserializeFilter`: parse an `@WinDiv_...` object string back into
/// a `WINDIVERT_FILTER[]` program, validating jump targets. Returns `None` on
/// any malformed input.
pub fn deserialize_filter(s: &str) -> Option<Vec<Filter>> {
    let mut cur = Cursor { data: s.as_bytes(), pos: 0 };
    let length = deserialize_header(&mut cur)?;
    let mut out = Vec::with_capacity(length);
    for i in 0..length {
        let f = deserialize_test(&mut cur)?;
        match f.success() {
            RESULT_ACCEPT | RESULT_REJECT => {}
            s => {
                if (s as usize) <= i || (s as usize) >= length {
                    return None;
                }
            }
        }
        match f.failure() {
            RESULT_ACCEPT | RESULT_REJECT => {}
            fl => {
                if (fl as usize) <= i || (fl as usize) >= length {
                    return None;
                }
            }
        }
        out.push(f);
    }
    // Trailing NUL is optional in our representation (the C writes one).
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filter::compile::compile_to_filters;

    #[test]
    fn round_trip_simple() {
        for src in ["true", "tcp", "tcp and udp", "tcp.DstPort == 80", "ip.SrcAddr == 1.2.3.4"] {
            let prog = compile_to_filters(src, 0).unwrap();
            let s = serialize_filter(&prog);
            assert!(s.starts_with("@WinDiv_"));
            let back = deserialize_filter(&s).unwrap();
            assert_eq!(prog.len(), back.len(), "len mismatch for {src}");
            for (a, b) in prog.iter().zip(back.iter()) {
                assert_eq!(a.word0, b.word0, "word0 mismatch for {src}");
                assert_eq!(a.word1, b.word1, "word1 mismatch for {src}");
                assert_eq!(a.arg, b.arg, "arg mismatch for {src}");
            }
        }
    }

    #[test]
    fn round_trip_payload_index() {
        let prog = compile_to_filters("tcp.Payload[4] == 0xAA", 0).unwrap();
        let s = serialize_filter(&prog);
        let back = deserialize_filter(&s).unwrap();
        assert_eq!(prog[0].arg, back[0].arg);
        assert_eq!(prog[0].field(), back[0].field());
    }

    #[test]
    fn rejects_garbage() {
        assert!(deserialize_filter("not a filter").is_none());
        assert!(deserialize_filter("@WinDiv_").is_none());
    }
}
