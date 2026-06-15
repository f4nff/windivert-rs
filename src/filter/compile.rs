//! Filter compiler — tokenizer, recursive-descent parser, test simplifier,
//! expression flattener and emitter, ported faithfully from
//! `windivert_helper.c`.
//!
//! The pipeline matches the C: `tokenize -> parse (EXPR tree) -> SimplifyTest /
//! FlattenExpr -> EmitFilter`, producing a `WINDIVERT_FILTER[]` program that is
//! byte-compatible with what the kernel driver expects. The optional
//! output-minimising optimiser passes (`CoalesceAndOr`/`CoalesceExpr`, used only
//! by the decompiler) are intentionally omitted; they do not affect the
//! correctness of the emitted program.

#![allow(non_camel_case_types)]

use crate::filter::device::*;
use crate::filter::exec::compare128;
use crate::ipaddr::{parse_ipv4, parse_ipv6};
use crate::types::ipproto;

const TOKEN_MAXLEN: usize = 40;
const MTU_MAX: u32 = 40 + 0xFFFF;

// ---- Error codes (WINDIVERT_ERROR_*) --------------------------------------
pub const ERROR_NONE: u32 = 0;
pub const ERROR_NO_MEMORY: u32 = 1;
pub const ERROR_TOO_DEEP: u32 = 2;
pub const ERROR_TOO_LONG: u32 = 3;
pub const ERROR_BAD_TOKEN: u32 = 4;
pub const ERROR_BAD_TOKEN_FOR_LAYER: u32 = 5;
pub const ERROR_UNEXPECTED_TOKEN: u32 = 6;
pub const ERROR_INDEX_OOB: u32 = 7;
pub const ERROR_OUTPUT_TOO_SHORT: u32 = 8;
pub const ERROR_BAD_OBJECT: u32 = 9;
pub const ERROR_ASSERTION_FAILED: u32 = 10;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CompileError {
    pub code: u32,
    pub pos: u32,
}

impl CompileError {
    fn new(code: u32, pos: usize) -> Self {
        CompileError { code, pos: pos as u32 }
    }
}

pub fn error_string(code: u32) -> &'static str {
    match code {
        ERROR_NONE => "No error",
        ERROR_NO_MEMORY => "Out of memory",
        ERROR_TOO_DEEP => "Filter expression too deep",
        ERROR_TOO_LONG => "Filter expression too long",
        ERROR_BAD_TOKEN => "Filter expression contains a bad token",
        ERROR_BAD_TOKEN_FOR_LAYER => "Filter expression contains a bad token for layer",
        ERROR_UNEXPECTED_TOKEN => "Filter expression parse error",
        ERROR_INDEX_OOB => "Filter expression array index is out-of-bounds",
        ERROR_OUTPUT_TOO_SHORT => "Filter object buffer is too short",
        ERROR_BAD_OBJECT => "Filter object is invalid",
        ERROR_ASSERTION_FAILED => "Internal assertion failed",
        _ => "Unknown error",
    }
}

// ---- Token kinds (KIND) ---------------------------------------------------
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    Icmp, IcmpBody, IcmpChecksum, IcmpCode, IcmpType,
    Icmpv6, Icmpv6Body, Icmpv6Checksum, Icmpv6Code, Icmpv6Type,
    Ip, IpChecksum, IpDf, IpDstAddr, IpFragOff, IpHdrLength, IpId, IpLength,
    IpMf, IpProtocol, IpSrcAddr, IpTos, IpTtl,
    Ipv6, Ipv6DstAddr, Ipv6FlowLabel, Ipv6HopLimit, Ipv6Length, Ipv6NextHdr,
    Ipv6SrcAddr, Ipv6TrafficClass,
    Tcp, TcpAck, TcpAckNum, TcpChecksum, TcpDstPort, TcpFin, TcpHdrLength,
    TcpPayload, TcpPayload16, TcpPayload32, TcpPayloadLength, TcpPsh, TcpRst,
    TcpSeqNum, TcpSrcPort, TcpSyn, TcpUrg, TcpUrgPtr, TcpWindow,
    Udp, UdpChecksum, UdpDstPort, UdpLength, UdpPayload, UdpPayload16,
    UdpPayload32, UdpPayloadLength, UdpSrcPort,
    Zero, Event, Random8, Random16, Random32, Packet, Packet16, Packet32,
    Length, Timestamp, True, False, Inbound, Outbound, Fragment, IfIdx,
    SubIfIdx, Loopback, Impostor, ProcessId, LocalAddr, RemoteAddr, LocalPort,
    RemotePort, Protocol, EndpointId, ParentEndpointId, Layer, Priority,
    Flow, Socket, Network, NetworkForward, Reflect,
    EventPacket, EventEstablished, EventDeleted, EventBind, EventConnect,
    EventListen, EventAccept, EventOpen, EventClose,
    MacroTrue, MacroFalse, MacroTcp, MacroUdp, MacroIcmp, MacroIcmpv6,
    Open, Close, SquareOpen, SquareClose, Minus, Bytes,
    Eq, Neq, Lt, Leq, Gt, Geq, Not, And, Or, Colon, Question, Number, End,
}

use Kind::*;

/// Keyword table lookup (case-sensitive), mirroring `token_info[]`.
fn lookup_keyword(s: &str) -> Option<Kind> {
    Some(match s {
        "ACCEPT" => EventAccept,
        "BIND" => EventBind,
        "CLOSE" => EventClose,
        "CONNECT" => EventConnect,
        "DELETED" => EventDeleted,
        "ESTABLISHED" => EventEstablished,
        "FALSE" => MacroFalse,
        "FLOW" => Flow,
        "ICMP" => MacroIcmp,
        "ICMPV6" => MacroIcmpv6,
        "LISTEN" => EventListen,
        "NETWORK" => Network,
        "NETWORK_FORWARD" => NetworkForward,
        "OPEN" => EventOpen,
        "PACKET" => EventPacket,
        "REFLECT" => Reflect,
        "SOCKET" => Socket,
        "TCP" => MacroTcp,
        "TRUE" => MacroTrue,
        "UDP" => MacroUdp,
        "and" => And,
        "endpointId" => EndpointId,
        "event" => Event,
        "false" => False,
        "fragment" => Fragment,
        "icmp" => Icmp,
        "icmp.Body" => IcmpBody,
        "icmp.Checksum" => IcmpChecksum,
        "icmp.Code" => IcmpCode,
        "icmp.Type" => IcmpType,
        "icmpv6" => Icmpv6,
        "icmpv6.Body" => Icmpv6Body,
        "icmpv6.Checksum" => Icmpv6Checksum,
        "icmpv6.Code" => Icmpv6Code,
        "icmpv6.Type" => Icmpv6Type,
        "ifIdx" => IfIdx,
        "impostor" => Impostor,
        "inbound" => Inbound,
        "ip" => Ip,
        "ip.Checksum" => IpChecksum,
        "ip.DF" => IpDf,
        "ip.DstAddr" => IpDstAddr,
        "ip.FragOff" => IpFragOff,
        "ip.HdrLength" => IpHdrLength,
        "ip.Id" => IpId,
        "ip.Length" => IpLength,
        "ip.MF" => IpMf,
        "ip.Protocol" => IpProtocol,
        "ip.SrcAddr" => IpSrcAddr,
        "ip.TOS" => IpTos,
        "ip.TTL" => IpTtl,
        "ipv6" => Ipv6,
        "ipv6.DstAddr" => Ipv6DstAddr,
        "ipv6.FlowLabel" => Ipv6FlowLabel,
        "ipv6.HopLimit" => Ipv6HopLimit,
        "ipv6.Length" => Ipv6Length,
        "ipv6.NextHdr" => Ipv6NextHdr,
        "ipv6.SrcAddr" => Ipv6SrcAddr,
        "ipv6.TrafficClass" => Ipv6TrafficClass,
        "layer" => Layer,
        "length" => Length,
        "localAddr" => LocalAddr,
        "localPort" => LocalPort,
        "loopback" => Loopback,
        "not" => Not,
        "or" => Or,
        "outbound" => Outbound,
        "packet" => Packet,
        "packet16" => Packet16,
        "packet32" => Packet32,
        "parentEndpointId" => ParentEndpointId,
        "priority" => Priority,
        "processId" => ProcessId,
        "protocol" => Protocol,
        "random16" => Random16,
        "random32" => Random32,
        "random8" => Random8,
        "remoteAddr" => RemoteAddr,
        "remotePort" => RemotePort,
        "subIfIdx" => SubIfIdx,
        "tcp" => Tcp,
        "tcp.Ack" => TcpAck,
        "tcp.AckNum" => TcpAckNum,
        "tcp.Checksum" => TcpChecksum,
        "tcp.DstPort" => TcpDstPort,
        "tcp.Fin" => TcpFin,
        "tcp.HdrLength" => TcpHdrLength,
        "tcp.Payload" => TcpPayload,
        "tcp.Payload16" => TcpPayload16,
        "tcp.Payload32" => TcpPayload32,
        "tcp.PayloadLength" => TcpPayloadLength,
        "tcp.Psh" => TcpPsh,
        "tcp.Rst" => TcpRst,
        "tcp.SeqNum" => TcpSeqNum,
        "tcp.SrcPort" => TcpSrcPort,
        "tcp.Syn" => TcpSyn,
        "tcp.Urg" => TcpUrg,
        "tcp.UrgPtr" => TcpUrgPtr,
        "tcp.Window" => TcpWindow,
        "timestamp" => Timestamp,
        "true" => True,
        "udp" => Udp,
        "udp.Checksum" => UdpChecksum,
        "udp.DstPort" => UdpDstPort,
        "udp.Length" => UdpLength,
        "udp.Payload" => UdpPayload,
        "udp.Payload16" => UdpPayload16,
        "udp.Payload32" => UdpPayload32,
        "udp.PayloadLength" => UdpPayloadLength,
        "udp.SrcPort" => UdpSrcPort,
        "zero" => Zero,
        _ => return None,
    })
}

/// Port of `WinDivertKindToField`.
pub fn kind_to_field(kind: Kind) -> u32 {
    match kind {
        Zero => FIELD_ZERO,
        Event => FIELD_EVENT,
        Random8 => FIELD_RANDOM8,
        Random16 => FIELD_RANDOM16,
        Random32 => FIELD_RANDOM32,
        Packet => FIELD_PACKET,
        Packet16 => FIELD_PACKET16,
        Packet32 => FIELD_PACKET32,
        Length => FIELD_LENGTH,
        Timestamp => FIELD_TIMESTAMP,
        TcpPayload => FIELD_TCP_PAYLOAD,
        TcpPayload16 => FIELD_TCP_PAYLOAD16,
        TcpPayload32 => FIELD_TCP_PAYLOAD32,
        UdpPayload => FIELD_UDP_PAYLOAD,
        UdpPayload16 => FIELD_UDP_PAYLOAD16,
        UdpPayload32 => FIELD_UDP_PAYLOAD32,
        Outbound => FIELD_OUTBOUND,
        Inbound => FIELD_INBOUND,
        Fragment => FIELD_FRAGMENT,
        IfIdx => FIELD_IFIDX,
        SubIfIdx => FIELD_SUBIFIDX,
        Loopback => FIELD_LOOPBACK,
        Impostor => FIELD_IMPOSTOR,
        ProcessId => FIELD_PROCESSID,
        LocalAddr => FIELD_LOCALADDR,
        RemoteAddr => FIELD_REMOTEADDR,
        LocalPort => FIELD_LOCALPORT,
        RemotePort => FIELD_REMOTEPORT,
        Protocol => FIELD_PROTOCOL,
        EndpointId => FIELD_ENDPOINTID,
        ParentEndpointId => FIELD_PARENTENDPOINTID,
        Layer => FIELD_LAYER,
        Priority => FIELD_PRIORITY,
        Ip => FIELD_IP,
        Ipv6 => FIELD_IPV6,
        Icmp => FIELD_ICMP,
        Icmpv6 => FIELD_ICMPV6,
        Tcp => FIELD_TCP,
        Udp => FIELD_UDP,
        IpHdrLength => FIELD_IP_HDRLENGTH,
        IpTos => FIELD_IP_TOS,
        IpLength => FIELD_IP_LENGTH,
        IpId => FIELD_IP_ID,
        IpDf => FIELD_IP_DF,
        IpMf => FIELD_IP_MF,
        IpFragOff => FIELD_IP_FRAGOFF,
        IpTtl => FIELD_IP_TTL,
        IpProtocol => FIELD_IP_PROTOCOL,
        IpChecksum => FIELD_IP_CHECKSUM,
        IpSrcAddr => FIELD_IP_SRCADDR,
        IpDstAddr => FIELD_IP_DSTADDR,
        Ipv6TrafficClass => FIELD_IPV6_TRAFFICCLASS,
        Ipv6FlowLabel => FIELD_IPV6_FLOWLABEL,
        Ipv6Length => FIELD_IPV6_LENGTH,
        Ipv6NextHdr => FIELD_IPV6_NEXTHDR,
        Ipv6HopLimit => FIELD_IPV6_HOPLIMIT,
        Ipv6SrcAddr => FIELD_IPV6_SRCADDR,
        Ipv6DstAddr => FIELD_IPV6_DSTADDR,
        IcmpType => FIELD_ICMP_TYPE,
        IcmpCode => FIELD_ICMP_CODE,
        IcmpChecksum => FIELD_ICMP_CHECKSUM,
        IcmpBody => FIELD_ICMP_BODY,
        Icmpv6Type => FIELD_ICMPV6_TYPE,
        Icmpv6Code => FIELD_ICMPV6_CODE,
        Icmpv6Checksum => FIELD_ICMPV6_CHECKSUM,
        Icmpv6Body => FIELD_ICMPV6_BODY,
        TcpSrcPort => FIELD_TCP_SRCPORT,
        TcpDstPort => FIELD_TCP_DSTPORT,
        TcpSeqNum => FIELD_TCP_SEQNUM,
        TcpAckNum => FIELD_TCP_ACKNUM,
        TcpHdrLength => FIELD_TCP_HDRLENGTH,
        TcpUrg => FIELD_TCP_URG,
        TcpAck => FIELD_TCP_ACK,
        TcpPsh => FIELD_TCP_PSH,
        TcpRst => FIELD_TCP_RST,
        TcpSyn => FIELD_TCP_SYN,
        TcpFin => FIELD_TCP_FIN,
        TcpWindow => FIELD_TCP_WINDOW,
        TcpChecksum => FIELD_TCP_CHECKSUM,
        TcpUrgPtr => FIELD_TCP_URGPTR,
        TcpPayloadLength => FIELD_TCP_PAYLOADLENGTH,
        UdpSrcPort => FIELD_UDP_SRCPORT,
        UdpDstPort => FIELD_UDP_DSTPORT,
        UdpLength => FIELD_UDP_LENGTH,
        UdpChecksum => FIELD_UDP_CHECKSUM,
        UdpPayloadLength => FIELD_UDP_PAYLOADLENGTH,
        _ => u32::MAX,
    }
}

/// Port of `WinDivertExpandMacro`. Returns `Some(value)` exactly where the C
/// returns `TRUE`.
fn expand_macro(kind: Kind, layer: u32) -> Option<u32> {
    // Layer / event numeric constants.
    const LAYER_NETWORK: u32 = 0;
    const LAYER_NETWORK_FORWARD: u32 = 1;
    const LAYER_FLOW: u32 = 2;
    const LAYER_SOCKET: u32 = 3;
    const LAYER_REFLECT: u32 = 4;
    match kind {
        Network => Some(LAYER_NETWORK),
        NetworkForward => Some(LAYER_NETWORK_FORWARD),
        Flow => Some(LAYER_FLOW),
        Socket => Some(LAYER_SOCKET),
        Reflect => Some(LAYER_REFLECT),
        EventPacket if layer == LAYER_NETWORK || layer == LAYER_NETWORK_FORWARD => Some(0),
        EventEstablished if layer == LAYER_FLOW => Some(1),
        EventDeleted if layer == LAYER_FLOW => Some(2),
        EventBind if layer == LAYER_SOCKET => Some(3),
        EventConnect if layer == LAYER_SOCKET => Some(4),
        EventListen if layer == LAYER_SOCKET => Some(5),
        EventAccept if layer == LAYER_SOCKET => Some(6),
        EventOpen if layer == LAYER_REFLECT => Some(8),
        EventClose if layer == LAYER_SOCKET => Some(7),
        EventClose if layer == LAYER_REFLECT => Some(9),
        MacroTrue => Some(1),
        MacroFalse => Some(0),
        MacroTcp => Some(ipproto::TCP as u32),
        MacroUdp => Some(ipproto::UDP as u32),
        MacroIcmp => Some(ipproto::ICMP as u32),
        MacroIcmpv6 => Some(ipproto::ICMPV6 as u32),
        _ => None,
    }
}

#[derive(Clone)]
struct Token {
    kind: Kind,
    pos: usize,
    val: [u32; 4],
}

#[inline]
fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C)
}
#[inline]
fn is_alnum(c: u8) -> bool {
    c.is_ascii_alphanumeric()
}

/// Parse a decimal integer into a 128-bit value (`val[4]`, low word first),
/// returning the end offset. Mirrors `WinDivertAToI` with `size == 4`.
fn atoi128(b: &[u8], mut i: usize) -> Option<([u32; 4], usize)> {
    let start = i;
    let mut n: u128 = 0;
    let mut overflow = false;
    while i < b.len() && b[i].is_ascii_digit() {
        let (m, o1) = n.overflowing_mul(10);
        let (m2, o2) = m.overflowing_add((b[i] - b'0') as u128);
        if o1 || o2 {
            overflow = true;
        }
        n = m2;
        i += 1;
    }
    if i == start || overflow {
        return None;
    }
    Some((u128_to_words(n), i))
}

/// Parse a hex integer with `0x` prefix into `val[4]`. Mirrors `WinDivertAToX`
/// with `prefix = TRUE`, `size == 4`.
fn atox128(b: &[u8], mut i: usize) -> Option<([u32; 4], usize)> {
    if !(i + 1 < b.len() && b[i] == b'0' && b[i + 1] == b'x') {
        return None;
    }
    i += 2;
    let start = i;
    let mut n: u128 = 0;
    let mut overflow = false;
    while i < b.len() && b[i].is_ascii_hexdigit() {
        let d = if b[i].is_ascii_digit() {
            (b[i] - b'0') as u128
        } else {
            (b[i].to_ascii_lowercase() - b'a') as u128 + 10
        };
        let (m, o1) = n.overflowing_mul(16);
        let (m2, o2) = m.overflowing_add(d);
        if o1 || o2 {
            overflow = true;
        }
        n = m2;
        i += 1;
    }
    if i == start || overflow {
        return None;
    }
    Some((u128_to_words(n), i))
}

#[inline]
fn u128_to_words(n: u128) -> [u32; 4] {
    [
        n as u32,
        (n >> 32) as u32,
        (n >> 64) as u32,
        (n >> 96) as u32,
    ]
}

/// Port of `WinDivertTokenizeFilter`.
fn tokenize(filter: &str, layer: u32) -> Result<Vec<Token>, CompileError> {
    let b = filter.as_bytes();
    let mut tokens: Vec<Token> = Vec::new();
    let mut i = 0usize;

    loop {
        while i < b.len() && is_space(b[i]) {
            i += 1;
        }
        let pos = i;
        if i >= b.len() {
            tokens.push(Token { kind: End, pos, val: [0; 4] });
            return Ok(tokens);
        }
        let c = b[i];
        i += 1;
        // Single/double-character operators.
        let op = match c {
            b'(' => Some(Open),
            b')' => Some(Close),
            b'[' => Some(SquareOpen),
            b']' => Some(SquareClose),
            b'-' => Some(Minus),
            b'?' => Some(Question),
            b'!' => {
                if i < b.len() && b[i] == b'=' {
                    i += 1;
                    Some(Neq)
                } else {
                    Some(Not)
                }
            }
            b'=' => {
                if i < b.len() && b[i] == b'=' {
                    i += 1;
                }
                Some(Eq)
            }
            b'<' => {
                if i < b.len() && b[i] == b'=' {
                    i += 1;
                    Some(Leq)
                } else {
                    Some(Lt)
                }
            }
            b'>' => {
                if i < b.len() && b[i] == b'=' {
                    i += 1;
                    Some(Geq)
                } else {
                    Some(Gt)
                }
            }
            b':' => {
                if i < b.len() && b[i] == b':' {
                    None // ipv6 address like ::1 -> fall through to identifier
                } else {
                    Some(Colon)
                }
            }
            b'&' => {
                if i < b.len() && b[i] == b'&' {
                    i += 1;
                    Some(And)
                } else {
                    return Err(CompileError::new(ERROR_BAD_TOKEN, i - 1));
                }
            }
            b'|' => {
                if i < b.len() && b[i] == b'|' {
                    i += 1;
                    Some(Or)
                } else {
                    return Err(CompileError::new(ERROR_BAD_TOKEN, i - 1));
                }
            }
            _ => None,
        };
        if let Some(kind) = op {
            tokens.push(Token { kind, pos, val: [0; 4] });
            continue;
        }
        // Identifier / number / address.
        if is_alnum(c) || c == b'.' || c == b':' || c == b'_' {
            let tok_start = i - 1;
            let mut end = i;
            while end < b.len()
                && (is_alnum(b[end]) || b[end] == b'.' || b[end] == b':' || b[end] == b'_')
                && (end - tok_start) < TOKEN_MAXLEN
            {
                end += 1;
            }
            if end - tok_start >= TOKEN_MAXLEN {
                return Err(CompileError::new(ERROR_BAD_TOKEN, tok_start));
            }
            i = end;
            let mut tok = &b[tok_start..end];
            // Handle a single trailing ':' (but keep '::').
            if tok.len() >= 1 && tok[tok.len() - 1] == b':' {
                if tok.len() == 1 || tok[tok.len() - 2] != b':' {
                    tok = &tok[..tok.len() - 1];
                    i -= 1;
                }
            }
            let token_str = core::str::from_utf8(tok).unwrap_or("");

            // Keyword / macro?
            if let Some(kind) = lookup_keyword(token_str) {
                let field = kind_to_field(kind);
                if field <= FIELD_MAX && !validate_field(layer, field) {
                    return Err(CompileError::new(ERROR_BAD_TOKEN_FOR_LAYER, tok_start));
                }
                if let Some(v) = expand_macro(kind, layer) {
                    tokens.push(Token { kind: Number, pos, val: [v, 0, 0, 0] });
                } else {
                    tokens.push(Token { kind, pos, val: [0; 4] });
                }
                continue;
            }

            // 'b' (bytes suffix on its own).
            if tok == b"b" {
                tokens.push(Token { kind: Bytes, pos, val: [0; 4] });
                continue;
            }

            // Base-10 number (optionally suffixed by 'b').
            if let Some((num, endn)) = atoi128(tok, 0) {
                let suffix_b = endn == tok.len() - 1 && tok[endn] == b'b';
                if endn == tok.len() || suffix_b {
                    tokens.push(Token { kind: Number, pos, val: num });
                    if suffix_b {
                        tokens.push(Token { kind: Bytes, pos, val: [0; 4] });
                    }
                    continue;
                }
            }

            // Base-16 number.
            if tok.len() >= 2 && tok[0] == b'0' && tok[1] == b'x' {
                if let Some((num, endn)) = atox128(tok, 0) {
                    if endn == tok.len() {
                        tokens.push(Token { kind: Number, pos, val: num });
                        continue;
                    }
                }
            }

            // IPv4 address.
            if let Some(a) = parse_ipv4(token_str) {
                tokens.push(Token { kind: Number, pos, val: [a, 0x0000FFFF, 0, 0] });
                continue;
            }

            // IPv6 address.
            if let Some(a) = parse_ipv6(token_str) {
                tokens.push(Token { kind: Number, pos, val: a });
                continue;
            }

            return Err(CompileError::new(ERROR_BAD_TOKEN, tok_start));
        }
        return Err(CompileError::new(ERROR_BAD_TOKEN, pos));
    }
}

// ---- AST arena ------------------------------------------------------------
#[derive(Clone)]
struct Node {
    kind: Kind,
    val: [u32; 4],
    neg: bool,
    arg: [i32; 3],
    succ: i32,
    fail: i32,
}

impl Node {
    fn leaf(kind: Kind) -> Node {
        Node { kind, val: [0; 4], neg: false, arg: [-1; 3], succ: 0, fail: 0 }
    }
}

struct Parser<'a> {
    toks: &'a [Token],
    i: usize,
    arena: Vec<Node>,
}

impl<'a> Parser<'a> {
    fn push(&mut self, n: Node) -> i32 {
        self.arena.push(n);
        (self.arena.len() - 1) as i32
    }
    fn make_var(&mut self, kind: Kind) -> i32 {
        self.push(Node::leaf(kind))
    }
    fn make_array_var(&mut self, kind: Kind, idx: i32) -> i32 {
        let mut n = Node::leaf(kind);
        n.val[0] = idx as u32;
        self.push(n)
    }
    fn make_number(&mut self, val: [u32; 4], neg: bool) -> i32 {
        let mut n = Node::leaf(Number);
        n.val = val;
        n.neg = neg;
        self.push(n)
    }
    fn make_zero(&mut self) -> i32 {
        self.make_number([0; 4], false)
    }
    fn make_binop(&mut self, kind: Kind, a0: i32, a1: i32) -> i32 {
        let mut n = Node::leaf(kind);
        n.arg[0] = a0;
        n.arg[1] = a1;
        self.push(n)
    }
    fn make_if(&mut self, cond: i32, th: i32, el: i32) -> i32 {
        let mut n = Node::leaf(Question);
        n.arg[0] = cond;
        n.arg[1] = th;
        n.arg[2] = el;
        self.push(n)
    }

    fn cur(&self) -> &Token {
        &self.toks[self.i]
    }

    /// `WinDivertParseTest`.
    fn parse_test(&mut self) -> Result<i32, CompileError> {
        let mut not = false;
        while self.cur().kind == Not {
            not = !not;
            self.i += 1;
        }
        let var;
        match self.cur().kind {
            // Simple field/variable tokens.
            Timestamp | Priority | Zero | Event | Random8 | Random16 | Random32 | True
            | False | Outbound | Inbound | Fragment | IfIdx | SubIfIdx | Loopback
            | Impostor | Ip | Ipv6 | Icmp | Icmpv6 | Tcp | Udp | ProcessId | LocalAddr
            | RemoteAddr | LocalPort | RemotePort | Protocol | EndpointId
            | ParentEndpointId | Length | Layer | IpHdrLength | IpTos | IpLength | IpId
            | IpDf | IpMf | IpFragOff | IpTtl | IpProtocol | IpChecksum | IpSrcAddr
            | IpDstAddr | Ipv6TrafficClass | Ipv6FlowLabel | Ipv6Length | Ipv6NextHdr
            | Ipv6HopLimit | Ipv6SrcAddr | Ipv6DstAddr | IcmpType | IcmpCode
            | IcmpChecksum | IcmpBody | Icmpv6Type | Icmpv6Code | Icmpv6Checksum
            | Icmpv6Body | TcpSrcPort | TcpDstPort | TcpSeqNum | TcpAckNum | TcpHdrLength
            | TcpUrg | TcpAck | TcpPsh | TcpRst | TcpSyn | TcpFin | TcpWindow
            | TcpChecksum | TcpUrgPtr | TcpPayloadLength | UdpSrcPort | UdpDstPort
            | UdpLength | UdpChecksum | UdpPayloadLength => {
                var = self.make_var(self.cur().kind);
                self.i += 1;
            }
            // Array-indexed fields: name[idx] or name[idx b].
            Packet | TcpPayload | UdpPayload | Packet16 | TcpPayload16 | UdpPayload16
            | Packet32 | TcpPayload32 | UdpPayload32 => {
                let kind = self.cur().kind;
                let size: u32 = match kind {
                    Packet | TcpPayload | UdpPayload => 1,
                    Packet16 | TcpPayload16 | UdpPayload16 => 2,
                    _ => 4,
                };
                self.i += 1;
                if self.cur().kind != SquareOpen {
                    return Err(self.unexpected());
                }
                self.i += 1;
                let mut neg = false;
                if self.cur().kind == Minus {
                    neg = true;
                    self.i += 1;
                }
                if self.cur().kind != Number {
                    return Err(self.unexpected());
                }
                let v = self.cur().val;
                if v[3] != 0 || v[2] != 0 || v[1] != 0 || v[0] > MTU_MAX {
                    return Err(CompileError::new(ERROR_INDEX_OOB, self.cur().pos));
                }
                let mut idx = v[0];
                self.i += 1;
                if self.cur().kind == Bytes {
                    self.i += 1;
                } else {
                    idx = idx.wrapping_mul(size);
                }
                let oob = (!neg && idx > u16::MAX as u32 - size)
                    || (neg && idx > u16::MAX as u32)
                    || (neg && idx < size);
                if oob {
                    return Err(CompileError::new(ERROR_INDEX_OOB, self.cur().pos));
                }
                let signed = if neg { -(idx as i32) } else { idx as i32 };
                var = self.make_array_var(kind, signed);
                if self.cur().kind != SquareClose {
                    return Err(self.unexpected());
                }
                self.i += 1;
            }
            _ => return Err(self.unexpected()),
        }

        let mut kind = match self.cur().kind {
            Eq | Neq | Lt | Leq | Gt | Geq => self.cur().kind,
            _ => {
                // Bare field: (not? ==0 : !=0)
                let z = self.make_zero();
                let op = if not { Eq } else { Neq };
                return Ok(self.make_binop(op, var, z));
            }
        };
        if not {
            kind = match kind {
                Eq => Neq,
                Neq => Eq,
                Lt => Geq,
                Leq => Gt,
                Gt => Leq,
                Geq => Lt,
                k => k,
            };
        }
        self.i += 1;
        let mut neg = false;
        if self.cur().kind == Minus {
            neg = true;
            self.i += 1;
        }
        if self.cur().kind != Number {
            return Err(self.unexpected());
        }
        let val = self.cur().val;
        let v = self.make_number(val, neg);
        self.i += 1;
        Ok(self.make_binop(kind, var, v))
    }

    fn unexpected(&self) -> CompileError {
        CompileError::new(ERROR_UNEXPECTED_TOKEN, self.cur().pos)
    }

    /// `WinDivertParseAndOrArg`.
    fn parse_and_or_arg(&mut self, depth: i32) -> Result<i32, CompileError> {
        if depth < 0 {
            return Err(CompileError::new(ERROR_TOO_DEEP, self.cur().pos));
        }
        if self.cur().kind == Open {
            self.i += 1;
            let arg = self.parse_filter(depth - 1, false)?;
            if self.cur().kind == Close {
                self.i += 1;
                return Ok(arg);
            }
            if self.cur().kind == Question {
                self.i += 1;
                let th = self.parse_filter(depth - 1, false)?;
                if self.cur().kind != Colon {
                    return Err(self.unexpected());
                }
                self.i += 1;
                let el = self.parse_filter(depth - 1, false)?;
                if self.cur().kind != Close {
                    return Err(self.unexpected());
                }
                self.i += 1;
                return Ok(self.make_if(arg, th, el));
            }
            return Err(self.unexpected());
        }
        self.parse_test()
    }

    /// `WinDivertParseFilter`.
    fn parse_filter(&mut self, depth: i32, and: bool) -> Result<i32, CompileError> {
        if depth < 0 {
            return Err(CompileError::new(ERROR_TOO_DEEP, self.cur().pos));
        }
        let mut expr = if and {
            self.parse_and_or_arg(depth - 1)?
        } else {
            self.parse_filter(depth - 1, true)?
        };
        loop {
            match self.cur().kind {
                And => {
                    self.i += 1;
                    let arg = self.parse_and_or_arg(depth - 1)?;
                    expr = self.make_binop(And, expr, arg);
                }
                Or => {
                    self.i += 1;
                    let arg = self.parse_filter(depth - 1, true)?;
                    expr = self.make_binop(Or, expr, arg);
                }
                _ => return Ok(expr),
            }
        }
    }
}

/// `WinDivertSimplifyTest`: fold a comparison against a field's known bounds.
fn simplify_test(arena: &mut Vec<Node>, ti: i32) {
    let (var_kind, val_idx) = {
        let t = &arena[ti as usize];
        (arena[t.arg[0] as usize].kind, t.arg[1])
    };
    let mut lb = [0u32; 4];
    let mut ub = [0u32; 4];
    let mut neg_lb = false;
    let neg_ub = false;
    let mut eq = false;
    let mut ty = True; // implicit guard type

    match var_kind {
        Zero | False => {
            eq = true;
            lb[0] = 0;
            ub[0] = 0;
        }
        True => {
            eq = true;
            lb[0] = 1;
            ub[0] = 1;
        }
        Layer => {
            ub[0] = 4;
        }
        Priority => {
            neg_lb = true;
            lb[0] = 30000;
            ub[0] = 30000;
        }
        Event => {
            ub[0] = 9;
        }
        IpDf | IpMf => {
            ty = Ip;
            ub[0] = 1;
        }
        TcpUrg | TcpAck | TcpPsh | TcpRst | TcpSyn | TcpFin => {
            ty = Tcp;
            ub[0] = 1;
        }
        Inbound | Outbound | Fragment | Ip | Ipv6 | Icmp | Icmpv6 | Tcp | Udp => {
            ub[0] = 1;
        }
        IpHdrLength => {
            ty = Ip;
            ub[0] = 0x0F;
        }
        TcpHdrLength => {
            ty = Tcp;
            ub[0] = 0x0F;
        }
        IpTtl | IpProtocol => {
            ty = Ip;
            ub[0] = 0xFF;
        }
        Ipv6TrafficClass | Ipv6NextHdr | Ipv6HopLimit => {
            ty = Ipv6;
            ub[0] = 0xFF;
        }
        IcmpType | IcmpCode => {
            ty = Icmp;
            ub[0] = 0xFF;
        }
        Icmpv6Type | Icmpv6Code => {
            ty = Icmpv6;
            ub[0] = 0xFF;
        }
        TcpPayload => {
            ty = Tcp;
            ub[0] = 0xFF;
        }
        UdpPayload => {
            ty = Udp;
            ub[0] = 0xFF;
        }
        Protocol | Packet | Random8 => {
            ub[0] = 0xFF;
        }
        IpFragOff => {
            ty = Ip;
            ub[0] = 0x1FFF;
        }
        IpTos | IpLength | IpId | IpChecksum => {
            ty = Ip;
            ub[0] = 0xFFFF;
        }
        Ipv6Length => {
            ty = Ipv6;
            ub[0] = 0xFFFF;
        }
        IcmpChecksum => {
            ty = Icmp;
            ub[0] = 0xFFFF;
        }
        Icmpv6Checksum => {
            ty = Icmpv6;
            ub[0] = 0xFFFF;
        }
        TcpSrcPort | TcpDstPort | TcpWindow | TcpChecksum | TcpUrgPtr | TcpPayloadLength
        | TcpPayload16 => {
            ty = Tcp;
            ub[0] = 0xFFFF;
        }
        UdpSrcPort | UdpDstPort | UdpLength | UdpChecksum | UdpPayloadLength | UdpPayload16 => {
            ty = Udp;
            ub[0] = 0xFFFF;
        }
        LocalPort | RemotePort | Packet16 | Random16 => {
            ub[0] = 0xFFFF;
        }
        Length => {
            lb[0] = 20;
            ub[0] = MTU_MAX;
        }
        Ipv6FlowLabel => {
            ty = Ipv6;
            ub[0] = 0x000FFFFF;
        }
        IpSrcAddr | IpDstAddr => {
            ty = Ip;
            lb[1] = 0xFFFF;
            ub[0] = 0xFFFFFFFF;
            ub[1] = 0xFFFF;
        }
        Ipv6SrcAddr | Ipv6DstAddr => {
            ty = Ipv6;
            ub = [0xFFFFFFFF; 4];
        }
        LocalAddr | RemoteAddr => {
            ub = [0xFFFFFFFF; 4];
        }
        Timestamp => {
            lb[1] = 0x80000000;
            ub[0] = 0xFFFFFFFF;
            ub[1] = 0x7FFFFFFF;
            neg_lb = true;
        }
        TcpPayload32 => {
            ty = Tcp;
            ub[0] = 0xFFFFFFFF;
        }
        UdpPayload32 => {
            ty = Udp;
            ub[0] = 0xFFFFFFFF;
        }
        IfIdx | SubIfIdx | Random32 | ProcessId => {
            ub[0] = 0xFFFFFFFF;
        }
        EndpointId | ParentEndpointId => {
            ub[0] = 0xFFFFFFFF;
            ub[1] = 0xFFFFFFFF;
        }
        _ => return,
    }

    let (vneg, vval) = {
        let v = &arena[val_idx as usize];
        (v.neg, v.val)
    };
    let test_kind = arena[ti as usize].kind;
    let result_lb = compare128(vneg, &vval, neg_lb, &lb, true);
    let result_ub = compare128(vneg, &vval, neg_ub, &ub, true);

    let result: bool = match test_kind {
        Eq => {
            if result_lb < 0 || result_ub > 0 {
                false
            } else if eq && result_lb == 0 {
                true
            } else {
                return;
            }
        }
        Neq => {
            if result_lb < 0 || result_ub > 0 {
                true
            } else if eq && result_lb == 0 {
                false
            } else {
                return;
            }
        }
        Lt => {
            if result_ub > 0 {
                true
            } else if result_lb <= 0 {
                false
            } else {
                return;
            }
        }
        Leq => {
            if result_ub >= 0 {
                true
            } else if result_lb < 0 {
                false
            } else {
                return;
            }
        }
        Gt => {
            if result_ub >= 0 {
                false
            } else if result_lb < 0 {
                true
            } else {
                return;
            }
        }
        Geq => {
            if result_ub > 0 {
                false
            } else if result_lb <= 0 {
                true
            } else {
                return;
            }
        }
        _ => return,
    };

    let new_var = {
        arena.push(Node::leaf(ty));
        (arena.len() - 1) as i32
    };
    let new_val = {
        let mut n = Node::leaf(Number);
        n.val[0] = if result { 1 } else { 0 };
        arena.push(n);
        (arena.len() - 1) as i32
    };
    let t = &mut arena[ti as usize];
    t.arg[0] = new_var;
    t.arg[1] = new_val;
    t.kind = Eq;
}

/// `WinDivertFlattenExpr`. Returns the entry label of `expr`, or a label of
/// `RESULT_ACCEPT`/`RESULT_REJECT` for a folded constant, or `-1` on overflow.
fn flatten(
    arena: &mut Vec<Node>,
    ei: i32,
    label: &mut i32,
    succ: i32,
    fail: i32,
    stack: &mut Vec<i32>,
) -> i32 {
    if succ < 0 || fail < 0 {
        return -1;
    }
    let kind = arena[ei as usize].kind;
    match kind {
        And => {
            let a1 = arena[ei as usize].arg[1];
            let a0 = arena[ei as usize].arg[0];
            let s = flatten(arena, a1, label, succ, fail, stack);
            flatten(arena, a0, label, s, fail, stack)
        }
        Or => {
            let a1 = arena[ei as usize].arg[1];
            let a0 = arena[ei as usize].arg[0];
            let fl = flatten(arena, a1, label, succ, fail, stack);
            flatten(arena, a0, label, succ, fl, stack)
        }
        Question => {
            let a2 = arena[ei as usize].arg[2];
            let a1 = arena[ei as usize].arg[1];
            let a0 = arena[ei as usize].arg[0];
            let fail1 = flatten(arena, a2, label, succ, fail, stack);
            let succ1 = flatten(arena, a1, label, succ, fail, stack);
            flatten(arena, a0, label, succ1, fail1, stack)
        }
        _ => {
            simplify_test(arena, ei);
            // Constant fold: (TRUE == val) -> succ/fail.
            let n = &arena[ei as usize];
            if n.kind == Eq && arena[n.arg[0] as usize].kind == True {
                return if arena[n.arg[1] as usize].val[0] != 0 { succ } else { fail };
            }
            if *label >= FILTER_MAXLEN as i32 {
                return -1;
            }
            let lbl = *label;
            stack.push(ei);
            let t = &mut arena[ei as usize];
            t.succ = succ;
            t.fail = fail;
            *label += 1;
            lbl
        }
    }
}

fn test_kind_to_test(kind: Kind) -> Option<u32> {
    Some(match kind {
        Eq => TEST_EQ,
        Neq => TEST_NEQ,
        Lt => TEST_LT,
        Leq => TEST_LEQ,
        Gt => TEST_GT,
        Geq => TEST_GEQ,
        _ => return None,
    })
}

/// `WinDivertEmitTest`.
fn emit_test(arena: &[Node], ti: i32, offset: i32) -> Filter {
    let t = &arena[ti as usize];
    let var = &arena[t.arg[0] as usize];
    let val = &arena[t.arg[1] as usize];
    let test = test_kind_to_test(t.kind).unwrap_or(TEST_EQ);
    let field = kind_to_field(var.kind);
    let neg = val.neg;
    let mut arg = val.val;
    // Array vars store their index in arg[1].
    match var.kind {
        Packet | Packet16 | Packet32 | TcpPayload | TcpPayload16 | TcpPayload32
        | UdpPayload | UdpPayload16 | UdpPayload32 => {
            arg[1] = var.val[0];
        }
        _ => {}
    }
    let success = match t.succ as u16 {
        RESULT_ACCEPT | RESULT_REJECT => t.succ as u16,
        _ => (offset - t.succ) as u16,
    };
    let failure = match t.fail as u16 {
        RESULT_ACCEPT | RESULT_REJECT => t.fail as u16,
        _ => (offset - t.fail) as u16,
    };
    Filter::new(field, test, success, failure, neg, arg)
}

/// `WinDivertEmitFilter`.
fn emit_filter(arena: &[Node], stack: &[i32], len: i32, label: i32) -> Vec<Filter> {
    match label as u16 {
        RESULT_ACCEPT | RESULT_REJECT => {
            return vec![Filter::new(FIELD_ZERO, TEST_EQ, label as u16, label as u16, false, [0; 4])];
        }
        _ => {}
    }
    let mut out = Vec::with_capacity((len + 1) as usize);
    for i in 0..=len {
        out.push(emit_test(arena, stack[(len - i) as usize], label));
    }
    out
}

/// Canonical source name for a field kind (reverse of the keyword table),
/// used by [`format_filter`].
fn kind_name(kind: Kind) -> &'static str {
    match kind {
        Zero => "zero",
        Event => "event",
        Random8 => "random8",
        Random16 => "random16",
        Random32 => "random32",
        Packet => "packet",
        Packet16 => "packet16",
        Packet32 => "packet32",
        Length => "length",
        Timestamp => "timestamp",
        TcpPayload => "tcp.Payload",
        TcpPayload16 => "tcp.Payload16",
        TcpPayload32 => "tcp.Payload32",
        UdpPayload => "udp.Payload",
        UdpPayload16 => "udp.Payload16",
        UdpPayload32 => "udp.Payload32",
        Outbound => "outbound",
        Inbound => "inbound",
        Fragment => "fragment",
        IfIdx => "ifIdx",
        SubIfIdx => "subIfIdx",
        Loopback => "loopback",
        Impostor => "impostor",
        ProcessId => "processId",
        LocalAddr => "localAddr",
        RemoteAddr => "remoteAddr",
        LocalPort => "localPort",
        RemotePort => "remotePort",
        Protocol => "protocol",
        EndpointId => "endpointId",
        ParentEndpointId => "parentEndpointId",
        Layer => "layer",
        Priority => "priority",
        Ip => "ip",
        Ipv6 => "ipv6",
        Icmp => "icmp",
        Icmpv6 => "icmpv6",
        Tcp => "tcp",
        Udp => "udp",
        IpHdrLength => "ip.HdrLength",
        IpTos => "ip.TOS",
        IpLength => "ip.Length",
        IpId => "ip.Id",
        IpDf => "ip.DF",
        IpMf => "ip.MF",
        IpFragOff => "ip.FragOff",
        IpTtl => "ip.TTL",
        IpProtocol => "ip.Protocol",
        IpChecksum => "ip.Checksum",
        IpSrcAddr => "ip.SrcAddr",
        IpDstAddr => "ip.DstAddr",
        Ipv6TrafficClass => "ipv6.TrafficClass",
        Ipv6FlowLabel => "ipv6.FlowLabel",
        Ipv6Length => "ipv6.Length",
        Ipv6NextHdr => "ipv6.NextHdr",
        Ipv6HopLimit => "ipv6.HopLimit",
        Ipv6SrcAddr => "ipv6.SrcAddr",
        Ipv6DstAddr => "ipv6.DstAddr",
        IcmpType => "icmp.Type",
        IcmpCode => "icmp.Code",
        IcmpChecksum => "icmp.Checksum",
        IcmpBody => "icmp.Body",
        Icmpv6Type => "icmpv6.Type",
        Icmpv6Code => "icmpv6.Code",
        Icmpv6Checksum => "icmpv6.Checksum",
        Icmpv6Body => "icmpv6.Body",
        TcpSrcPort => "tcp.SrcPort",
        TcpDstPort => "tcp.DstPort",
        TcpSeqNum => "tcp.SeqNum",
        TcpAckNum => "tcp.AckNum",
        TcpHdrLength => "tcp.HdrLength",
        TcpUrg => "tcp.Urg",
        TcpAck => "tcp.Ack",
        TcpPsh => "tcp.Psh",
        TcpRst => "tcp.Rst",
        TcpSyn => "tcp.Syn",
        TcpFin => "tcp.Fin",
        TcpWindow => "tcp.Window",
        TcpChecksum => "tcp.Checksum",
        TcpUrgPtr => "tcp.UrgPtr",
        TcpPayloadLength => "tcp.PayloadLength",
        UdpSrcPort => "udp.SrcPort",
        UdpDstPort => "udp.DstPort",
        UdpLength => "udp.Length",
        UdpChecksum => "udp.Checksum",
        UdpPayloadLength => "udp.PayloadLength",
        True => "true",
        False => "false",
        _ => "?",
    }
}

fn is_array_kind(kind: Kind) -> bool {
    matches!(
        kind,
        Packet | Packet16 | Packet32 | TcpPayload | TcpPayload16 | TcpPayload32
            | UdpPayload | UdpPayload16 | UdpPayload32
    )
}

fn op_name(kind: Kind) -> &'static str {
    match kind {
        Eq => "==",
        Neq => "!=",
        Lt => "<",
        Leq => "<=",
        Gt => ">",
        Geq => ">=",
        _ => "?",
    }
}

fn format_node(arena: &[Node], idx: i32, out: &mut String) {
    let n = &arena[idx as usize];
    match n.kind {
        And => {
            out.push('(');
            format_node(arena, n.arg[0], out);
            out.push_str(" and ");
            format_node(arena, n.arg[1], out);
            out.push(')');
        }
        Or => {
            out.push('(');
            format_node(arena, n.arg[0], out);
            out.push_str(" or ");
            format_node(arena, n.arg[1], out);
            out.push(')');
        }
        Question => {
            out.push('(');
            format_node(arena, n.arg[0], out);
            out.push_str(" ? ");
            format_node(arena, n.arg[1], out);
            out.push_str(" : ");
            format_node(arena, n.arg[2], out);
            out.push(')');
        }
        Eq | Neq | Lt | Leq | Gt | Geq => {
            let var = &arena[n.arg[0] as usize];
            let val = &arena[n.arg[1] as usize];
            out.push_str(kind_name(var.kind));
            if is_array_kind(var.kind) {
                out.push('[');
                out.push_str(&(var.val[0] as i32).to_string());
                out.push(']');
            }
            out.push(' ');
            out.push_str(op_name(n.kind));
            out.push(' ');
            format_value(var.kind, val, out);
        }
        _ => out.push_str("true"),
    }
}

fn format_value(var_kind: Kind, val: &Node, out: &mut String) {
    use crate::ipaddr::{format_ipv4, format_ipv6};
    match var_kind {
        IpSrcAddr | IpDstAddr => out.push_str(&format_ipv4(val.val[0])),
        Ipv6SrcAddr | Ipv6DstAddr | LocalAddr | RemoteAddr => {
            out.push_str(&format_ipv6(&val.val));
        }
        _ => {
            if val.neg {
                out.push('-');
            }
            let lo = val.val[0] as u64 | ((val.val[1] as u64) << 32);
            out.push_str(&lo.to_string());
        }
    }
}

/// Pretty-print (re-canonicalise) a filter string. Equivalent in spirit to
/// `WinDivertHelperFormatFilter`, but produces a fully-parenthesised infix form
/// derived from the parsed AST rather than the upstream decompiler's minimised
/// output, so the exact text may differ while remaining semantically identical
/// and re-parseable.
pub fn format_filter(filter: &str, layer: u32) -> Result<String, CompileError> {
    // Accept a precompiled object too.
    if filter.as_bytes().first() == Some(&b'@') {
        if let Some(prog) = crate::filter::serialize::deserialize_filter(filter) {
            // Validate it compiles back; format from the recompiled source is
            // not available, so just re-serialize a readable note is skipped —
            // return the canonical object string unchanged.
            let _ = prog;
            return Ok(filter.to_string());
        }
    }
    let toks = tokenize(filter, layer)?;
    let mut p = Parser { toks: &toks, i: 0, arena: Vec::new() };
    let root = p.parse_filter(1024, false)?;
    if p.cur().kind != End {
        return Err(CompileError::new(ERROR_UNEXPECTED_TOKEN, p.cur().pos));
    }
    let mut out = String::new();
    format_node(&p.arena, root, &mut out);
    Ok(out)
}

/// Compile a filter string into a `WINDIVERT_FILTER[]` program. Mirrors
/// `WinDivertCompileFilter` (minus the precompiled `@`-object fast path, which
/// is handled separately by the caller via the serializer module).
pub fn compile_to_filters(filter: &str, layer: u32) -> Result<Vec<Filter>, CompileError> {
    let toks = tokenize(filter, layer)?;
    let mut p = Parser { toks: &toks, i: 0, arena: Vec::new() };
    let root = p.parse_filter(1024, false)?;
    if p.cur().kind != End {
        return Err(CompileError::new(ERROR_UNEXPECTED_TOKEN, p.cur().pos));
    }

    let mut stack: Vec<i32> = Vec::new();
    let mut label: i32 = 0;
    let entry = flatten(&mut p.arena, root, &mut label, RESULT_ACCEPT as i32, RESULT_REJECT as i32, &mut stack);
    if entry < 0 {
        return Err(CompileError::new(ERROR_TOO_LONG, 0));
    }
    Ok(emit_filter(&p.arena, &stack, entry, entry))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_true() {
        let f = compile_to_filters("true", 0).unwrap();
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].field(), FIELD_ZERO);
        assert_eq!(f[0].success(), RESULT_ACCEPT);
        assert_eq!(f[0].failure(), RESULT_ACCEPT);
    }

    #[test]
    fn compiles_false() {
        let f = compile_to_filters("false", 0).unwrap();
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].success(), RESULT_REJECT);
    }

    #[test]
    fn compiles_tcp() {
        let f = compile_to_filters("tcp", 0).unwrap();
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].field(), FIELD_TCP);
        assert_eq!(f[0].test(), TEST_NEQ);
        assert_eq!(f[0].success(), RESULT_ACCEPT);
        assert_eq!(f[0].failure(), RESULT_REJECT);
    }

    #[test]
    fn compiles_and() {
        // tcp and udp -> two nodes, first jumps to second on success
        let f = compile_to_filters("tcp and udp", 0).unwrap();
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].field(), FIELD_TCP);
        assert_eq!(f[0].success(), 1);
        assert_eq!(f[0].failure(), RESULT_REJECT);
        assert_eq!(f[1].field(), FIELD_UDP);
        assert_eq!(f[1].success(), RESULT_ACCEPT);
        assert_eq!(f[1].failure(), RESULT_REJECT);
    }

    #[test]
    fn compiles_comparison() {
        let f = compile_to_filters("tcp.DstPort == 80", 0).unwrap();
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].field(), FIELD_TCP_DSTPORT);
        assert_eq!(f[0].test(), TEST_EQ);
        assert_eq!(f[0].arg[0], 80);
    }

    #[test]
    fn compiles_ip_addr() {
        let f = compile_to_filters("ip.SrcAddr == 1.2.3.4", 0).unwrap();
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].field(), FIELD_IP_SRCADDR);
        assert_eq!(f[0].arg[0], 0x01020304);
        assert_eq!(f[0].arg[1], 0x0000FFFF);
    }

    #[test]
    fn rejects_bad_token() {
        assert!(compile_to_filters("nonsense_field == 1", 0).is_err());
    }

    #[test]
    fn rejects_bad_layer() {
        // ip.SrcAddr is invalid at the reflect layer.
        let e = compile_to_filters("ip.SrcAddr == 1.2.3.4", 4).unwrap_err();
        assert_eq!(e.code, ERROR_BAD_TOKEN_FOR_LAYER);
    }

    #[test]
    fn array_index() {
        let f = compile_to_filters("tcp.Payload[2] == 0xFF", 0).unwrap();
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].field(), FIELD_TCP_PAYLOAD);
        assert_eq!(f[0].arg[1], 2); // index stored in arg[1]
        assert_eq!(f[0].arg[0], 0xFF);
    }
}

#[cfg(test)]
mod format_tests {
    use super::*;

    fn roundtrip(src: &str) {
        // Formatting then re-compiling must yield the same program.
        let prog1 = compile_to_filters(src, 0).unwrap();
        let formatted = format_filter(src, 0).unwrap();
        let prog2 = compile_to_filters(&formatted, 0)
            .unwrap_or_else(|e| panic!("reparse of {formatted:?} failed: {e:?}"));
        assert_eq!(prog1.len(), prog2.len(), "{src} -> {formatted}");
        for (a, b) in prog1.iter().zip(prog2.iter()) {
            assert_eq!((a.word0, a.word1, a.arg), (b.word0, b.word1, b.arg), "{src} -> {formatted}");
        }
    }

    #[test]
    fn format_roundtrips() {
        for src in [
            "tcp",
            "tcp and udp",
            "tcp.DstPort == 80",
            "ip.SrcAddr == 1.2.3.4",
            "tcp.DstPort == 80 or tcp.DstPort == 443",
            "tcp and (ip.SrcAddr == 10.0.0.1 or ip.SrcAddr == 10.0.0.2)",
            "ip.TTL >= 32",
            "tcp.Payload[4] == 255",
        ] {
            roundtrip(src);
        }
    }
}
