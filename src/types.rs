//! Public WinDivert constants, flag bits and enumerations.
//!
//! These mirror the definitions in the upstream `windivert.h` exactly (same
//! numeric values), so the on-the-wire IOCTL contract with the kernel driver
//! is preserved.

#![allow(non_upper_case_globals)]

/// WinDivert layers (`WINDIVERT_LAYER`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Layer {
    Network = 0,
    NetworkForward = 1,
    Flow = 2,
    Socket = 3,
    Reflect = 4,
}

impl Layer {
    pub const MAX: u32 = Layer::Reflect as u32;

    pub fn from_u32(v: u32) -> Option<Layer> {
        Some(match v {
            0 => Layer::Network,
            1 => Layer::NetworkForward,
            2 => Layer::Flow,
            3 => Layer::Socket,
            4 => Layer::Reflect,
            _ => return None,
        })
    }
}

/// WinDivert events (`WINDIVERT_EVENT`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Event {
    NetworkPacket = 0,
    FlowEstablished = 1,
    FlowDeleted = 2,
    SocketBind = 3,
    SocketConnect = 4,
    SocketListen = 5,
    SocketAccept = 6,
    SocketClose = 7,
    ReflectOpen = 8,
    ReflectClose = 9,
}

impl Event {
    pub fn from_u32(v: u32) -> Option<Event> {
        Some(match v {
            0 => Event::NetworkPacket,
            1 => Event::FlowEstablished,
            2 => Event::FlowDeleted,
            3 => Event::SocketBind,
            4 => Event::SocketConnect,
            5 => Event::SocketListen,
            6 => Event::SocketAccept,
            7 => Event::SocketClose,
            8 => Event::ReflectOpen,
            9 => Event::ReflectClose,
            _ => return None,
        })
    }
}

/// Handle flags.
pub const WINDIVERT_FLAG_SNIFF: u64 = 0x0001;
pub const WINDIVERT_FLAG_DROP: u64 = 0x0002;
pub const WINDIVERT_FLAG_RECV_ONLY: u64 = 0x0004;
pub const WINDIVERT_FLAG_READ_ONLY: u64 = WINDIVERT_FLAG_RECV_ONLY;
pub const WINDIVERT_FLAG_SEND_ONLY: u64 = 0x0008;
pub const WINDIVERT_FLAG_WRITE_ONLY: u64 = WINDIVERT_FLAG_SEND_ONLY;
pub const WINDIVERT_FLAG_NO_INSTALL: u64 = 0x0010;
pub const WINDIVERT_FLAG_FRAGMENTS: u64 = 0x0020;

pub const WINDIVERT_FLAGS_ALL: u64 = WINDIVERT_FLAG_SNIFF
    | WINDIVERT_FLAG_DROP
    | WINDIVERT_FLAG_RECV_ONLY
    | WINDIVERT_FLAG_SEND_ONLY
    | WINDIVERT_FLAG_NO_INSTALL
    | WINDIVERT_FLAG_FRAGMENTS;

/// Mirrors `WINDIVERT_FLAGS_VALID`: rejects unknown bits and the two mutually
/// exclusive pairs (SNIFF/DROP and RECV_ONLY/SEND_ONLY).
#[inline]
pub fn flags_valid(flags: u64) -> bool {
    let excl = |f1: u64, f2: u64| (flags & (f1 | f2)) != (f1 | f2);
    (flags & !WINDIVERT_FLAGS_ALL) == 0
        && excl(WINDIVERT_FLAG_SNIFF, WINDIVERT_FLAG_DROP)
        && excl(WINDIVERT_FLAG_RECV_ONLY, WINDIVERT_FLAG_SEND_ONLY)
}

/// Parameters (`WINDIVERT_PARAM`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Param {
    QueueLength = 0,
    QueueTime = 1,
    QueueSize = 2,
    VersionMajor = 3,
    VersionMinor = 4,
}

impl Param {
    pub const MAX: u32 = Param::VersionMinor as u32;

    pub fn from_u32(v: u32) -> Option<Param> {
        Some(match v {
            0 => Param::QueueLength,
            1 => Param::QueueTime,
            2 => Param::QueueSize,
            3 => Param::VersionMajor,
            4 => Param::VersionMinor,
            _ => return None,
        })
    }
}

/// Shutdown selector (`WINDIVERT_SHUTDOWN`).
pub const WINDIVERT_SHUTDOWN_RECV: u32 = 0x1;
pub const WINDIVERT_SHUTDOWN_SEND: u32 = 0x2;
pub const WINDIVERT_SHUTDOWN_BOTH: u32 = 0x3;
pub const WINDIVERT_SHUTDOWN_MAX: u32 = WINDIVERT_SHUTDOWN_BOTH;

/// Misc constants.
pub const WINDIVERT_PRIORITY_HIGHEST: i32 = 30000;
pub const WINDIVERT_PRIORITY_LOWEST: i32 = -WINDIVERT_PRIORITY_HIGHEST;
pub const WINDIVERT_PRIORITY_MAX: i32 = WINDIVERT_PRIORITY_HIGHEST;
pub const WINDIVERT_PRIORITY_MIN: i32 = WINDIVERT_PRIORITY_LOWEST;

pub const WINDIVERT_PARAM_QUEUE_LENGTH_DEFAULT: u64 = 4096;
pub const WINDIVERT_PARAM_QUEUE_LENGTH_MIN: u64 = 32;
pub const WINDIVERT_PARAM_QUEUE_LENGTH_MAX: u64 = 16384;
pub const WINDIVERT_PARAM_QUEUE_TIME_DEFAULT: u64 = 2000;
pub const WINDIVERT_PARAM_QUEUE_TIME_MIN: u64 = 100;
pub const WINDIVERT_PARAM_QUEUE_TIME_MAX: u64 = 16000;
pub const WINDIVERT_PARAM_QUEUE_SIZE_DEFAULT: u64 = 4194304;
pub const WINDIVERT_PARAM_QUEUE_SIZE_MIN: u64 = 65535;
pub const WINDIVERT_PARAM_QUEUE_SIZE_MAX: u64 = 33554432;

pub const WINDIVERT_BATCH_MAX: u32 = 0xFF;
pub const WINDIVERT_MTU_MAX: u32 = 40 + 0xFFFF;

/// Flags for `WinDivertHelperCalcChecksums`.
pub const WINDIVERT_HELPER_NO_IP_CHECKSUM: u64 = 1;
pub const WINDIVERT_HELPER_NO_ICMP_CHECKSUM: u64 = 2;
pub const WINDIVERT_HELPER_NO_ICMPV6_CHECKSUM: u64 = 4;
pub const WINDIVERT_HELPER_NO_TCP_CHECKSUM: u64 = 8;
pub const WINDIVERT_HELPER_NO_UDP_CHECKSUM: u64 = 16;

/// IANA protocol numbers used throughout the parser/checksum code.
pub mod ipproto {
    pub const HOPOPTS: u8 = 0;
    pub const ICMP: u8 = 1;
    pub const TCP: u8 = 6;
    pub const UDP: u8 = 17;
    pub const ROUTING: u8 = 43;
    pub const FRAGMENT: u8 = 44;
    pub const AH: u8 = 51;
    pub const ICMPV6: u8 = 58;
    pub const DSTOPTS: u8 = 60;
    pub const MH: u8 = 135;
}
