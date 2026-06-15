//! # WinDivert (Rust)
//!
//! A faithful, idiomatic Rust reimplementation of the user-mode **WinDivert**
//! DLL (`WinDivert.dll` / `libwindivert`), v2.2.0. It exposes the exact same C
//! ABI as the upstream library (see `windivert.def`) and is intended as a
//! drop-in replacement that talks to the unmodified, separately-shipped
//! WinDivert kernel driver.
//!
//! The crate is split into a fully portable core — packet parsing, checksums,
//! the seeded hash, IP-address parse/format, and the complete filter compiler +
//! executor + (de)serializer — which builds and is unit-tested on any host, and
//! a `#[cfg(windows)]` I/O backend ([`sys`]) implementing the device handle and
//! driver installation.
//!
//! All public entry points are `#[no_mangle] pub extern "system"` functions
//! matching the upstream prototypes byte-for-byte.

#![allow(non_snake_case)]
#![allow(clippy::missing_safety_doc)]

pub mod address;
pub mod byteorder;
pub mod checksum;
pub mod filter;
pub mod hash;
pub mod header;
pub mod ipaddr;
pub mod packet;
pub mod types;
pub mod wire;

#[cfg(windows)]
pub mod sys;

use core::ffi::{c_char, c_void};

// ---------------------------------------------------------------------------
// DLL entry point + module-handle capture (Windows only).
// ---------------------------------------------------------------------------
#[cfg(windows)]
mod dll_entry {
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicUsize, Ordering};

    static MODULE: AtomicUsize = AtomicUsize::new(0);

    pub fn get() -> *mut c_void {
        MODULE.load(Ordering::SeqCst) as *mut c_void
    }

    #[no_mangle]
    pub extern "system" fn DllMain(
        module: *mut c_void,
        reason: u32,
        _reserved: *mut c_void,
    ) -> i32 {
        const DLL_PROCESS_ATTACH: u32 = 1;
        if reason == DLL_PROCESS_ATTACH {
            MODULE.store(module as usize, Ordering::SeqCst);
        }
        1
    }
}

#[cfg(windows)]
pub(crate) fn module_handle() -> *mut c_void {
    dll_entry::get()
}

// ---------------------------------------------------------------------------
// Small FFI helpers.
// ---------------------------------------------------------------------------
#[inline]
unsafe fn opt_slice<'a>(p: *const c_void, len: u32) -> Option<&'a [u8]> {
    if p.is_null() {
        None
    } else {
        Some(core::slice::from_raw_parts(p as *const u8, len as usize))
    }
}

#[inline]
unsafe fn cstr<'a>(p: *const c_char) -> Option<&'a str> {
    if p.is_null() {
        return None;
    }
    let mut len = 0usize;
    while *p.add(len) != 0 {
        len += 1;
    }
    core::str::from_utf8(core::slice::from_raw_parts(p as *const u8, len)).ok()
}

/// Write `s` (plus a NUL) into a C buffer of `buf_len` bytes. Returns `false`
/// (mirroring stream overflow) if it does not fit.
unsafe fn write_cstr(buffer: *mut c_char, buf_len: u32, s: &str) -> bool {
    let bytes = s.as_bytes();
    if buffer.is_null() || (bytes.len() + 1) > buf_len as usize {
        return false;
    }
    core::ptr::copy_nonoverlapping(bytes.as_ptr(), buffer as *mut u8, bytes.len());
    *buffer.add(bytes.len()) = 0;
    true
}

// ---------------------------------------------------------------------------
// Byte-ordering helpers.
// ---------------------------------------------------------------------------
#[no_mangle]
pub extern "system" fn WinDivertHelperNtohs(x: u16) -> u16 {
    byteorder::ntohs(x)
}
#[no_mangle]
pub extern "system" fn WinDivertHelperHtons(x: u16) -> u16 {
    byteorder::htons(x)
}
#[no_mangle]
pub extern "system" fn WinDivertHelperNtohl(x: u32) -> u32 {
    byteorder::ntohl(x)
}
#[no_mangle]
pub extern "system" fn WinDivertHelperHtonl(x: u32) -> u32 {
    byteorder::htonl(x)
}
#[no_mangle]
pub extern "system" fn WinDivertHelperNtohll(x: u64) -> u64 {
    byteorder::ntohll(x)
}
#[no_mangle]
pub extern "system" fn WinDivertHelperHtonll(x: u64) -> u64 {
    byteorder::htonll(x)
}

unsafe fn ntoh_ipv6(in_addr: *const u32, out_addr: *mut u32) {
    if in_addr.is_null() || out_addr.is_null() {
        return;
    }
    let mut tmp = [0u32; 4];
    core::ptr::copy_nonoverlapping(in_addr, tmp.as_mut_ptr(), 4);
    let swapped = byteorder::byteswap128(&tmp);
    core::ptr::copy_nonoverlapping(swapped.as_ptr(), out_addr, 4);
}

#[no_mangle]
pub unsafe extern "system" fn WinDivertHelperNtohIPv6Address(in_addr: *const u32, out_addr: *mut u32) {
    ntoh_ipv6(in_addr, out_addr)
}
#[no_mangle]
pub unsafe extern "system" fn WinDivertHelperHtonIPv6Address(in_addr: *const u32, out_addr: *mut u32) {
    ntoh_ipv6(in_addr, out_addr)
}
// Deprecated spellings kept for ABI compatibility.
#[no_mangle]
pub unsafe extern "system" fn WinDivertHelperNtohIpv6Address(in_addr: *const u32, out_addr: *mut u32) {
    ntoh_ipv6(in_addr, out_addr)
}
#[no_mangle]
pub unsafe extern "system" fn WinDivertHelperHtonIpv6Address(in_addr: *const u32, out_addr: *mut u32) {
    ntoh_ipv6(in_addr, out_addr)
}

// ---------------------------------------------------------------------------
// IP address parse / format.
// ---------------------------------------------------------------------------
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

#[cfg(windows)]
fn set_last_error(code: u32) {
    unsafe { windows_sys::Win32::Foundation::SetLastError(code) };
}
#[cfg(not(windows))]
fn set_last_error(_code: u32) {}

#[no_mangle]
pub unsafe extern "system" fn WinDivertHelperParseIPv4Address(
    addr_str: *const c_char,
    p_addr: *mut u32,
) -> i32 {
    let s = match cstr(addr_str) {
        Some(s) => s,
        None => {
            set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
    };
    match ipaddr::parse_ipv4(s) {
        Some(a) => {
            if !p_addr.is_null() {
                *p_addr = a;
            }
            1
        }
        None => {
            set_last_error(ERROR_INVALID_PARAMETER);
            0
        }
    }
}

#[no_mangle]
pub unsafe extern "system" fn WinDivertHelperParseIPv6Address(
    addr_str: *const c_char,
    p_addr: *mut u32,
) -> i32 {
    let s = match cstr(addr_str) {
        Some(s) => s,
        None => {
            set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
    };
    match ipaddr::parse_ipv6(s) {
        Some(a) => {
            if !p_addr.is_null() {
                core::ptr::copy_nonoverlapping(a.as_ptr(), p_addr, 4);
            }
            1
        }
        None => {
            set_last_error(ERROR_INVALID_PARAMETER);
            0
        }
    }
}

#[no_mangle]
pub unsafe extern "system" fn WinDivertHelperFormatIPv4Address(
    addr: u32,
    buffer: *mut c_char,
    buf_len: u32,
) -> i32 {
    let s = ipaddr::format_ipv4(addr);
    if write_cstr(buffer, buf_len, &s) {
        1
    } else {
        set_last_error(ERROR_INSUFFICIENT_BUFFER);
        0
    }
}

#[no_mangle]
pub unsafe extern "system" fn WinDivertHelperFormatIPv6Address(
    p_addr: *const u32,
    buffer: *mut c_char,
    buf_len: u32,
) -> i32 {
    if p_addr.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut a = [0u32; 4];
    core::ptr::copy_nonoverlapping(p_addr, a.as_mut_ptr(), 4);
    let s = ipaddr::format_ipv6(&a);
    if write_cstr(buffer, buf_len, &s) {
        1
    } else {
        set_last_error(ERROR_INSUFFICIENT_BUFFER);
        0
    }
}

// ---------------------------------------------------------------------------
// Checksums / TTL.
// ---------------------------------------------------------------------------
#[no_mangle]
pub unsafe extern "system" fn WinDivertHelperCalcChecksums(
    packet: *mut c_void,
    packet_len: u32,
    addr: *mut address::Address,
    flags: u64,
) -> i32 {
    if packet.is_null() {
        return 0;
    }
    let pkt = core::slice::from_raw_parts_mut(packet as *mut u8, packet_len as usize);
    let addr_ref = if addr.is_null() { None } else { Some(&mut *addr) };
    checksum::calc_checksums(pkt, addr_ref, flags) as i32
}

#[no_mangle]
pub unsafe extern "system" fn WinDivertHelperDecrementTTL(
    packet: *mut c_void,
    packet_len: u32,
) -> i32 {
    if packet.is_null() {
        return 0;
    }
    let pkt = core::slice::from_raw_parts_mut(packet as *mut u8, packet_len as usize);
    checksum::decrement_ttl(pkt) as i32
}

// ---------------------------------------------------------------------------
// Hash.
// ---------------------------------------------------------------------------
#[no_mangle]
pub unsafe extern "system" fn WinDivertHelperHashPacket(
    packet: *const c_void,
    packet_len: u32,
    seed: u64,
) -> u64 {
    let pkt = match opt_slice(packet, packet_len) {
        Some(p) => p,
        None => return 0,
    };
    let offsets = packet::parse(pkt).map(|i| i.headers).unwrap_or_default();
    hash::hash_packet(seed, pkt, &offsets)
}

// ---------------------------------------------------------------------------
// Packet parse.
// ---------------------------------------------------------------------------
#[inline]
unsafe fn put_ptr<T>(pp: *mut *mut T, base: *const u8, off: Option<usize>) {
    if !pp.is_null() {
        *pp = match off {
            Some(o) => base.add(o) as *mut T,
            None => core::ptr::null_mut(),
        };
    }
}

#[no_mangle]
pub unsafe extern "system" fn WinDivertHelperParsePacket(
    packet: *const c_void,
    packet_len: u32,
    pp_ip: *mut *mut c_void,
    pp_ipv6: *mut *mut c_void,
    p_protocol: *mut u8,
    pp_icmp: *mut *mut c_void,
    pp_icmpv6: *mut *mut c_void,
    pp_tcp: *mut *mut c_void,
    pp_udp: *mut *mut c_void,
    pp_data: *mut *mut c_void,
    p_data_len: *mut u32,
    pp_next: *mut *mut c_void,
    p_next_len: *mut u32,
) -> i32 {
    let pkt = match opt_slice(packet, packet_len) {
        Some(p) if !p.is_empty() => p,
        _ => return 0,
    };
    let info = match packet::parse(pkt) {
        Some(i) => i,
        None => return 0,
    };
    let base = pkt.as_ptr();
    put_ptr(pp_ip, base, info.headers.ip);
    put_ptr(pp_ipv6, base, info.headers.ipv6);
    put_ptr(pp_icmp, base, info.headers.icmp);
    put_ptr(pp_icmpv6, base, info.headers.icmpv6);
    put_ptr(pp_tcp, base, info.headers.tcp);
    put_ptr(pp_udp, base, info.headers.udp);
    put_ptr(pp_data, base, info.payload);
    if !p_protocol.is_null() {
        *p_protocol = info.protocol;
    }
    if !p_data_len.is_null() {
        *p_data_len = info.payload_length as u32;
    }
    // "Next" packet: only when the buffer holds more than this packet.
    let total = info.header_length + info.payload_length;
    if info.extended && total < pkt.len() {
        put_ptr(pp_next, base, Some(total));
        if !p_next_len.is_null() {
            *p_next_len = (pkt.len() - total) as u32;
        }
    } else {
        if !pp_next.is_null() {
            *pp_next = core::ptr::null_mut();
        }
        if !p_next_len.is_null() {
            *p_next_len = 0;
        }
    }
    1
}

// ---------------------------------------------------------------------------
// Filter compile / eval / format.
// ---------------------------------------------------------------------------
#[no_mangle]
pub unsafe extern "system" fn WinDivertHelperCompileFilter(
    filter: *const c_char,
    layer: u32,
    object: *mut c_char,
    obj_len: u32,
    error_str: *mut *const c_char,
    error_pos: *mut u32,
) -> i32 {
    let s = match cstr(filter) {
        Some(s) => s,
        None => {
            set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
    };
    match filter::compile_to_filters(s, layer) {
        Ok(prog) => {
            if !object.is_null() {
                let serialized = filter::serialize_filter(&prog);
                if !write_cstr(object, obj_len, &serialized) {
                    set_last_error(ERROR_INSUFFICIENT_BUFFER);
                    return 0;
                }
            }
            1
        }
        Err(e) => {
            if !error_str.is_null() {
                *error_str = filter::compile::error_string(e.code).as_ptr() as *const c_char;
            }
            if !error_pos.is_null() {
                *error_pos = e.pos;
            }
            set_last_error(ERROR_INVALID_PARAMETER);
            0
        }
    }
}

#[no_mangle]
pub unsafe extern "system" fn WinDivertHelperEvalFilter(
    filter: *const c_char,
    packet: *const c_void,
    packet_len: u32,
    addr: *const address::Address,
) -> i32 {
    let s = match cstr(filter) {
        Some(s) => s,
        None => {
            set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
    };
    if addr.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let pkt = opt_slice(packet, packet_len);
    match filter::eval_filter(s, pkt, &*addr) {
        Ok(true) => 1,
        Ok(false) => 0,
        Err(()) => {
            set_last_error(ERROR_INVALID_PARAMETER);
            0
        }
    }
}

#[no_mangle]
pub unsafe extern "system" fn WinDivertHelperFormatFilter(
    filter: *const c_char,
    layer: u32,
    buffer: *mut c_char,
    buf_len: u32,
) -> i32 {
    let s = match cstr(filter) {
        Some(s) => s,
        None => {
            set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
    };
    match filter::compile::format_filter(s, layer) {
        Ok(text) => {
            if write_cstr(buffer, buf_len, &text) {
                1
            } else {
                set_last_error(ERROR_INSUFFICIENT_BUFFER);
                0
            }
        }
        Err(_) => {
            set_last_error(ERROR_INVALID_PARAMETER);
            0
        }
    }
}
