//! Windows I/O backend: the device-handle lifecycle (`WinDivertOpen`,
//! `Recv`/`Send`, `SetParam`/`GetParam`, `Shutdown`, `Close`) and on-demand
//! driver installation via the Service Control Manager.
//!
//! This is a faithful port of the I/O half of `dll/windivert.c`. It is compiled
//! only on Windows (`#[cfg(windows)]`) and therefore cannot be exercised by the
//! Linux unit-test suite; correctness here rests on close correspondence with
//! the upstream C rather than on local test coverage.
//!
//! The filter compilation + analysis performed by `WinDivertOpen` reuses the
//! fully-tested platform-independent core (`crate::filter`).

#![allow(non_snake_case)]

use core::ffi::c_void;
use core::ptr;

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, SetLastError, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::CreateFileW;
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, CreateServiceW, DeleteService, OpenSCManagerW, OpenServiceW,
    StartServiceW, SC_HANDLE,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateMutexW, GetCurrentProcess, IsWow64Process, ReleaseMutex,
    WaitForSingleObject,
};
use windows_sys::Win32::System::IO::{DeviceIoControl, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::LibraryLoader::GetModuleFileNameW;

use crate::address::Address;
use crate::filter::analyze::analyze_filter;
use crate::filter::compile_to_filters;
use crate::filter::device::Filter;
use crate::types;

// ---- Numeric Win32 constants (kept local to avoid feature-path churn) ------
const GENERIC_READ: u32 = 0x80000000;
const GENERIC_WRITE: u32 = 0x40000000;
const OPEN_EXISTING: u32 = 3;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;

const ERROR_IO_PENDING: u32 = 997;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_PATH_NOT_FOUND: u32 = 3;
const ERROR_OPEN_FAILED: u32 = 110;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_SERVICE_DOES_NOT_EXIST: u32 = 1060;
const ERROR_SERVICE_EXISTS: u32 = 1073;
const ERROR_SERVICE_ALREADY_RUNNING: u32 = 1056;
const ERROR_DRIVER_FAILED_PRIOR_UNLOAD: u32 = 654;

const WAIT_OBJECT_0: u32 = 0x0000_0000;
const WAIT_ABANDONED: u32 = 0x0000_0080;
const INFINITE: u32 = 0xFFFF_FFFF;

const SC_MANAGER_ALL_ACCESS: u32 = 0x000F_003F;
const SERVICE_ALL_ACCESS: u32 = 0x000F_01FF;
const SERVICE_KERNEL_DRIVER: u32 = 0x0000_0001;
const SERVICE_DEMAND_START: u32 = 0x0000_0003;
const SERVICE_ERROR_NORMAL: u32 = 0x0000_0001;

// ---- WinDivert protocol constants -----------------------------------------
const MAGIC_DLL: u64 = 0x4C4C_4476_6964_5724;
const MAGIC_SYS: u64 = 0x5359_5376_6964_5723;
const VERSION_MAJOR: u32 = 2;
const VERSION_MINOR: u32 = 2;
const VERSION_MAJOR_MIN: u32 = 2;

const PRIORITY_MAX: i32 = 30000;
const PRIORITY_MIN: i32 = -30000;
const FILTER_MAXLEN: usize = 256;
const FLAG_NO_INSTALL: u64 = 0x0010; // WINDIVERT_FLAG_NO_INSTALL

const MAX_PATH: usize = 260;

// ---- IOCTL codes ----------------------------------------------------------
const FILE_DEVICE_NETWORK: u32 = 0x0000_0012;
const METHOD_IN_DIRECT: u32 = 1;
const METHOD_OUT_DIRECT: u32 = 2;
const FILE_READ_DATA: u32 = 0x0001;
const FILE_WRITE_DATA: u32 = 0x0002;

const fn ctl_code(device: u32, function: u32, method: u32, access: u32) -> u32 {
    (device << 16) | (access << 14) | (function << 2) | method
}

const IOCTL_INITIALIZE: u32 =
    ctl_code(FILE_DEVICE_NETWORK, 0x921, METHOD_OUT_DIRECT, FILE_READ_DATA | FILE_WRITE_DATA);
const IOCTL_STARTUP: u32 =
    ctl_code(FILE_DEVICE_NETWORK, 0x922, METHOD_IN_DIRECT, FILE_READ_DATA | FILE_WRITE_DATA);
const IOCTL_RECV: u32 = ctl_code(FILE_DEVICE_NETWORK, 0x923, METHOD_OUT_DIRECT, FILE_READ_DATA);
const IOCTL_SEND: u32 =
    ctl_code(FILE_DEVICE_NETWORK, 0x924, METHOD_IN_DIRECT, FILE_READ_DATA | FILE_WRITE_DATA);
const IOCTL_SET_PARAM: u32 =
    ctl_code(FILE_DEVICE_NETWORK, 0x925, METHOD_IN_DIRECT, FILE_READ_DATA | FILE_WRITE_DATA);
const IOCTL_GET_PARAM: u32 = ctl_code(FILE_DEVICE_NETWORK, 0x926, METHOD_OUT_DIRECT, FILE_READ_DATA);
const IOCTL_SHUTDOWN: u32 =
    ctl_code(FILE_DEVICE_NETWORK, 0x927, METHOD_IN_DIRECT, FILE_READ_DATA | FILE_WRITE_DATA);

// ---- Wide-string helpers --------------------------------------------------
/// `\\.\WinDivert` as a NUL-terminated UTF-16 string.
fn device_path() -> [u16; 14] {
    // "\\.\WinDivert\0"
    let s = "\\\\.\\WinDivert";
    let mut buf = [0u16; 14];
    for (i, c) in s.encode_utf16().enumerate() {
        buf[i] = c;
    }
    buf
}

/// `WinDivertDriverInstallMutex` as UTF-16.
fn mutex_name() -> Vec<u16> {
    "WinDivertDriverInstallMutex\0".encode_utf16().collect()
}

/// Service / device name `WinDivert` as UTF-16.
fn service_name() -> Vec<u16> {
    "WinDivert\0".encode_utf16().collect()
}

// ---- Per-thread overlapped event ------------------------------------------
struct EventHandle(HANDLE);
impl Drop for EventHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseHandle(self.0) };
        }
    }
}
// SAFETY: the HANDLE is only ever touched on its owning thread.
thread_local! {
    static TLS_EVENT: core::cell::RefCell<Option<EventHandle>> =
        const { core::cell::RefCell::new(None) };
}

fn thread_event() -> HANDLE {
    TLS_EVENT.with(|cell| {
        let mut slot = cell.borrow_mut();
        if let Some(ev) = slot.as_ref() {
            return ev.0;
        }
        let ev = unsafe { CreateEventW(ptr::null(), 0, 0, ptr::null()) };
        let h = ev;
        *slot = Some(EventHandle(ev));
        h
    })
}

// ---- The 16-byte WINDIVERT_IOCTL union, built explicitly ------------------
#[inline]
fn ioctl_recv(addr: *const Address, addr_len_ptr: *mut u32) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0..8].copy_from_slice(&(addr as u64).to_le_bytes());
    b[8..16].copy_from_slice(&(addr_len_ptr as u64).to_le_bytes());
    b
}
#[inline]
fn ioctl_send(addr: *const Address, addr_len: u64) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0..8].copy_from_slice(&(addr as u64).to_le_bytes());
    b[8..16].copy_from_slice(&addr_len.to_le_bytes());
    b
}
#[inline]
fn ioctl_initialize(layer: u32, priority: u32, flags: u64) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0..4].copy_from_slice(&layer.to_le_bytes());
    b[4..8].copy_from_slice(&priority.to_le_bytes());
    b[8..16].copy_from_slice(&flags.to_le_bytes());
    b
}
#[inline]
fn ioctl_startup(flags: u64) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0..8].copy_from_slice(&flags.to_le_bytes());
    b
}
#[inline]
fn ioctl_shutdown(how: u32) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0..4].copy_from_slice(&how.to_le_bytes());
    b
}
#[inline]
fn ioctl_set_param(val: u64, param: u32) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0..8].copy_from_slice(&val.to_le_bytes());
    b[8..12].copy_from_slice(&param.to_le_bytes());
    b
}
#[inline]
fn ioctl_get_param(param: u32) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0..4].copy_from_slice(&param.to_le_bytes());
    b
}

/// `WinDivertIoControlEx`: a single overlapped `DeviceIoControl`.
unsafe fn io_control_ex(
    handle: HANDLE,
    code: u32,
    ioctl: &[u8; 16],
    buf: *mut c_void,
    len: u32,
    iolen: *mut u32,
    overlapped: *mut OVERLAPPED,
) -> bool {
    let mut iolen0: u32 = 0;
    let result = DeviceIoControl(
        handle,
        code,
        ioctl.as_ptr() as *const c_void,
        16,
        buf,
        len,
        &mut iolen0,
        overlapped,
    );
    if result != 0 && !iolen.is_null() {
        *iolen = iolen0;
    }
    result != 0
}

/// `WinDivertIoControl`: overlapped ioctl that waits for completion using the
/// per-thread event.
unsafe fn io_control(
    handle: HANDLE,
    code: u32,
    ioctl: &[u8; 16],
    buf: *mut c_void,
    len: u32,
    iolen: *mut u32,
) -> bool {
    let event = thread_event();
    if event.is_null() {
        return false;
    }
    let mut overlapped: OVERLAPPED = core::mem::zeroed();
    overlapped.hEvent = event;
    if !io_control_ex(handle, code, ioctl, buf, len, iolen, &mut overlapped) {
        if GetLastError() != ERROR_IO_PENDING {
            return false;
        }
        let mut iolen0: u32 = 0;
        if GetOverlappedResult(handle, &overlapped, &mut iolen0, 1) == 0 {
            return false;
        }
        if !iolen.is_null() {
            *iolen = iolen0;
        }
    }
    true
}

// ---- Driver installation --------------------------------------------------
fn use_32bit() -> bool {
    if core::mem::size_of::<*const c_void>() == 8 {
        return false;
    }
    let mut is_wow64: i32 = 0;
    if unsafe { IsWow64Process(GetCurrentProcess(), &mut is_wow64) } == 0 {
        return false;
    }
    is_wow64 == 0
}

/// Build `<dll-dir>\WinDivert{32,64}.sys` into `out` (NUL-terminated). Returns
/// the string length, or `None` on failure.
fn driver_file_name(module: HANDLE, out: &mut [u16; MAX_PATH + 1]) -> Option<()> {
    let is_32 = use_32bit();
    let sys: &str = if is_32 { "\\WinDivert32.sys" } else { "\\WinDivert64.sys" };

    let dir_len = unsafe { GetModuleFileNameW(module as _, out.as_mut_ptr(), MAX_PATH as u32) };
    if dir_len == 0 {
        return None;
    }
    // Find the last backslash.
    let mut i = dir_len as usize;
    while i > 0 && out[i] != b'\\' as u16 {
        i -= 1;
    }
    if out[i] != b'\\' as u16 {
        return None;
    }
    let sys_utf16: Vec<u16> = sys.encode_utf16().collect();
    if i + sys_utf16.len() + 1 >= MAX_PATH {
        return None;
    }
    for (k, c) in sys_utf16.iter().enumerate() {
        out[i + k] = *c;
    }
    out[i + sys_utf16.len()] = 0;
    Some(())
}

/// `WinDivertDriverInstall`: register + start the kernel service, marking it for
/// deletion so it auto-unloads when the last handle closes.
unsafe fn driver_install(module: HANDLE) -> bool {
    let mname = mutex_name();
    let mutex = CreateMutexW(ptr::null(), 0, mname.as_ptr());
    if mutex.is_null() {
        return false;
    }
    match WaitForSingleObject(mutex, INFINITE) {
        WAIT_OBJECT_0 | WAIT_ABANDONED => {}
        _ => return false,
    }

    let mut service: SC_HANDLE = ptr::null_mut();
    let manager = OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_ALL_ACCESS);
    let sname = service_name();

    if !manager.is_null() {
        service = OpenServiceW(manager, sname.as_ptr(), SERVICE_ALL_ACCESS);
        if service.is_null() {
            let mut path = [0u16; MAX_PATH + 1];
            if driver_file_name(module, &mut path).is_some() {
                service = CreateServiceW(
                    manager,
                    sname.as_ptr(),
                    sname.as_ptr(),
                    SERVICE_ALL_ACCESS,
                    SERVICE_KERNEL_DRIVER,
                    SERVICE_DEMAND_START,
                    SERVICE_ERROR_NORMAL,
                    path.as_ptr(),
                    ptr::null(),
                    ptr::null_mut(),
                    ptr::null(),
                    ptr::null(),
                    ptr::null(),
                );
                if service.is_null() && GetLastError() == ERROR_SERVICE_EXISTS {
                    service = OpenServiceW(manager, sname.as_ptr(), SERVICE_ALL_ACCESS);
                }
            }
        }
    }

    let mut success = !service.is_null();
    if !service.is_null() {
        success = StartServiceW(service, 0, ptr::null()) != 0;
        if !success {
            success = GetLastError() == ERROR_SERVICE_ALREADY_RUNNING;
        } else {
            // Auto-unload on last close.
            DeleteService(service);
        }
    }

    let err = GetLastError();
    if !manager.is_null() {
        CloseServiceHandle(manager);
    }
    if !service.is_null() {
        CloseServiceHandle(service);
    }
    ReleaseMutex(mutex);
    CloseHandle(mutex);
    SetLastError(err);
    success
}

// ---- Public FFI exports (Windows only) ------------------------------------

/// `WinDivertOpen`.
#[no_mangle]
pub unsafe extern "system" fn WinDivertOpen(
    filter: *const core::ffi::c_char,
    layer: u32,
    priority: i16,
    flags: u64,
) -> HANDLE {
    // Parameter validation.
    if layer > 4 {
        SetLastError(ERROR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    if !types::flags_valid(flags) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    if (priority as i32) < PRIORITY_MIN || (priority as i32) > PRIORITY_MAX {
        SetLastError(ERROR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }

    // Compile + analyze the filter using the tested core.
    let filter_str = match cstr_to_str(filter) {
        Some(s) => s,
        None => {
            SetLastError(ERROR_INVALID_PARAMETER);
            return INVALID_HANDLE_VALUE;
        }
    };
    let object: Vec<Filter> = match compile_to_filters(filter_str, layer) {
        Ok(o) if o.len() <= FILTER_MAXLEN => o,
        _ => {
            SetLastError(ERROR_INVALID_PARAMETER);
            return INVALID_HANDLE_VALUE;
        }
    };
    let filter_flags = analyze_filter(layer, &object);

    // Open (and if necessary install) the device.
    let path = device_path();
    let mut handle = CreateFileW(
        path.as_ptr(),
        GENERIC_READ | GENERIC_WRITE,
        0,
        ptr::null(),
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED,
        INVALID_HANDLE_VALUE,
    );
    if handle == INVALID_HANDLE_VALUE {
        let err = GetLastError();
        if err != ERROR_FILE_NOT_FOUND && err != ERROR_PATH_NOT_FOUND {
            SetLastError(err);
            return INVALID_HANDLE_VALUE;
        }
        if (flags & FLAG_NO_INSTALL) != 0 {
            SetLastError(ERROR_SERVICE_DOES_NOT_EXIST);
            return INVALID_HANDLE_VALUE;
        }
        SetLastError(0);
        if !driver_install(crate::module_handle()) {
            let mut e = GetLastError();
            if e == 0 {
                e = ERROR_OPEN_FAILED;
            }
            SetLastError(e);
            return INVALID_HANDLE_VALUE;
        }
        handle = CreateFileW(
            path.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED,
            INVALID_HANDLE_VALUE,
        );
        if handle == INVALID_HANDLE_VALUE {
            return INVALID_HANDLE_VALUE;
        }
    }

    // INITIALIZE: version handshake.
    let mut version = [0u8; 64];
    version[0..8].copy_from_slice(&MAGIC_DLL.to_le_bytes());
    version[8..12].copy_from_slice(&VERSION_MAJOR.to_le_bytes());
    version[12..16].copy_from_slice(&VERSION_MINOR.to_le_bytes());
    let bits: u32 = 8 * core::mem::size_of::<*const c_void>() as u32;
    version[16..20].copy_from_slice(&bits.to_le_bytes());
    let init = ioctl_initialize(layer, (priority as i32 + PRIORITY_MAX) as u32, flags);
    if !io_control(
        handle,
        IOCTL_INITIALIZE,
        &init,
        version.as_mut_ptr() as *mut c_void,
        64,
        ptr::null_mut(),
    ) {
        let err = GetLastError();
        CloseHandle(handle);
        SetLastError(err);
        return INVALID_HANDLE_VALUE;
    }
    let ret_magic = u64::from_le_bytes(version[0..8].try_into().unwrap());
    let ret_major = u32::from_le_bytes(version[8..12].try_into().unwrap());
    if ret_magic != MAGIC_SYS || ret_major < VERSION_MAJOR_MIN {
        CloseHandle(handle);
        SetLastError(ERROR_DRIVER_FAILED_PRIOR_UNLOAD);
        return INVALID_HANDLE_VALUE;
    }

    // STARTUP: hand the compiled filter program to the driver.
    let startup = ioctl_startup(filter_flags);
    let obj_bytes = filters_as_bytes(&object);
    if !io_control(
        handle,
        IOCTL_STARTUP,
        &startup,
        obj_bytes.as_ptr() as *mut c_void,
        obj_bytes.len() as u32,
        ptr::null_mut(),
    ) {
        let err = GetLastError();
        CloseHandle(handle);
        SetLastError(err);
        return INVALID_HANDLE_VALUE;
    }

    handle
}

/// `WinDivertRecv`.
#[no_mangle]
pub unsafe extern "system" fn WinDivertRecv(
    handle: HANDLE,
    packet: *mut c_void,
    packet_len: u32,
    recv_len: *mut u32,
    addr: *mut Address,
) -> i32 {
    let ioctl = ioctl_recv(addr, ptr::null_mut());
    io_control(handle, IOCTL_RECV, &ioctl, packet, packet_len, recv_len) as i32
}

/// `WinDivertRecvEx`.
#[no_mangle]
pub unsafe extern "system" fn WinDivertRecvEx(
    handle: HANDLE,
    packet: *mut c_void,
    packet_len: u32,
    recv_len: *mut u32,
    flags: u64,
    addr: *mut Address,
    addr_len: *mut u32,
    overlapped: *mut OVERLAPPED,
) -> i32 {
    if flags != 0 {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let ioctl = ioctl_recv(addr, addr_len);
    if overlapped.is_null() {
        io_control(handle, IOCTL_RECV, &ioctl, packet, packet_len, recv_len) as i32
    } else {
        io_control_ex(handle, IOCTL_RECV, &ioctl, packet, packet_len, recv_len, overlapped) as i32
    }
}

/// `WinDivertSend`.
#[no_mangle]
pub unsafe extern "system" fn WinDivertSend(
    handle: HANDLE,
    packet: *const c_void,
    packet_len: u32,
    send_len: *mut u32,
    addr: *const Address,
) -> i32 {
    let ioctl = ioctl_send(addr, core::mem::size_of::<Address>() as u64);
    io_control(handle, IOCTL_SEND, &ioctl, packet as *mut c_void, packet_len, send_len) as i32
}

/// `WinDivertSendEx`.
#[no_mangle]
pub unsafe extern "system" fn WinDivertSendEx(
    handle: HANDLE,
    packet: *const c_void,
    packet_len: u32,
    send_len: *mut u32,
    flags: u64,
    addr: *const Address,
    addr_len: u32,
    overlapped: *mut OVERLAPPED,
) -> i32 {
    if flags != 0 {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let ioctl = ioctl_send(addr, addr_len as u64);
    if overlapped.is_null() {
        io_control(handle, IOCTL_SEND, &ioctl, packet as *mut c_void, packet_len, send_len) as i32
    } else {
        io_control_ex(
            handle,
            IOCTL_SEND,
            &ioctl,
            packet as *mut c_void,
            packet_len,
            send_len,
            overlapped,
        ) as i32
    }
}

/// `WinDivertShutdown`.
#[no_mangle]
pub unsafe extern "system" fn WinDivertShutdown(handle: HANDLE, how: u32) -> i32 {
    let ioctl = ioctl_shutdown(how);
    io_control(handle, IOCTL_SHUTDOWN, &ioctl, ptr::null_mut(), 0, ptr::null_mut()) as i32
}

/// `WinDivertClose`.
#[no_mangle]
pub unsafe extern "system" fn WinDivertClose(handle: HANDLE) -> i32 {
    CloseHandle(handle)
}

/// `WinDivertSetParam`.
#[no_mangle]
pub unsafe extern "system" fn WinDivertSetParam(handle: HANDLE, param: u32, value: u64) -> i32 {
    let ioctl = ioctl_set_param(value, param);
    io_control(handle, IOCTL_SET_PARAM, &ioctl, ptr::null_mut(), 0, ptr::null_mut()) as i32
}

/// `WinDivertGetParam`.
#[no_mangle]
pub unsafe extern "system" fn WinDivertGetParam(
    handle: HANDLE,
    param: u32,
    value: *mut u64,
) -> i32 {
    let ioctl = ioctl_get_param(param);
    io_control(handle, IOCTL_GET_PARAM, &ioctl, value as *mut c_void, 8, ptr::null_mut()) as i32
}

// ---- helpers --------------------------------------------------------------
unsafe fn cstr_to_str<'a>(p: *const core::ffi::c_char) -> Option<&'a str> {
    if p.is_null() {
        return None;
    }
    let mut len = 0usize;
    while *p.add(len) != 0 {
        len += 1;
    }
    let bytes = core::slice::from_raw_parts(p as *const u8, len);
    core::str::from_utf8(bytes).ok()
}

fn filters_as_bytes(filters: &[Filter]) -> Vec<u8> {
    // Each WINDIVERT_FILTER is 24 bytes: word0, word1, arg[0..4] (all LE).
    let mut out = Vec::with_capacity(filters.len() * 24);
    for f in filters {
        out.extend_from_slice(&f.word0.to_le_bytes());
        out.extend_from_slice(&f.word1.to_le_bytes());
        for a in f.arg {
            out.extend_from_slice(&a.to_le_bytes());
        }
    }
    out
}
