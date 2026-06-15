//! Computation of the startup `filter_flags` value passed to the driver, ported
//! from `WinDivertAnalyzeFilter` / `WinDivertCondExecFilter`.
//!
//! `cond_exec_filter` is an abstract interpreter: under the assumption
//! `field == arg`, it returns `false` for a definite reject and `true` for
//! "maybe accept". `analyze_filter` probes the program with several assumptions
//! to derive the conservative direction/protocol/event flags.

use crate::filter::device::*;

// Layer constants.
const LAYER_NETWORK: u32 = 0;
const LAYER_NETWORK_FORWARD: u32 = 1;
const LAYER_FLOW: u32 = 2;
const LAYER_SOCKET: u32 = 3;
const LAYER_REFLECT: u32 = 4;

// Event constants.
const EVENT_FLOW_DELETED: u32 = 2;
const EVENT_SOCKET_BIND: u32 = 3;
const EVENT_SOCKET_CONNECT: u32 = 4;
const EVENT_SOCKET_LISTEN: u32 = 5;
const EVENT_SOCKET_ACCEPT: u32 = 6;
const EVENT_SOCKET_CLOSE: u32 = 7;

// Flag constants (WINDIVERT_FILTER_FLAG_*).
pub const FLAG_INBOUND: u64 = 0x0000000000000010;
pub const FLAG_OUTBOUND: u64 = 0x0000000000000020;
pub const FLAG_IP: u64 = 0x0000000000000040;
pub const FLAG_IPV6: u64 = 0x0000000000000080;
pub const FLAG_EVENT_FLOW_DELETED: u64 = 0x0000000000000100;
pub const FLAG_EVENT_SOCKET_BIND: u64 = 0x0000000000000200;
pub const FLAG_EVENT_SOCKET_CONNECT: u64 = 0x0000000000000400;
pub const FLAG_EVENT_SOCKET_LISTEN: u64 = 0x0000000000000800;
pub const FLAG_EVENT_SOCKET_ACCEPT: u64 = 0x0000000000001000;
pub const FLAG_EVENT_SOCKET_CLOSE: u64 = 0x0000000000002000;

/// `WinDivertCondExecFilter`: returns `false` only if the program is a definite
/// reject under the assumption `field == arg`.
pub fn cond_exec_filter(filter: &[Filter], field: u32, arg: u32) -> bool {
    let length = filter.len();
    if length == 0 {
        return true;
    }
    let mut result = vec![false; length];

    for ip in (0..length).rev() {
        let f = &filter[ip];

        let result_succ = match f.success() {
            RESULT_ACCEPT => true,
            RESULT_REJECT => false,
            s => {
                let s = s as usize;
                if s > ip && s < length {
                    result[s]
                } else {
                    true
                }
            }
        };
        let result_fail = match f.failure() {
            RESULT_ACCEPT => true,
            RESULT_REJECT => false,
            fl => {
                let fl = fl as usize;
                if fl > ip && fl < length {
                    result[fl]
                } else {
                    true
                }
            }
        };

        if result_succ && result_fail {
            result[ip] = true;
        } else if !result_succ && !result_fail {
            result[ip] = false;
        } else if f.field() == field {
            if f.neg() || f.arg[1] != 0 || f.arg[2] != 0 || f.arg[3] != 0 {
                result[ip] = true;
            } else {
                let a0 = f.arg[0];
                let result_test = match f.test() {
                    TEST_EQ => arg == a0,
                    TEST_NEQ => arg != a0,
                    TEST_LT => arg < a0,
                    TEST_LEQ => arg <= a0,
                    TEST_GT => arg > a0,
                    TEST_GEQ => arg >= a0,
                    _ => {
                        result[ip] = true;
                        continue;
                    }
                };
                result[ip] = if result_test { result_succ } else { result_fail };
            }
        } else {
            result[ip] = true;
        }
    }

    result[0]
}

/// `WinDivertAnalyzeFilter`: derive the startup flag set for `layer`.
pub fn analyze_filter(layer: u32, filter: &[Filter]) -> u64 {
    let mut flags: u64 = 0;

    // Definite-false filter? (assume zero==0, which always holds)
    if !cond_exec_filter(filter, FIELD_ZERO, 0) {
        return 0;
    }

    if layer == LAYER_NETWORK || layer == LAYER_NETWORK_FORWARD {
        // Inbound-only?
        let mut result = cond_exec_filter(filter, FIELD_INBOUND, 1);
        if result {
            result = cond_exec_filter(filter, FIELD_OUTBOUND, 0);
        }
        if result {
            flags |= FLAG_INBOUND;
        }

        // Outbound-only?
        let mut result = cond_exec_filter(filter, FIELD_OUTBOUND, 1);
        if result {
            result = cond_exec_filter(filter, FIELD_INBOUND, 0);
        }
        if result {
            flags |= FLAG_OUTBOUND;
        }
    }

    if layer != LAYER_REFLECT {
        // IPv4?
        let mut result = cond_exec_filter(filter, FIELD_IP, 1);
        if result {
            result = cond_exec_filter(filter, FIELD_IPV6, 0);
        }
        if result {
            flags |= FLAG_IP;
        }

        // IPv6?
        let mut result = cond_exec_filter(filter, FIELD_IPV6, 1);
        if result {
            result = cond_exec_filter(filter, FIELD_IP, 0);
        }
        if result {
            flags |= FLAG_IPV6;
        }
    }

    match layer {
        LAYER_FLOW => {
            if cond_exec_filter(filter, FIELD_EVENT, EVENT_FLOW_DELETED) {
                flags |= FLAG_EVENT_FLOW_DELETED;
            }
        }
        LAYER_SOCKET => {
            if cond_exec_filter(filter, FIELD_EVENT, EVENT_SOCKET_BIND) {
                flags |= FLAG_EVENT_SOCKET_BIND;
            }
            if cond_exec_filter(filter, FIELD_EVENT, EVENT_SOCKET_CONNECT) {
                flags |= FLAG_EVENT_SOCKET_CONNECT;
            }
            if cond_exec_filter(filter, FIELD_EVENT, EVENT_SOCKET_CLOSE) {
                flags |= FLAG_EVENT_SOCKET_CLOSE;
            }
            if cond_exec_filter(filter, FIELD_EVENT, EVENT_SOCKET_LISTEN) {
                flags |= FLAG_EVENT_SOCKET_LISTEN;
            }
            if cond_exec_filter(filter, FIELD_EVENT, EVENT_SOCKET_ACCEPT) {
                flags |= FLAG_EVENT_SOCKET_ACCEPT;
            }
        }
        _ => {}
    }

    flags
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filter::compile::compile_to_filters;

    #[test]
    fn outbound_only() {
        let f = compile_to_filters("outbound and tcp", LAYER_NETWORK).unwrap();
        let flags = analyze_filter(LAYER_NETWORK, &f);
        assert_eq!(flags & FLAG_OUTBOUND, FLAG_OUTBOUND);
        assert_eq!(flags & FLAG_INBOUND, 0);
    }

    #[test]
    fn inbound_only() {
        let f = compile_to_filters("inbound", LAYER_NETWORK).unwrap();
        let flags = analyze_filter(LAYER_NETWORK, &f);
        assert_eq!(flags & FLAG_INBOUND, FLAG_INBOUND);
        assert_eq!(flags & FLAG_OUTBOUND, 0);
    }

    #[test]
    fn both_directions() {
        let f = compile_to_filters("tcp", LAYER_NETWORK).unwrap();
        let flags = analyze_filter(LAYER_NETWORK, &f);
        // tcp matches both directions, so both flags set.
        assert_eq!(flags & FLAG_INBOUND, FLAG_INBOUND);
        assert_eq!(flags & FLAG_OUTBOUND, FLAG_OUTBOUND);
    }

    #[test]
    fn ipv4_only() {
        let f = compile_to_filters("ip", LAYER_NETWORK).unwrap();
        let flags = analyze_filter(LAYER_NETWORK, &f);
        assert_eq!(flags & FLAG_IP, FLAG_IP);
        assert_eq!(flags & FLAG_IPV6, 0);
    }

    #[test]
    fn false_filter_zero_flags() {
        let f = compile_to_filters("false", LAYER_NETWORK).unwrap();
        assert_eq!(analyze_filter(LAYER_NETWORK, &f), 0);
    }
}
