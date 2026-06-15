# WinDivert — Rust reimplementation (v2.2.0)

A faithful, idiomatic **Rust** rewrite of the user-mode **WinDivert** DLL
(`WinDivert.dll` / `libwindivert`), targeting upstream **v2.2.0**.

It preserves the upstream **C ABI exactly** (all 30 exports from
`windivert.def`, identical struct layouts, identical filter byte-code) and is
intended as a **drop-in replacement** for the user-mode library. It talks to the
unmodified, separately-shipped WinDivert **kernel driver** (`WinDivert64.sys` /
`WinDivert32.sys`) — the driver is *not* part of this project and is not
reimplemented.

> Source provenance: the project was reconstructed against the canonical
> upstream **WinDivert v2.2.0** C sources (github.com/basil00/WinDivert). The
> `WinDivert-master.zip` intended for this session did not arrive in the
> workspace, so the official upstream tree was used as the reference instead. If
> your local copy differs, diff against it before relying on byte-level parity.

## What it is (and isn't)

* **Is**: the user-mode half — packet parsing, checksums, the seeded hash, IP
  address parse/format, the full filter-language compiler/executor/serializer,
  and the Windows device-handle + driver-install logic.
* **Isn't**: the kernel driver. WinDivert's actual packet interception lives in
  the signed `.sys` driver, which is unchanged and must be present at runtime.

## Layout

```
src/
  lib.rs            FFI surface: DllMain + the 21 portable helper exports
  types.rs          Layer/Event/Param enums, flags, IP-proto constants
  byteorder.rs      ntoh*/hton*/byteswap128
  wire.rs           offset-based network-field readers (endian-independent)
  header.rs         #[repr(C)] IP/IPv6/ICMP/TCP/UDP header views
  address.rs        #[repr(C)] WINDIVERT_ADDRESS (80 bytes) + bitfields
  packet.rs         ParsePacketEx port (offset walker)
  checksum.rs       CalcChecksums + DecrementTTL
  hash.rs           seeded xxHash port
  ipaddr.rs         IPv4/IPv6 parse + format (with :: compression)
  filter/
    device.rs       24-byte WINDIVERT_FILTER + field/test/result constants
    compile.rs      tokenize -> parse -> simplify -> flatten -> emit; FormatFilter
    exec.rs         ExecuteFilter port (1=accept/0=reject/-1=error)
    serialize.rs    @WinDiv_ base-32 (de)serialization
    analyze.rs      CondExecFilter + AnalyzeFilter (startup flags)
    mod.rs          EvalFilter end-to-end glue
  sys/mod.rs        #[cfg(windows)] I/O backend: Open/Recv/Send/.../driver install
windivert.def       export list handed to the MSVC linker
build.rs            feeds windivert.def to link.exe on MSVC
```

## Verification status — please read

This matters; the two halves have very different levels of assurance.

**Verified on this (Linux) host — `cargo test` green, 52/52:**
the **entire platform-independent core**. The filter compiler, executor,
serializer/deserializer, formatter, and analyzer; checksums; the hash; and
packet/IP-address parsing all compile and pass unit tests, including
compile→execute and serialize/format round-trips. This is the bulk of the
library's logic and the part most likely to harbour subtle bugs, and it is
covered.

**Verified on Windows against a real WinDivert 2.2 driver:**
`src/sys/mod.rs` (the Windows I/O layer: device open, the version handshake,
the STARTUP filter download, plus on-demand driver handling) has now been built
with the `x86_64-pc-windows-gnu` toolchain and exercised as a drop-in
`WinDivert.dll` by a third-party application against the stock signed
`WinDivert64.sys` (v2.2). `WinDivertOpen` succeeds at both the SOCKET and
NETWORK layers, the driver accepts the compiled filter programs, and live
capture runs. One bug surfaced during this bring-up and was fixed: a
single-hex-digit typo in the `WINDIVERT_MAGIC_DLL` constant that failed the
driver's INITIALIZE handshake (`ERROR_INVALID_PARAMETER`). A second latent
defect found by inspection — `WINDIVERT_FLAG_NO_INSTALL` defined as `0x0008`
instead of `0x0010` — was also corrected.

Note this confirms the SOCKET and NETWORK code paths specifically. The
FLOW/REFLECT layers, the `RecvEx`/`SendEx` overlapped paths, and fresh driver
*installation* (as opposed to opening an already-present driver) have not been
separately exercised and may still warrant testing.

## Building (on Windows)

Requires a Windows host with the MSVC (or mingw) Rust toolchain.

```powershell
cargo build --release
# -> target\release\WinDivert.dll
```

`build.rs` passes `windivert.def` to `link.exe` so the x86 build also exports
undecorated `stdcall` names (matching the documented ABI). Place the resulting
`WinDivert.dll` next to the matching `WinDivert64.sys` / `WinDivert32.sys`
driver, exactly as upstream expects. The DLL installs/starts the driver on the
first `WinDivertOpen` (administrator rights required), and marks the service for
deletion so it auto-unloads when the last handle closes.

The crate also builds as a normal `rlib` on any platform, which is what makes
the core unit-testable off-Windows:

```bash
cargo test --lib      # 52 passing on Linux/macOS
```

## Intentional differences from upstream

These are deliberate and documented; none affect packet-path correctness:

* **`WinDivertHelperFormatFilter`** is a pragmatic, fully-parenthesised
  pretty-printer derived from the parsed AST. Upstream's optional
  optimizer/decompiler passes (`CoalesceAndOr`, `CoalesceExpr`, `DecompileTest`)
  are **not** reproduced, so the exact formatted text can differ from upstream's
  minimised form. The output is always semantically equivalent and re-parseable;
  this is covered by format→recompile round-trip tests.
* **`RegisterEventSource`** (writing an EventLog registry key during driver
  install) is omitted. Upstream itself treats this as best-effort and ignores
  its failures; it is not required for operation.
* The IPv6 helper byte-order (`...IPv6Address`, parse/format) follows the
  library's internal 128-bit convention, validated by round-trip tests rather
  than against upstream's raw word layout.

## License

WinDivert is dual-licensed **LGPL-3.0+ / GPL-2.0+**; this reimplementation keeps
the same terms. See `LICENSE`.
