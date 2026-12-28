# ps5-watchdog-killer

A standalone PS5 payload that neutralises the kernel level watchdog
mechanisms that otherwise terminate processes attempting cross
process memory writes, software CFI violations, or other direct
kernel patching work. The payload applies a small, auditable set of
one shot kernel text patches, then runs a self contained verification
suite that proves the defeat worked.

## Requirements

* **PlayStation 5 firmware 11.40 and 10.40 (raw `0x10400007`, regular
  retail only).** Firmware is selected at build time with `FW=1140`
  (default) or `FW=1040`; wrong firmware aborts at startup.
* **11.40:** requires byepervisor-reborn-extended TIER 1 or higher.
  The extended strike clears the WBINVD and cross control register
  intercepts that this payload's `wbinvd` coherency path relies on.
* **10.40:** requires the 10.40 extended build (NP-only strike:
  `NESTED_CTRL` 9 -> 8; WBINVD/CR0 intercepts stay armed on purpose).
  The 10.40 build uses the per-line CLFLUSH rider via the `getpid`
  syscall (sysent entry 20 = `0xE6D120` + 20*0x30) for every patch and
  never performs CR0.WP flips. T7 is enabled on 10.40: the local VMCB
  dump shows `VMCB_INTERCEPT_V4` (0x10) = `0x0000417f` on all 16 VMCBs,
  so the WBINVD intercept bit 9 is already clear without any TIER 1
  subset (no WBINVD/CR0/CR4 intercepts were changed).
* ps5-payload-sdk for the host side build.

## Status

11.40: production. 7 of 7 defeat tests passing on hardware, console
stable after deploy. See CHANGES.md for the full revision history.

10.40: **live-verified 2026-12-28** (branch `1040-support`), **14
anchored sites (6 writes + 8 read-back/verify-only) and 1 explicit
zero entry** (`#13 panic_insecure_callsites`, no site; covered by
`#5`), all backed by the 10.40 kernel dump, including both MUST write
sites (`proc_rwmem_validator` -> `FUN_007c0ee0`, `mDBG` signal delivery
-> `FUN_007c0810`). `T5`, `T6` and `T7` are enabled; live run: patches
applied=6, verified=8, skipped=1, failed=0, must-failed=0; tests 7/7
PASS, skipped=0
(`proc+0x400` is a zero scratch field in the 10.40 proc layout between
known live fields). Paired extended 10.40 carrier: `b1c510c` (includes the post-live `asid_hint` verify filter fix); extended live check: 16/16
VMCBs NP-only, `V4.WBINVD` bit9=0. No unresolved blockers remain:
`#13` has no separate site (covered by `#5`) and `#14` is verify-only
at the SYS_ptrace handler `0xA35760`.

## What it does

Each run performs three phases:

1. Privilege escalation (sandbox escape and pin to core 0).
2. Patch application. 15 candidates are iterated; each one either
   writes a few bytes of kernel text or does a read back only
   verification. On 11.40 every write is cache invalidated with a single
   wbinvd rider; on 10.40 every write uses the per-line CLFLUSH rider
   (getpid syscall 20), while T7 alone issues one wbinvd (VMCB V4 bit9
   is already clear).
3. Defeat verification. 7 escalating survival tests confirm that no
   kernel watchdog is still able to kill the loader.

Patch categories currently covered:

| Category | Patch                                        | Purpose                                             |
|----------|----------------------------------------------|-----------------------------------------------------|
| D        | `__ubsan_handle_cfi_check_fail`              | Ret early, no CFI panic                             |
| A        | `proc_rwmem_validator`                       | Return 0, no EPERM on cross process writes          |
| A        | `KERNEL_INSECURE` logger                     | Silence the anomaly logger                          |
| E        | mDBG debug signal delivery                   | Stop the subsystem that SIGKILLs anomaly processes  |
| H        | SceCpumodeWatchDog                           | Return early, no CALL + UD2 panic chain             |
| H        | cpumode_check_invariants                     | Return "ok", kill downstream UD2 sites              |

Verify only entries cover sites that may already be hooked by an
independent payload loaded before this one
(`sceSblAuthMgrSmIsLoadable2`, `sceSblServiceMailbox`, the mprotect
RWX fix, `vm_map_protect`), the CFI config DWORD at
`ktext+0x193E15C` (writable only through the still open CR0.WP flip
path, which crashes the console under the Sony sub kernel watchdog),
and a few informational offsets that the round two research pass
resolved as non existent.

## Defeat test suite

| # | Name                              | Proves                                                     |
|---|-----------------------------------|------------------------------------------------------------|
| 1 | Self signal survival              | Signal delivery path is intact                             |
| 2 | Kernel text read                  | ktext is readable via `kernel_copyout`                     |
| 3 | Kernel text write and revert      | ktext is writable in ring 0, no CFI software panic         |
| 4 | SceShellCore proc read            | Cross process `kernel_get_proc` works                      |
| 5 | SceShellCore proc scratch write   | Cross process `kernel_copyin` to another proc's struct (`proc+0x400` zero scratch u32; live PASS on 10.40) |
| 6 | DMAP write to SceShellCore user VA| Exact the cross-process DMAP trigger: page walk + proc_phys_copyin       |
| 7 | WBINVD direct execution           | WBINVD bit 9 clear in VMCB (`V4=0x417f` on 10.40; TIER 1 on 11.40) |

A clean 11.40 run prints (10.40 live run reports `applied=6 verified=8
skipped=1 failed=0` because #14 is an anchored verify-only entry):

```
=== Test summary ===
[WK]   total   = 7
[WK]   passed  = 7
[WK]   failed  = 0
[WK]   skipped = 0

=== Watchdog Killer final report ===
[WK] Patches: total=15 applied=6 verified=7 skipped=2 failed=0
[WK] Tests:   total=7 passed=7 failed=0 skipped=0
[+] RESULT: watchdog neutralized + defeat suite PASSED
[+] done
```

## Build

A PS5 payload SDK checkout is required. Point `PS5_PAYLOAD_SDK` at
it before invoking `make`:

```
make PS5_PAYLOAD_SDK=/path/to/ps5-payload-sdk            # 11.40 (default)
make PS5_PAYLOAD_SDK=/path/to/ps5-payload-sdk FW=1040    # 10.40
```

Output: `watchdog-killer.elf` (FW=1140) or
`watchdog-killer-1040.elf` (FW=1040).

### 10.40 offset table (`include/offsets_1040.h`)

Non-zero entries are backed by local 10.40 dump evidence
(`dumps/kernel_text_1040_w32.bin`, RVA = file offset):

* `cfi_check_fail` 0x48CF00 (string xref `cfi_check_fail` @0x48cf68;
  same as loader `KERNEL_CFI_CHECK`) — ret early.
* `proc_rwmem_validator` 0x7C0EE0 (`FUN_007c0ee0`): target-proc
  permission check on the mDBG rwmem path (called by `FUN_007c0f60`,
  `FUN_007c0d00`, `FUN_007c0d40`, `FUN_007c17f0` before `debug_rwmem`).
  It resolves the target proc via `FUN_005612b0(pid)` and rejects it
  unless a debug authid or `FUN_00627370()` passes. Patch is a 5-byte
  tail-jump to `FUN_005612b0` (pfind), keeping the proc-pointer ABI and
  bypassing the authid restriction (`e9 cb 03 da ff`).
* `insecure_logger` 0x55D1D0 (`[KERNEL][INSECURE]` string xref @0x55d20a)
  — `xor rax,rax; ret`.
* `mDBG_signal_delivery` 0x7C0810 (`FUN_007c0810`): string
  `mDBG: Sending signal(pid: %d, tid: %d, signo: 0x%x)` @0x104402d,
  unique lea xref 0x7c0965 — `xor rax,rax; ret`.
* `SceCpumodeWatchDog` 0x715370 (`SceCpumodeWatchDog` string xref
  @0x71537a; loop calls 0x715450) — ret early.
* `cpumode_check_invariants` 0x715450 (`cpumode_check_invariants ...`
  string xrefs @0x71555d..0x715654) — `xor rax,rax; ret`.
* `gc_initialize_watchdog` 0x52CFC0 (`gc_initialize_watchdog` /
  `SceGcWatchdog` string xrefs) — verify-only.

Verify-only / non-MUST entries on 10.40:

* `cfi_mode_is_fatal` — `FUN_00b033d0` (`0xB033D0`, 19 B) loads
  `DAT_018bb994` and returns `value == 4`; called by `FUN_0048cf00`
  at `0x48cf10/0x48cf22`; maps to 11.40 `0xB77BB0` (delta `0x747E0`);
  inline check `cmp byte [0x1a3918f],0` @ `0x48CF19` remains inside
  `FUN_0048cf00`; read-back only.
* `cfi_config_dword` — 10.40 kernel-type/config DWORD at `0x18BB994`
  (dump value `1`=CEX; `00b03450` names values 1..5 as CEX/TestKit/
  DevKit/DevKit Intdev/CRONOS CEX; `0xB033D0` tests `==4`); maps to
  11.40 `0x193E15C` (delta `0x827C8`); read-back only (size 4).
* `vm_map_protect` — `FUN_00317b30` (`0x317B30`, contains
  `[KERNEL] mprotect: page table exhausted` xrefs at `0x318053`/
  `0x31824d`); verify-only.
* `sceSblAuthMgrSmIsLoadable2` — `FUN_0037eea0` (`0x37EEA0`, string
  `_sceSblAuthMgrSmIsLoadable2` xrefs `0x37efe4`/`0x37f007`);
  verify-only.
* `sceSblServiceMailbox` — `FUN_005c7380` (`0x5C7380`, validates
  `<=0x200` and calls SBL mailbox `FUN_007c8140`); verify-only.
* `mprotect_check` — `0x317D6D` = `FUN_00317b30 + 0x23D`: `test dx,si`
  @0x317D6A / `jne 0x318e8b` @0x317D6D, matching 11.40 verify-only
  `0x3741BD` = `vm_map_protect 0x373F80 + 0x23D`; verify-only.

Verify-only entries also include:

* `p_canptrace_debug` — `0xA35760` (`SYS_ptrace=26` per SDK
  `sys/syscall.h`; sysent entry 26 thunk `0x2B53A8` -> handler
  `0xA35760`). Handler calls privilege gate `0xADC5F0(priv=0x2A7)` and
  worker `0xA35A00`; worker checks visibility via `0x2F3BF0`/`0x2F5EB0`;
  no standalone p_canptrace symbol/string -> verify-only handler
  readback.

`#13 panic_insecure_callsites` is the only remaining offset-0 entry:
there is no separate site (single INSECURE xref is inside `#5`).
`must-blocked=0` on 10.40.

## Deploy

The payload must run after byepervisor-reborn-extended. Cold boot
first, then:

```
nc <ps5-ip> 9021 < byepervisor_reborn.elf
```

Complete one full rest mode cycle so the extended strike applies to
every live VMCB. When it returns "ALL OK (16/16 VMCBs ...)" the
hypervisor side of the stack is in place. Then:

```
nc <ps5-ip> 9021 < watchdog-killer.elf
```

Each run reports per patch BEFORE bytes, the write path taken, and a
per patch OK or FAIL line. The verification suite runs afterwards
with per test banners.

## Dependencies

* [byepervisor-reborn-extended](https://github.com/tidewell/byepervisor-reborn-extended)
  `1040-support` branch for 10.40 (NP-only strike, no TIER clear needed:
  VMCB `V4=0x417f` already has WBINVD bit9 clear) or extended 11.40 at
  tier 1 or higher (for 11.40 WBINVD rider). A vanilla 11.40 Reborn
  payload VMEXITs on wbinvd and may deadlock.
* ps5-payload-sdk for the host side build.

## What this payload does not do

* No persistence across reboots. A cold boot returns the kernel to
  its shipped state and the full byepervisor plus watchdog-killer
  sequence must be repeated.
* 10.40 uses the CLFLUSH rider for all patches (not `wbinvd`); T7 does
  issue one `wbinvd` because the 10.40 VMCB dump shows WBINVD bit 9 is
  already clear (`VMCB_INTERCEPT_V4=0x0000417f`). CR0.WP flip paths
  remain unavailable, and the 10.40 extended strike stays NP-only.
* No CR0.WP flip. Sony has a sub kernel watchdog, not yet located,
  that panics the console on any CR0.WP mutation even inside an
  atomic ring 0 stub. The one patch that would need it
  (`cfi_config_dword`: 11.40 `ktext+0x193E15C`, 10.40 `ktext+0x18BB994`)
  is downgraded to read back; patch #1 (`handle_cfi_check_fail` ret
  early) covers the same CFI defeat through the software path.

## Repository layout

```
include/            headers (tests, patches, offsets_1140, wk_log, clflush)
main.c              entry point, firmware guard, wire together steps
kutil.c             kernel RW wrappers + cross process DMAP primitives
patches.c           iterate the patch table, write + verify each entry
tests.c             the seven defeat tests
clflush.c           sys_getppid stub rider: CLFLUSH, WBINVD, CR0 toggles
```

## Operational notes

* Failed strikes print per patch hex dumps and a `BAD` line. A
  `must-failed = 0` footer means every MUST class patch landed.
* The payload leaves the hypervisor intact. The byepervisor side has
  its own verify step.
* On a subsequent deploy without a cold boot, patch #1's guard byte
  (`0xC3` at `ktext+0x48CF00` on 10.40 / `0x4EC9A0` on 11.40) makes
  the payload skip the patch-write phase and run only the verification
  suite; a cold boot is required to exercise patch application again.

## License

GPLv3.

## Credits

* Byepervisor Reborn (upstream) and byepervisor-reborn-extended
  (the extended VMCB strike that this payload requires).
* PS5 developer community: psdevwiki.com/ps5, fail0verflow,
  SpecterDev, flatz, ChendoChap, John Tornblom and others whose
  kernel reverse engineering work made the offset tables possible.
