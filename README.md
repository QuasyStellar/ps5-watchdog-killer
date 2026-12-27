# ps5-watchdog-killer

A standalone PS5 payload that neutralises the kernel level watchdog
mechanisms that otherwise terminate processes attempting cross
process memory writes, software CFI violations, or other direct
kernel patching work. The payload applies a small, auditable set of
one shot kernel text patches, then runs a self contained verification
suite that proves the defeat worked.

## Requirements

* **PlayStation 5 firmware 11.40 only.** The symbol tables, offsets
  and strike bitmasks in this build were derived from a single
  firmware. The loader refuses to start on any other version.
* **[byepervisor-reborn-extended-1140](https://github.com/tidewell/byepervisor-reborn-extended-1140)
  tier 1 or higher must be deployed first.** The extended
  hypervisor strike clears the WBINVD and cross control register
  intercepts that this payload's cache coherency path relies on.
  A vanilla Reborn deploy will VMEXIT on the `wbinvd` rider and
  may deadlock.
* ps5-payload-sdk for the host side build.

## Status

Production. 7 of 7 defeat tests passing on hardware, console stable
after deploy. See CHANGES.md for the full revision history.

## What it does

Each run performs three phases:

1. Privilege escalation (sandbox escape and pin to core 0).
2. Patch application. 15 candidates are iterated; each one either
   writes a few bytes of kernel text or does a read back only
   verification. Every write is cache invalidated with a single
   wbinvd rider so the patched instructions become visible to I-fetch
   on every core immediately.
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

Verify only entries cover the HyperStuff hooked sites
(`sceSblAuthMgrSmIsLoadable2`, `sceSblServiceMailbox`), the HyperStuff
mprotect RWX fix, `vm_map_protect`, the CFI config DWORD at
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
| 5 | SceShellCore proc scratch write   | Cross process `kernel_copyin` to another proc's struct     |
| 6 | DMAP write to SceShellCore user VA| Exact phase 27 trigger: page walk + proc_phys_copyin       |
| 7 | WBINVD direct execution           | TIER 1 WBINVD intercept off actually works in the guest    |

A clean run prints:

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
make PS5_PAYLOAD_SDK=/path/to/ps5-payload-sdk
```

Output: `watchdog-killer.elf`.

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

* [byepervisor-reborn-extended](https://github.com/tidewell/byepervisor-reborn-extended-1140)
  at tier 1 or higher. The WBINVD rider in watchdog-killer assumes
  the WBINVD intercept is cleared in all 16 VMCBs. A vanilla Reborn
  payload will VMEXIT on wbinvd and may deadlock.
* ps5-payload-sdk for the host side build.

## What this payload does not do

* No persistence across reboots. A cold boot returns the kernel to
  its shipped state and the full byepervisor plus watchdog-killer
  sequence must be repeated.
* No CR0.WP flip. Sony has a sub kernel watchdog, not yet located,
  that panics the console on any CR0.WP mutation even inside an
  atomic ring 0 stub. The one patch that would need it
  (`cfi_config_dword` at `ktext+0x193E15C`) is downgraded to read
  back; patch #1 (`handle_cfi_check_fail` ret early) covers the same
  CFI defeat through the software path.
* No HyperStuff integration. The patches here live in a self
  contained loader so they can be validated independently. Porting
  the production set into HyperStuff's kmod_loader is planned once
  the fPKG path on top of them is proven.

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
* On a subsequent deploy without a cold boot the payload still runs
  cleanly; already applied byte sequences are overwritten with the
  same values.

## License

GPLv3.

## Credits

* Byepervisor Reborn (upstream) and byepervisor-reborn-extended
  (the extended VMCB strike that this payload requires).
* PS5 developer community: psdevwiki.com/ps5, fail0verflow,
  SpecterDev, flatz, ChendoChap, John Tornblom and others whose
  kernel reverse engineering work made the offset tables possible.
