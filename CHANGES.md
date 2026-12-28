# watchdog-killer release notes

## 1040-support (10.40 port, static-only)

* Build with `FW=1040` produces `watchdog-killer-1040.elf` (raw
  0x10400007, regular retail only); `FW=1140` default output and 11.40
  behavior are unchanged.
* 10.40 extended target is NP-only (NESTED_CTRL 9 -> 8). 10.40 patches
  use the per-line CLFLUSH rider via sysent entry 20 = getpid
  (`ktext + 0xE6D120`).  No CR0.WP path exists on 10.40.
* MUST #4 `proc_rwmem_validator` -> `FUN_007c0ee0` (0x7C0EE0), 5-byte
  tail-jump to `FUN_005612b0` pfind (0x5612B0, `E9 CB 03 DA FF`):
  10.40 target-proc permission validator on the mDBG rwmem path
  (`007c0f60`/`007c0d00`/`007c0d40`/`007c17f0` before `debug_rwmem`).
* MUST #6 `mDBG_signal_delivery` -> `FUN_007c0810` (0x7C0810),
  `xor rax,rax; ret`: string `mDBG: Sending signal(pid: %d, tid: %d,
  signo: 0x%x)` @0x104402d, lea xref 0x7c0965.
* Other anchored 10.40 sites: cfi_check_fail 0x48CF00, insecure logger
  0x55D1D0, SceCpumodeWatchDog 0x715370, cpumode_check_invariants
  0x715450, gc_initialize_watchdog 0x52CFC0 (verify-only),
  vm_map_protect 0x317B30 (verify-only), sceSblAuthMgrSmIsLoadable2
  0x37EEA0 (verify-only), sceSblServiceMailbox 0x5C7380 (verify-only),
  cfi_mode_is_fatal 0xB033D0 (FUN_00b033d0, kernel type ==4),
  cfi_config_dword 0x18BB994 (DAT_018bb994 kernel type, dump 1=CEX;
  values 1..5 named CEX/TestKit/DevKit/DevKit Intdev/CRONOS CEX),
  mprotect_check 0x317D6D (FUN_00317b30+0x23D, matching 11.40
  0x3741BD = vm_map_protect+0x23D). `must-blocked=0`.
* T5/T6/T7 enabled. T5 uses `proc+0x400`; live 10.40 dump shows
  +0x3f0..+0x45f all zero, and the 2026-12-28 live run passed write,
  readback and restore. T7: `dumps/hv/hv1040.bin` at PA
  0x62a57000+i*0x2000 has `VMCB_INTERCEPT_V4` (0x10) = 0x0000417f on
  all 16 VMCBs, so WBINVD bit 9 is already clear; `wk_wbinvd_global()`
  runs on 10.40 via the getpid rider.
* Makefile: header dependency (`include/*.h`) added, `clean` removes
  both ELFs, and unsupported `FW` values abort at make time.
* Re-run guard now verifies every MUST byte signature (not only patch #1);
  partial prior runs fall through to full patch application. A failed
  patch phase skips defeat tests; `#13` remains the only unresolved
  skip; T4 fails on p_pid mismatch; 10.40 rider logs use getpid wording.
* `p_canptrace_debug` anchored verify-only 0xA35760: real `SYS_ptrace=26`
  (SDK `sys/syscall.h`) sysent 26 thunk 0x2B53A8 -> handler 0xA35760;
  calls priv gate 0xADC5F0(0x2A7) and worker 0xA35A00, which checks
  visibility via 0x2F3BF0/0x2F5EB0. No standalone p_canptrace symbol.
  Only remaining offset-0 entry is `#13 panic_insecure_callsites`
  (covered by #5, no separate site). `cfi_config_dword`/`cfi_mode_is_fatal` now anchor
  the 10.40 kernel-type DWORD 0x18BB994 and FUN_00b033d0 (verify-only).
* Final status: 15 entries = **14 anchored (6 write + 8
  read-back/verify-only) + 1 zero** (`#13 panic_insecure_callsites`,
  no separate site; covered by `#5`). `T5`/`T6`/`T7` enabled. Paired `byepervisor-reborn-extended` 10.40 carrier:
  `b1c510c`.
* Live 10.40 run (2026-12-28): extended strike verified 16/16 VMCBs
  NP-only with `V4.WBINVD` bit9=0; watchdog patches applied=6,
  verified=8, skipped=1, failed=0, must-failed=0; tests 7/7 PASS,
  skipped=0 (T5/T6/T7 included).

## v1.0 (production)

* First release numbered as a product rather than a bisect iteration.
* Cache flush path switched from the per-line CLFLUSH rider to a
  single `wbinvd` instruction via `wk_wbinvd_global`. Depends on
  [byepervisor-reborn-extended-1140](https://github.com/tidewell/byepervisor-reborn-extended-1140)
  tier 1 or higher having cleared the WBINVD intercept across all 16
  VMCBs. T7 verifies the direct execution on hardware; empirically
  confirmed on PS5 FW 11.40.
* Added defeat test T7 (WBINVD direct execution survival).
* Re-apply guard: the loader checks the first byte at
  `ktext + 0x4EC9A0` and skips the patch application phase if it is
  already `0xC3`. The defeat suite still runs. A re-deploy on the
  same boot will therefore not rewrite the same bytes nor poke the
  cpumode companion stubs mid-flight.
* Banner rewritten to name the extended HV dependency up front.

## v0.10

* Added T7 (WBINVD direct execution test) as an isolated test that
  runs its own rider init/finish. Loader survival on this test is
  what empirically justified the v1.0 switch from CLFLUSH loop to
  `wbinvd`.

## v0.9

* Patch #3 (`cfi_config_dword`) downgraded to `WK_READ_BACK`
  permanently after several deploys confirmed that any CR0.WP flip -
  split or atomic one-shot stub - crashes the whole console. A sub
  kernel watchdog (not yet located, suspected to be AMD PSP or SMM)
  terminates the system within nanoseconds of the write. Patch #1
  (`handle_cfi_check_fail` ret early) already covers the CFI defeat
  through the software path, so the downgrade does not affect
  functional coverage.
* Added patch #10 (`cpumode_watchdog` ret early) at `ktext+0x77A960`.
* Added patch #15 (`cpumode_check_invariants` return ok) at
  `ktext+0x77AA40`.
* TBD #13 (`panic_insecure_callsites`) resolved as non-existent in
  round-2 research; the single INSECURE xref is already covered by
  patch #5.
* TBD #14 (`p_canptrace_debug`) deferred; requires a sysent-table
  walk that is out of scope for a string/xref based pass.

## v0.8

* Added cpumode_watchdog and cpumode_check_invariants patches from
  round-2 research in a single deploy.

## v0.7

* Fix `WK_HOOK_PATCH_SIZE` regression. CLFLUSH / WBINVD stubs reverted
  to 16 bytes (the small stub slot). The 64-byte scratch is reserved
  only for the atomic CR0.WP write stub to cover both imm64 operands.

## v0.6

* Attempted atomic one-shot CR0.WP write stub (save CR0, clear WP,
  write dword, restore CR0, ret - all within one `getppid()` call).
  Crashed the console: the suspected sub kernel watchdog panics on
  CR0.WP mutation faster than our stub returns.

## v0.5

* Attempted split CR0.WP flip (clear via stub, then kernel_copyin,
  then set via stub). Loader killed between the two syscalls.

## v0.4

* Added `WK_WRITE_DWORD_IOMMU` / `WK_WRITE_BYTES_IOMMU` patch kinds.
  Patch #3 retried through `kernel_iommu_copyin` and returned -1
  because kdata is not mapped through the IOMMU device page tables.

## v0.3

* Added defeat test T6 (DMAP write to a real SceShellCore user VA).
  This is the exact cross-proc DMAP write that was previously observed to kill a loader process: a
  page-walk followed by `proc_phys_copyin`. T6 passing is what
  confirms the the prior loader-kill scenario is no longer reproducible.
* Added cross-process DMAP primitives to `kutil` (`wk_proc_cr3_and_dmap`,
  `wk_proc_virt2phys`, `wk_proc_phys_copyin`, `wk_proc_phys_copyout`).

## v0.2

* Patch #3 downgraded to `WK_READ_BACK` after v0.1 panicked on
  write. First time the CR0.WP enforcement on kdata was observed.

## v0.1

* Initial 14 candidate patch table and 5 defeat tests (T1-T5).
  Patch #3 attempted via plain `kernel_copyin`, which kernel-paniced
  because FreeBSD marks the kdata .rodata page RW=0 and ring 0
  respects that when CR0.WP=1.
