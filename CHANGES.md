# watchdog-killer release notes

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
