/*
 * Copyright (C) 2026 tidewell
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Minimal kernel RW wrappers for watchdog-killer.
 * Uses ps5-payload-sdk's kernel_copyin/kernel_copyout which operate
 * after privilege escalation.
 */
#ifndef WK_KUTIL_H
#define WK_KUTIL_H

#include <stdint.h>
#include <stddef.h>

int  kread(uint64_t kaddr, void *dst, size_t len);
int  kwrite(uint64_t kaddr, const void *src, size_t len);
/* IOMMU-backed write: bypasses the CPU MMU/CR0.WP so we can touch
 * guest-level RW=0 pages (e.g. CFI config DWORD in kdata .rodata).
 * Research confirmed byepervisor leaves NPT fully open, but FreeBSD
 * page tables still mark kdata read-only; IOMMU path goes through the
 * device page tables which carry no RW bit, hence no #PF on write. */
int  kwrite_iommu(uint64_t kaddr, const void *src, size_t len);
uint8_t  kread8(uint64_t kaddr);
uint32_t kread32(uint64_t kaddr);
uint64_t kread64(uint64_t kaddr);
void     kwrite8(uint64_t kaddr, uint8_t v);
void     kwrite32(uint64_t kaddr, uint32_t v);
void     kwrite64(uint64_t kaddr, uint64_t v);

/* Hex-dump N bytes of kernel memory for diagnostics. */
void khexdump(const char *label, uint64_t kaddr, size_t len);

/*
 * Elevate privileges: authid, root vnode, uid=0, caps.
 * Copied minimally from HyperStuff's util.c.  Returns 0 on success.
 */
int wk_elevate_privileges(void);

/*
 * Pin current thread to CPU 0: avoids stale cache races while patching
 * kernel text on a different core.
 */
int wk_pin_to_core0(void);

/* --- Cross-process DMAP primitives (minimal port from HyperStuff) --- */

/* Resolve a target process' CR3 and the kernel's DMAP base so callers
 * can walk its page tables and reach its user VM via DMAP writes.
 * Returns CR3 (pm_cr3) or 0 on failure; *dmap_out set when non-NULL. */
uint64_t wk_proc_cr3_and_dmap(int pid, uint64_t *dmap_out);

/* Page-table walk: translate a target VA to physical (or (uint64_t)-1). */
uint64_t wk_proc_virt2phys(uint64_t vaddr, uint64_t dmap, uint64_t cr3);

/* DMAP read/write to a target process' VM.  Chunks by page boundary,
 * same pattern as HyperStuff's proc_phys_copyin / proc_phys_copyout. */
int wk_proc_phys_copyin(uint64_t vaddr, const void *src, size_t sz,
                        uint64_t dmap, uint64_t cr3);
int wk_proc_phys_copyout(uint64_t vaddr, void *dst, size_t sz,
                         uint64_t dmap, uint64_t cr3);

#endif
