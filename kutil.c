/*
 * Copyright (C) 2026 tidewell
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Minimal kernel RW + privilege escalation for watchdog-killer.
 * Minimally cribbed from a known kernel RW + privilege escalation pattern.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/cpuset.h>

#include <ps5/kernel.h>
#include <ps5/iommu.h>

#include "include/kutil.h"
#include "include/wk_log.h"

int kread(uint64_t kaddr, void *dst, size_t len)
{
    kernel_copyout(kaddr, dst, len);
    return 0;
}

int kwrite(uint64_t kaddr, const void *src, size_t len)
{
    kernel_copyin(src, kaddr, len);
    return 0;
}

int kwrite_iommu(uint64_t kaddr, const void *src, size_t len)
{
    return kernel_iommu_copyin(src, kaddr, len);
}

uint8_t kread8(uint64_t kaddr)
{
    uint8_t v;
    kread(kaddr, &v, sizeof(v));
    return v;
}

uint32_t kread32(uint64_t kaddr)
{
    uint32_t v;
    kread(kaddr, &v, sizeof(v));
    return v;
}

uint64_t kread64(uint64_t kaddr)
{
    uint64_t v;
    kread(kaddr, &v, sizeof(v));
    return v;
}

void kwrite8(uint64_t kaddr, uint8_t v)
{
    kwrite(kaddr, &v, sizeof(v));
}

void kwrite32(uint64_t kaddr, uint32_t v)
{
    kwrite(kaddr, &v, sizeof(v));
}

void kwrite64(uint64_t kaddr, uint64_t v)
{
    kwrite(kaddr, &v, sizeof(v));
}

void khexdump(const char *label, uint64_t kaddr, size_t len)
{
    uint8_t buf[64];
    if (len > sizeof(buf)) len = sizeof(buf);
    kread(kaddr, buf, len);

    DBG("hex %s @ 0x%lx (%zuB): ", label, (unsigned long)kaddr, len);
    for (size_t i = 0; i < len; i++)
        printf("%02x ", buf[i]);
    printf("\n");
    fflush(stdout);
}

int wk_elevate_privileges(void)
{
    pid_t mypid = getpid();
    static const uint8_t caps[16] = {
        0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
        0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff
    };

    DBG("elevate: set authid\n");
    kernel_set_ucred_authid(mypid, 0x4800000000000007ULL);

    DBG("elevate: get root vnode\n");
    intptr_t rootvnode = kernel_get_root_vnode();
    if (!rootvnode) {
        ERR("elevate: kernel_get_root_vnode failed\n");
        return -1;
    }
    kernel_set_proc_rootdir(mypid, rootvnode);
    kernel_set_proc_jaildir(mypid, 0);

    DBG("elevate: set uid/caps\n");
    kernel_set_ucred_uid(mypid, 0);
    kernel_set_ucred_ruid(mypid, 0);
    kernel_set_ucred_svuid(mypid, 0);
    kernel_set_ucred_rgid(mypid, 0);
    kernel_set_ucred_caps(mypid, caps);

    OK("sandbox escape complete: authid + rootvnode + uid=0 + caps\n");
    return 0;
}

/* -------------- Cross-process DMAP primitives --------------
 * Minimally cribbed from the same pattern.  Offsets for 11.40:
 *   OFF_PROC_P_VMSPACE = 0x200
 *   pmap.pm_pml4 at vmspace + 0x2E8 + 0x20
 *   pmap.pm_cr3  at vmspace + 0x2E8 + 0x28
 * DMAP = pm_pml4 - pm_cr3 (the kernel's direct map window).
 */
#define WK_OFF_P_VMSPACE   0x200

uint64_t wk_proc_cr3_and_dmap(int pid, uint64_t *dmap_out)
{
    uint64_t proc = kernel_get_proc(pid);
    if (!proc) return 0;

    uint64_t vmspace = kread64(proc + WK_OFF_P_VMSPACE);
    if (!vmspace) return 0;

#ifdef FW_1040
    /* 10.40: vmspace+0x1D8 is the pmap pointer (off_1040 VMSPACE_VM_PMAP);
     * pmap+0x20 = pm_pml4, pmap+0x28 = pm_cr3 (validated by the 10.40
     * byepervisor loader preflight). */
    uint64_t pmap = kread64(vmspace + 0x1D8);
#else
    uint64_t pmap = vmspace + 0x2E8;
#endif
    if (!pmap) return 0;
    uint64_t pm_pml4 = kread64(pmap + 0x20);
    uint64_t pm_cr3  = kread64(pmap + 0x28);
    if (!pm_pml4 || !pm_cr3) return 0;

    if (dmap_out) *dmap_out = pm_pml4 - pm_cr3;
    return pm_cr3;
}

uint64_t wk_proc_virt2phys(uint64_t addr, uint64_t dmap, uint64_t pml)
{
    pml &= ~0xFFFULL;
    for (int i = 39; i >= 12; i -= 9) {
        uint64_t idx = (addr >> i) & 0x1FF;
        uint64_t entry = kread64(dmap + pml + idx * 8);

        if (!(entry & 1))
            return (uint64_t)-1;

        if ((entry & 0x80) || i == 12) {
            uint64_t mask = (1ULL << i) - 1;
            return (entry & ((1ULL << 52) - (1ULL << i))) | (addr & mask);
        }
        pml = entry & ~0xFFFULL;
    }
    return (uint64_t)-1;
}

int wk_proc_phys_copyin(uint64_t vaddr, const void *src, size_t sz,
                        uint64_t dmap, uint64_t cr3)
{
    const uint8_t *p = (const uint8_t *)src;
    while (sz) {
        uint64_t phys = wk_proc_virt2phys(vaddr, dmap, cr3);
        if (phys == (uint64_t)-1) return -1;
        uint64_t page_end = (phys | 0xFFF) + 1;
        size_t chunk = page_end - phys;
        if (chunk > sz) chunk = sz;
        kwrite(dmap + phys, p, chunk);
        vaddr += chunk; p += chunk; sz -= chunk;
    }
    return 0;
}

int wk_proc_phys_copyout(uint64_t vaddr, void *dst, size_t sz,
                         uint64_t dmap, uint64_t cr3)
{
    uint8_t *p = (uint8_t *)dst;
    while (sz) {
        uint64_t phys = wk_proc_virt2phys(vaddr, dmap, cr3);
        if (phys == (uint64_t)-1) return -1;
        uint64_t page_end = (phys | 0xFFF) + 1;
        size_t chunk = page_end - phys;
        if (chunk > sz) chunk = sz;
        kread(dmap + phys, p, chunk);
        vaddr += chunk; p += chunk; sz -= chunk;
    }
    return 0;
}

int wk_pin_to_core0(void)
{
    uint64_t mask[2] = {};
    cpusetid_t new_id;

    if (cpuset(&new_id)) {
        ERR("pin: cpuset() failed\n");
        return -1;
    }

    mask[0] = 0xFFFF;
    mask[1] = 0;
    cpuset_setaffinity(3, 3, new_id, 8, (const cpuset_t *)mask);

    mask[0] = 1 << 15;  /* core 0 */
    mask[1] = 0;
    if (cpuset_setaffinity(3, 1, -1, 0x10, (const cpuset_t *)mask)) {
        ERR("pin: setaffinity failed\n");
        return -1;
    }

    OK("pinned to core 0\n");
    return 0;
}
