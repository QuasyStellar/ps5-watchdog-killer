/*
 * Copyright (C) 2026 tidewell
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Watchdog neutralizer patch applier.
 *
 * For each entry in WK_PATCHES[] we:
 *   1. Skip entries with offset == 0 (unresolved TBDs).
 *   2. Hex-dump the current bytes for forensics.
 *   3. For WRITE_* patches: write bytes, re-read, verify match.
 *   4. For READ_BACK patches: dump and move on.
 *
 * Everything is loud: if you don't see a "[+] patch #N OK" line in nc,
 * that patch did not run or did not verify.
 */
#include <stdio.h>
#include <string.h>

#include "include/kutil.h"
#include "include/patches.h"
#ifdef FW_1040
#include "include/offsets_1040.h"
#else
#include "include/offsets_1140.h"
#endif
#include "include/clflush.h"
#include "include/wk_log.h"

static const char *cls_name(enum wk_class c)
{
    switch (c) {
    case WK_MUST:        return "MUST";
    case WK_NICE:        return "NICE";
    case WK_LOW:         return "LOW";
    case WK_VERIFY_ONLY: return "VERIFY";
    default:             return "?";
    }
}

static const char *kind_name(enum wk_kind k)
{
    switch (k) {
    case WK_WRITE_BYTES:       return "WRITE_BYTES";
    case WK_WRITE_DWORD:       return "WRITE_DWORD";
    case WK_WRITE_DWORD_IOMMU: return "WRITE_DWORD_IOMMU";
    case WK_WRITE_BYTES_IOMMU: return "WRITE_BYTES_IOMMU";
    case WK_WRITE_DWORD_CR0WP: return "WRITE_DWORD_CR0WP";
    case WK_WRITE_BYTES_CR0WP: return "WRITE_BYTES_CR0WP";
    case WK_READ_BACK:         return "READ_BACK";
    default:                   return "?";
    }
}

static int kind_is_iommu(enum wk_kind k)
{
    return k == WK_WRITE_DWORD_IOMMU || k == WK_WRITE_BYTES_IOMMU;
}

static int kind_is_cr0wp(enum wk_kind k)
{
    return k == WK_WRITE_DWORD_CR0WP || k == WK_WRITE_BYTES_CR0WP;
}

static int apply_one(uint64_t ktext_base,
                     int idx,
                     const struct wk_patch *p,
                     struct wk_patch_result *r)
{
    r->total++;

    LOG("#%02d [%s %s] cat=%s  offset=0x%lx  size=%u  '%s'\n",
        idx, cls_name(p->cls), kind_name(p->kind), p->category,
        (unsigned long)p->offset, p->size, p->name);

    if (p->offset == 0 || p->size == 0) {
        LOG("     SKIP (offset or size unresolved; '%s')\n", p->rationale);
        r->skipped++;
        return 0;
    }

    uint64_t kaddr = ktext_base + p->offset;

    /* 1. Dump bytes before */
    khexdump("before", kaddr, p->size);

    /* 2. Apply or verify */
    if (p->kind == WK_READ_BACK) {
        LOG("     verify-only; rationale: %s\n", p->rationale);
        r->verified++;
        return 0;
    }

    uint8_t wrbuf[8] = { 0 };
    const uint8_t *src = NULL;
    uint32_t len = p->size;

    if (p->kind == WK_WRITE_DWORD ||
        p->kind == WK_WRITE_DWORD_IOMMU ||
        p->kind == WK_WRITE_DWORD_CR0WP) {
        memcpy(wrbuf, &p->dword, 4);
        src = wrbuf;
        len = 4;
    } else if (p->kind == WK_WRITE_BYTES ||
               p->kind == WK_WRITE_BYTES_IOMMU ||
               p->kind == WK_WRITE_BYTES_CR0WP) {
        src = p->bytes;
    }

    if (!src) {
        ERR("     patch #%02d: no bytes to write\n", idx);
        r->failed++;
        return -1;
    }

    int via_iommu = kind_is_iommu(p->kind);
    int via_cr0wp = kind_is_cr0wp(p->kind);

#ifdef FW_1040
    if (via_iommu || via_cr0wp) {
        ERR("     patch #%02d: CR0WP/IOMMU write not available on 10.40 "
            "(NP-only strike keeps CR0/IOIO intercepts)\n", idx);
        r->failed++;
        return -1;
    }
#endif

    if (via_cr0wp) {
        LOG("     writing %u bytes via CR0.WP flip (atomic stub, needs extended HV)...\n", len);
        if (p->kind == WK_WRITE_DWORD_CR0WP && len == 4) {
            uint32_t v;
            memcpy(&v, src, 4);
            wk_cr0wp_write_dword_atomic(kaddr, v);
        } else {
            /* Fallback: split clear/write/set (v0.5 observed to kill
             * the loader during the window, so this is here only for
             * byte-level writes where the atomic form is not built
             * yet).  Bytes-level use is currently not exercised. */
            wk_cr0wp_write_bytes(kaddr, src, len);
        }
        /* No additional CLFLUSH: the wbinvd inside the CR0.WP helper
         * already invalidated L1D and L1I on every core. */
    } else if (via_iommu) {
        LOG("     writing %u bytes via IOMMU (bypass CR0.WP)...\n", len);
        int rc = kwrite_iommu(kaddr, src, len);
        if (rc) {
            ERR("     patch #%02d IOMMU write failed (rc=%d)\n", idx, rc);
            r->failed++;
            return -1;
        }
    } else {
        LOG("     writing %u bytes via kernel_copyin...\n", len);
        kwrite(kaddr, src, len);
#ifdef FW_1040
        /* 10.40 extended strike is NP-only: WBINVD/CR0 intercepts stay
         * armed, so use the per-line CLFLUSH rider (getpid syscall 20). */
        LOG("     clflush %u bytes via sys_getpid rider (10.40, no WBINVD intercept clear)\n",
            len);
        wk_clflush_region(kaddr, len);
#else
        /* Global cache + I-cache invalidate via a single wbinvd.
         * byepervisor-reborn-extended TIER 1 has cleared the WBINVD
         * intercept (VMCB VEC4 bit 9) so this executes directly in
         * ring 0 via the sys_getppid rider.  Empirically verified in
         * watchdog-killer T7: wbinvd runs, loader survives, console
         * stays up.  Much cheaper and simpler than the per-line
         * CLFLUSH loop it replaces. */
        LOG("     wbinvd global (one instruction, all cache levels)\n");
        wk_wbinvd_global();
#endif
    }

    /* 3. Verify */
    uint8_t readback[8] = { 0 };
    kread(kaddr, readback, len);

    if (memcmp(readback, src, len) != 0) {
        ERR("     patch #%02d VERIFY FAIL; cls=%s\n", idx, cls_name(p->cls));
        khexdump("want", (uint64_t)src, len);
        khexdump("got ", kaddr, len);
        r->failed++;
        return -1;
    }

    OK("     patch #%02d OK (%s)\n", idx, p->rationale);
    r->applied++;
    return 0;
}

int wk_has_unresolved_must(void)
{
    for (int i = 0; i < WK_PATCH_COUNT; i++) {
        const struct wk_patch *p = &WK_PATCHES[i];
        if (p->cls == WK_MUST && (p->offset == 0 || p->size == 0))
            return 1;
    }
    return 0;
}

int wk_must_patches_present(uint64_t ktext_base)
{
    for (int i = 0; i < WK_PATCH_COUNT; i++) {
        const struct wk_patch *p = &WK_PATCHES[i];
        if (p->cls != WK_MUST)
            continue;
        /* Only byte-string MUST patches are verifiable by signature.  Any
         * other MUST kind forces a full apply path (safe). */
        if (p->kind != WK_WRITE_BYTES || p->offset == 0 || p->size == 0 ||
            p->bytes == NULL || p->size > 16)
            return 0;
        uint8_t cur[16];
        kread(ktext_base + p->offset, cur, p->size);
        if (memcmp(cur, p->bytes, p->size) != 0)
            return 0;
    }
    return 1;
}

int wk_apply_all_patches(uint64_t ktext_base, struct wk_patch_result *out)
{
    struct wk_patch_result r = { 0 };
    int must_failed = 0;
    int must_blocked = 0;

    HDR("Applying watchdog neutralizer (%d candidates)", WK_PATCH_COUNT);
    LOG("ktext_base = 0x%lx\n", (unsigned long)ktext_base);

    for (int i = 0; i < WK_PATCH_COUNT; i++) {
        const struct wk_patch *p = &WK_PATCHES[i];
        if (p->cls == WK_MUST && (p->offset == 0 || p->size == 0)) {
            LOG("BLOCKER: MUST patch #%02d '%s' has no verified offset "
                "(not claimed neutralized)\n", i + 1, p->name);
            must_blocked++;
        }
        int rc = apply_one(ktext_base, i + 1, p, &r);
        if (rc != 0 && p->cls == WK_MUST)
            must_failed++;
    }

    HDR("Patch summary");
    LOG("  total    = %u\n", r.total);
    LOG("  applied  = %u (writes verified)\n", r.applied);
    LOG("  verified = %u (read-back only)\n", r.verified);
    LOG("  skipped  = %u (unresolved TBDs)\n", r.skipped);
    LOG("  failed   = %u\n", r.failed);
    LOG("  must-failed = %d (0 means all MUST-HAVEs landed)\n", must_failed);
    LOG("  must-blocked = %d (unresolved MUST sites; build not ready)\n",
        must_blocked);

    if (out) *out = r;
    return (must_failed || must_blocked) ? -1 : 0;
}
