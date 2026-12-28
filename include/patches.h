/*
 * Copyright (C) 2026 tidewell
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef WK_PATCHES_H
#define WK_PATCHES_H

#include <stdint.h>

struct wk_patch_result {
    uint32_t total;
    uint32_t applied;        /* WK_WRITE_* that wrote bytes          */
    uint32_t verified;       /* WK_READ_BACK matched expected        */
    uint32_t skipped;        /* TBD offsets (0)                      */
    uint32_t failed;         /* mismatches or write errors           */
};

/*
 * Apply the watchdog neutralizer: iterate WK_PATCHES[], print every
 * step (before bytes / after bytes / outcome) and fill in the result
 * counts.  Returns 0 if no MUST-HAVE patch failed.
 */
int wk_apply_all_patches(uint64_t ktext_base,
                         struct wk_patch_result *out);

/* Non-zero if the current firmware table has a MUST-class patch with no
 * verified offset (explicit blocker, never claimed neutralized). */
int wk_has_unresolved_must(void);

/* Non-zero only if every MUST-class non-readback entry in the table has its
 * expected bytes already present at ktext_base.  Used by the re-run guard:
 * a partial prior run must not skip remaining MUST patches. */
int wk_must_patches_present(uint64_t ktext_base);

#endif
