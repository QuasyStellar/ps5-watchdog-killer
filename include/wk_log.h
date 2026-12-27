/*
 * Copyright (C) 2026 tidewell
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Watchdog Killer logging macros.  Every observation goes through LOG()
 * so a nc capture tells the whole story; DBG() is for extra detail
 * that only matters while chasing a problem.
 */
#ifndef WK_LOG_H
#define WK_LOG_H

#include <stdio.h>

#define LOG(fmt, ...)  do { printf("[WK] " fmt, ##__VA_ARGS__); fflush(stdout); } while (0)
#define OK(fmt, ...)   do { printf("[+] " fmt, ##__VA_ARGS__); fflush(stdout); } while (0)
#define ERR(fmt, ...)  do { printf("[!] " fmt, ##__VA_ARGS__); fflush(stdout); } while (0)
#define DBG(fmt, ...)  do { printf("[D] " fmt, ##__VA_ARGS__); fflush(stdout); } while (0)
#define HDR(fmt, ...)  do { printf("\n=== " fmt " ===\n", ##__VA_ARGS__); fflush(stdout); } while (0)

#endif
