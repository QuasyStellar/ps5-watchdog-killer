# Copyright (C) 2026 tidewell
# SPDX-License-Identifier: GPL-3.0-or-later

PS5_HOST ?= ps5
PS5_PORT ?= 9021
FW       ?= 1140

ifdef PS5_PAYLOAD_SDK
    include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk
else
    $(error PS5_PAYLOAD_SDK is undefined)
endif

ELF := watchdog-killer.elf

CFLAGS := -Wall -Werror -Wno-unused-function -Wno-unused-parameter \
          -g -I. -I./include -DFW_$(FW) -lSceSystemService

SRCS := main.c kutil.c patches.c tests.c clflush.c

all: $(ELF)

$(ELF): $(SRCS)
	$(CC) $(CFLAGS) -o $@ $(SRCS)

deploy: $(ELF)
	nc $(PS5_HOST) $(PS5_PORT) < $(ELF)

clean:
	rm -f $(ELF)

.PHONY: all deploy clean
