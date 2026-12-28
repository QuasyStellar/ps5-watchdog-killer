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

ifeq ($(FW),1140)
ELF := watchdog-killer.elf
else ifeq ($(FW),1040)
ELF := watchdog-killer-$(FW).elf
else
$(error Unsupported FW=$(FW): use FW=1040 or FW=1140)
endif

CFLAGS := -Wall -Werror -Wno-unused-function -Wno-unused-parameter \
          -g -I. -I./include -DFW_$(FW) -lSceSystemService

SRCS := main.c kutil.c patches.c tests.c clflush.c

all: $(ELF)

$(ELF): $(SRCS) $(wildcard include/*.h)
	$(CC) $(CFLAGS) -o $@ $(SRCS)

deploy: $(ELF)
	nc $(PS5_HOST) $(PS5_PORT) < $(ELF)

clean:
	rm -f watchdog-killer.elf watchdog-killer-1040.elf

.PHONY: all deploy clean
