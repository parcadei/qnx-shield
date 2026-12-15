# QNX-Shield Makefile — Dual-Target Build (QNX SDP 8.0 qcc + macOS/Linux Host Sim)
#
# Usage on QNX SDP 8.0 (inside Ubuntu amd64 container after `source /root/qnx800/qnxsdp-env.sh`):
#   make TARGET=qnx ARCH=aarch64le     # Builds QNX 8.0 ARM64 binaries for QEMU / RPi5
#   make TARGET=qnx ARCH=x86_64        # Builds QNX 8.0 x86_64 binaries
#
# Usage on macOS / Linux host (for instant local test & dashboard preview):
#   make TARGET=host
#   make test

TARGET ?= host
ARCH   ?= aarch64le

ifeq ($(TARGET),qnx)
  CC      := qcc -Vgcc_nto$(ARCH)
  CFLAGS  := -std=gnu99 -D_QNX_SOURCE -O2 -Wall -Wextra -Werror -Iinclude
  LDFLAGS := -lm -lslog2 -lsocket
  HAM_LD  := -lslog2
  OUT_DIR := build/qnx_$(ARCH)
else
  CC      := cc
  CFLAGS  := -std=c99 -O2 -Wall -Wextra -Werror -Iinclude
  LDFLAGS := -lm -lpthread
  HAM_LD  := -lm
  OUT_DIR := build/host
endif

BINS := $(OUT_DIR)/cbf_shield_resmgr \
        $(OUT_DIR)/plant_sim \
        $(OUT_DIR)/ai_planner_untrusted \
        $(OUT_DIR)/ham_guardian \
        $(OUT_DIR)/qnx_shield_bench \
        $(OUT_DIR)/test_cbf_qp_core

.PHONY: all clean test

all: $(BINS)

ifeq ($(TARGET),qnx)
# Build every object inspected by scripts/wcet_elf_cert.py, including the
# integer checker (do not let the vectorizer introduce FP register use).
CERT_MODULES := cbf_blackbox qnx_shm_ring cbf_q32_interval cbf_sheaf_h1 cbf_sprt_chatter cbf_pqc_wots
.PHONY: cert-objects
cert-objects: $(OUT_DIR)/cbf_qp_core.o $(CERT_MODULES:%=$(OUT_DIR)/%.o)

$(OUT_DIR)/cbf_q32_interval.o: CFLAGS += $(if $(filter aarch64le,$(ARCH)),-mgeneral-regs-only,-mno-sse -mno-mmx -mno-80387)
$(CERT_MODULES:%=$(OUT_DIR)/%.o): $(OUT_DIR)/%.o: src/%.c $(wildcard include/*.h) | $(OUT_DIR)
	$(CC) $(CFLAGS) -c $< -o $@
endif

$(OUT_DIR):
	mkdir -p $(OUT_DIR)

$(OUT_DIR)/cbf_qp_core.o: src/cbf_qp_core.c include/cbf_qp_core.h include/shield_protocol.h | $(OUT_DIR)
	$(CC) $(CFLAGS) -c src/cbf_qp_core.c -o $@

$(OUT_DIR)/cbf_shield_resmgr: src/cbf_shield_resmgr.c $(OUT_DIR)/cbf_qp_core.o | $(OUT_DIR)
	$(CC) $(CFLAGS) src/cbf_shield_resmgr.c $(OUT_DIR)/cbf_qp_core.o $(LDFLAGS) -o $@

$(OUT_DIR)/plant_sim: src/plant_sim.c src/manual_control.h $(OUT_DIR)/cbf_qp_core.o | $(OUT_DIR)
	$(CC) $(CFLAGS) src/plant_sim.c $(OUT_DIR)/cbf_qp_core.o $(LDFLAGS) -o $@

$(OUT_DIR)/ai_planner_untrusted: src/ai_planner_untrusted.c | $(OUT_DIR)
	$(CC) $(CFLAGS) src/ai_planner_untrusted.c $(LDFLAGS) -o $@

$(OUT_DIR)/ham_guardian: src/ham_guardian.c | $(OUT_DIR)
	$(CC) $(CFLAGS) src/ham_guardian.c $(HAM_LD) -o $@

$(OUT_DIR)/qnx_shield_bench: src/qnx_shield_bench.c $(OUT_DIR)/cbf_qp_core.o | $(OUT_DIR)
	$(CC) $(CFLAGS) src/qnx_shield_bench.c $(OUT_DIR)/cbf_qp_core.o $(LDFLAGS) -o $@

$(OUT_DIR)/test_cbf_qp_core: tests/test_cbf_qp_core.c src/manual_control.h $(OUT_DIR)/cbf_qp_core.o | $(OUT_DIR)
	$(CC) $(CFLAGS) tests/test_cbf_qp_core.c $(OUT_DIR)/cbf_qp_core.o -lm -o $@

test: $(OUT_DIR)/test_cbf_qp_core
	./$(OUT_DIR)/test_cbf_qp_core

clean:
	rm -rf build
