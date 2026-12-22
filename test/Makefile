# Tests of lib-protoarisr
#
#   make -j check           every suite (v1 compatibility + v3), one process per test
#   make check SAN=         without AddressSanitizer/UBSan
#   make run                only the original v1 suite, verbose

CC      ?= cc
PEERS   ?= 128
SAN     ?= -fsanitize=address,undefined -fno-sanitize-recover=undefined
ROOT    := ..
OUT     := $(ROOT)/build/test-$(PEERS)
CFLAGS  += -std=gnu11 -O1 -g -Wall -Wextra $(SAN)
CPPFLAGS += -I$(ROOT)/include -I$(ROOT)/sim -DARISR_MAX_PEERS=$(PEERS) -DARISR_PROTO_PARTIAL_FUNCTIONS

LIB   := $(patsubst $(ROOT)/source/%.c,$(OUT)/%.o,$(wildcard $(ROOT)/source/*.c))
HDRS  := $(wildcard $(ROOT)/include/*.h $(ROOT)/sim/*.h *.h)
TESTS := $(shell sed -n 's/^static void test_\([a-z0-9_]*\)(void).*/\1/p' test_v3.c)

.PHONY: all check run clean v1 $(TESTS)
all: $(OUT)/test_v1 $(OUT)/test_v3

check: v1 $(TESTS)
	@echo "all $(words $^) suites passed"

v1: $(OUT)/test_v1
	@$< > $(OUT)/v1.log 2>&1 && echo "ok   v1 suite" || { tail -20 $(OUT)/v1.log; exit 1; }

$(TESTS): $(OUT)/test_v3
	@$< test_$@

run: $(OUT)/test_v1
	$<

$(OUT)/test_v1: $(LIB) $(OUT)/main.o
	$(CC) $(CFLAGS) $^ -o $@
$(OUT)/test_v3: $(LIB) $(OUT)/arisr_sim.o $(OUT)/test_v3.o
	$(CC) $(CFLAGS) $^ -o $@

$(OUT)/%.o: $(ROOT)/source/%.c $(HDRS) | $(OUT)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@
$(OUT)/%.o: $(ROOT)/sim/%.c $(HDRS) | $(OUT)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@
$(OUT)/%.o: %.c $(HDRS) | $(OUT)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@
$(OUT):
	mkdir -p $@
clean:
	rm -rf $(OUT)
