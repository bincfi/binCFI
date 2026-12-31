# SPDX-License-Identifier: BSD-2-Clause
# Test corpus: small programs that each exercise one control-flow feature.
#
# Builds the matrix {gcc, clang} x {pie, nopie} x {O0, O2} into build/<cc>-<pie>-<opt>/, and
# {gcc, clang} x {pie, nopie} with retpolines into build/<cc>-<pie>-O2-retpoline/ (docs/cases.md RW-11).
# For every binary X it produces:
#   X.gt  unstripped, linked with --emit-relocs and -g: ground truth for analysis tests (M1)
#   X     the same binary stripped: the input the rewriter actually sees
#
#   make                 build everything
#   make CONFIGS=gcc-pie-O2   build one configuration
#   make clean

CONFIGS ?= $(foreach cc,gcc clang,$(foreach pie,pie nopie,$(foreach opt,O0 O2,$(cc)-$(pie)-$(opt))))

# GCC: indirect calls, indirect jumps and every return, which CET's instructions exclude. Clang has no
# return thunks. Left out where the compiler doesn't know the options.
export RETPOLINE_gcc := -fcf-protection=none -mindirect-branch=thunk -mfunction-return=thunk
export RETPOLINE_clang := -mretpoline
knows_retpolines = $(shell $(1) $(RETPOLINE_$(1)) -x c -c -o /dev/null /dev/null 2>/dev/null && echo $(1))
ifeq ($(origin CONFIGS),file)
  CONFIGS += $(foreach cc,$(call knows_retpolines,gcc) $(call knows_retpolines,clang),$(cc)-pie-O2-retpoline $(cc)-nopie-O2-retpoline)
endif

.PHONY: all clean $(CONFIGS)
all: $(CONFIGS)

$(CONFIGS):
	@$(MAKE) --no-print-directory -f config.mk CONFIG=$@

clean:
	rm -rf build
