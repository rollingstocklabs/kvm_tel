obj-m += kvm_tel.o
ccflags-y += -Werror=incompatible-pointer-types
KDIR ?= /lib/modules/$(shell uname -r)/build
PYTHON ?= python3
CONFIGURE_ARGS = --symvers "$(KDIR)/Module.symvers" \
	--output kvm_trace_declarations.h --manifest build-manifest.json
ifeq ($(EXTENDED),1)
CONFIGURE_ARGS += --trace-header "$(KVM_TRACE_HEADER)"
endif
ifeq ($(ROLE_MISMATCH),1)
CONFIGURE_ARGS += --role-mismatch
endif

.PHONY: all configure clean install test
all: configure
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules
configure:
ifeq ($(EXTENDED),1)
	@test -n "$(KVM_TRACE_HEADER)" || (echo 'Set KVM_TRACE_HEADER to matching kernel arch/x86/kvm/trace.h'; exit 1)
endif
	$(PYTHON) ../scripts/trace-declarations.py $(CONFIGURE_ARGS)
clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
install:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules_install
test:
	$(PYTHON) test_configure.py
