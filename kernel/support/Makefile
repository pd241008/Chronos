# Chronos kernel support module — folio pre-image capture for eBPF.
#
# Builds against the running kernel's build tree. Requires kernel headers.
#
#   make -C kernel/support
#   sudo insmod kernel/support/chronos_support.ko
#
# Only built explicitly; NOT part of the default `make` so stock-kernel
# builds are unaffected.

KDIR ?= /lib/modules/$(shell uname -r)/build
PWD  := $(shell pwd)

obj-m := chronos_support.o
chronos_support-objs := chronos_support.o

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean

install:
	sudo insmod chronos_support.ko

remove:
	sudo rmmod chronos_support.ko

.PHONY: all clean install remove
