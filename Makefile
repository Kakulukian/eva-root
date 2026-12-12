# Build eva_root for the projector: ARM 32-bit, Android userland, links against
# the vendor's libEGL / libGLESv2.
#
#   make NDK=/path/to/ndk
#   make NDK=/path/to/ndk API=28 HOST=darwin-x86_64

NDK ?= $(ANDROID_NDK_HOME)
API ?= 28
HOST ?= $(shell uname -s | tr '[:upper:]' '[:lower:]')-x86_64

ifeq ($(origin CC),default)
CC := $(NDK)/toolchains/llvm/prebuilt/$(HOST)/bin/armv7a-linux-androideabi$(API)-clang
endif

eva_root: src/eva_root.c
	@test -x "$(CC)" || { \
		echo "NDK compiler not found: $(CC)"; \
		echo "Set NDK=/path/to/ndk, and HOST= if the prebuilt directory differs"; \
		exit 1; \
	}
	$(CC) -O2 -Wall -o $@ $< -lEGL -lGLESv2 -ldl

install: eva_root
	adb push eva_root /data/local/tmp/
	adb shell chmod 755 /data/local/tmp/eva_root

clean:
	rm -f eva_root

.PHONY: install clean
