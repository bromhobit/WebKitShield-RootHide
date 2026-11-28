# WebKitShield v0.3.0 — Dopamine 3 RootHide (iPhone 11 Pro / A13 arm64e, iOS 18.5 build 22F76)
THEOS_PACKAGE_SCHEME = roothide
TARGET := iphone:clang:latest:15.0
ARCHS := arm64 arm64e

ifeq ($(shell uname -s),Linux)
ifneq ($(wildcard /usr/bin/clang++),)
TARGET_CC := /usr/bin/clang
TARGET_CXX := /usr/bin/clang++
TARGET_LD := /usr/bin/clang++
_SHIELD_TOOLCHAIN_BIN := -B$(THEOS)/toolchain/linux/iphone/bin
endif
endif

TWEAK_NAME = WebKitShield

WebKitShield_USE_MODULES = 0
WebKitShield_FILES = \
	tweak/src/Tweak.mm \
	tweak/src/DyldResolver.mm \
	tweak/src/HookANGLE.mm \
	tweak/src/HookJSC.mm

WebKitShield_CFLAGS = $(_SHIELD_TOOLCHAIN_BIN) -fobjc-arc -Itweak/include -O2 -Wall -Wextra
WebKitShield_CCFLAGS = $(_SHIELD_TOOLCHAIN_BIN) -std=c++20 -fobjc-arc -Itweak/include -O2 -Wall -Wextra
WebKitShield_FRAMEWORKS = Foundation
# Links universal (arm64 + arm64e) crates/shield-core/target/universal-ios/release/libshield_core.a
WebKitShield_LDFLAGS = \
	$(_SHIELD_TOOLCHAIN_BIN) \
	-Lcrates/shield-core/target/universal-ios/release \
	-lshield_core \
	-Wl,-rpath,@loader_path/.jbroot/usr/lib \
	-Wl,-rpath,@loader_path/.jbroot/Library/Frameworks \
	-Wl,-dead_strip

include $(THEOS)/makefiles/common.mk
include $(THEOS_MAKE_PATH)/tweak.mk
