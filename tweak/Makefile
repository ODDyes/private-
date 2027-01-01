# 目标：iOS 15+，arm64/arm64e（越狱机多为 arm64e）
TARGET := iphone:clang:latest:15.0
ARCHS := arm64 arm64e

TWEAK_NAME = CCBProbe
CCBProbe_FILES = Tweak.x
CCBProbe_CFLAGS = -fobjc-arc -Wall
CCBProbe_FRAMEWORKS = Foundation UIKit

include $(THEOS)/makefiles/common.mk
include $(THEOS_MAKE_PATH)/tweak.mk

# rootless（Dopamine 等）构建时 CI 传入 THEOS_PACKAGE_SCHEME=rootless
