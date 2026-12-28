TARGET := iphone:clang:7.0:5.0
INSTALL_TARGET_PROCESSES = AppleIDAuthAgent
ARCHS = armv7 armv7s arm64


include $(THEOS)/makefiles/common.mk

TWEAK_NAME = dsxmlrpcX

dsxmlrpcX_FILES = Tweak.x
dsxmlrpcX_CFLAGS = -fobjc-arc

include $(THEOS_MAKE_PATH)/tweak.mk
