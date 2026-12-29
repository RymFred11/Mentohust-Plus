##############################################
# OpenWrt / ImmortalWrt package Makefile for
# menhust-plus with integrated LuCI
#
# Drop this directory into package/menhust-plus and run:
#   make package/menhust-plus/compile V=s
##############################################

include $(TOPDIR)/rules.mk

PKG_NAME:=menhust-plus
PKG_VERSION:=4.0.0
PKG_RELEASE:=11
PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)

# Separate terms by component. See LICENSES/LuCI.md for the scope of PolyForm.
PKG_LICENSE:=GPL-3.0-or-later Apache-2.0 PolyForm-Noncommercial-1.0.0
PKG_LICENSE_FILES:=LICENSE LICENSES/Apache-2.0.txt LICENSES/PolyForm-Noncommercial-1.0.0.txt LICENSES/LuCI.md

include $(INCLUDE_DIR)/package.mk

define Package/menhust-plus
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Campus VPN
  TITLE:=menhust-plus with LuCI and GSConfig support
  DEPENDS:=+libpcap +luci-compat
  PROVIDES:=mentohust luci-app-mentohust
  CONFLICTS:=mentohust luci-app-mentohust mentohust-gs
endef

define Package/menhust-plus/description
  Campus network client with integrated LuCI settings and GSConfig import.
endef

define Package/menhust-plus/conffiles
/etc/config/mentohust
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)/LICENSES
	$(CP) ./src/*.c ./src/*.h ./LICENSE $(PKG_BUILD_DIR)/
	$(CP) ./LICENSES/* $(PKG_BUILD_DIR)/LICENSES/
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CFLAGS) $(TARGET_CPPFLAGS) \
		-I$(PKG_BUILD_DIR) \
		-o $(PKG_BUILD_DIR)/mentohust \
		$(PKG_BUILD_DIR)/mentohust.c \
		$(PKG_BUILD_DIR)/core.c \
		$(PKG_BUILD_DIR)/mystate.c \
		$(PKG_BUILD_DIR)/myfunc.c \
		$(PKG_BUILD_DIR)/mycheck.c \
		$(PKG_BUILD_DIR)/ruijie_data.c \
		$(PKG_BUILD_DIR)/ruijie_check.c \
		$(PKG_BUILD_DIR)/rjdes.c \
		$(PKG_BUILD_DIR)/byte_order.c \
		$(PKG_BUILD_DIR)/rjmd5.c \
		$(PKG_BUILD_DIR)/rjripemd128.c \
		$(PKG_BUILD_DIR)/rjsha1.c \
		$(PKG_BUILD_DIR)/rjtiger.c \
		$(PKG_BUILD_DIR)/rjtiger_sbox.c \
		$(PKG_BUILD_DIR)/rjwhirlpool.c \
		$(PKG_BUILD_DIR)/rjwhirlpool_sbox.c \
		$(PKG_BUILD_DIR)/myini.c \
		$(PKG_BUILD_DIR)/md5.c \
		$(PKG_BUILD_DIR)/inode.c \
		$(PKG_BUILD_DIR)/h3c_portal.c \
		$(PKG_BUILD_DIR)/drcom.c \
		$(TARGET_LDFLAGS) -lpcap
	$(TARGET_CC) $(TARGET_CFLAGS) $(TARGET_CPPFLAGS) \
		-o $(PKG_BUILD_DIR)/gsconfig-tarfix \
		$(PKG_BUILD_DIR)/gsconfig_tarfix.c \
		$(TARGET_LDFLAGS)
endef

define Package/menhust-plus/install
	$(INSTALL_DIR) $(1)/usr/share/licenses/$(PKG_NAME)/LICENSES
	$(INSTALL_DATA) ./LICENSE $(1)/usr/share/licenses/$(PKG_NAME)/
	$(INSTALL_DATA) ./LICENSES/* $(1)/usr/share/licenses/$(PKG_NAME)/LICENSES/

	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/mentohust $(1)/usr/sbin/mentohust

	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/mentohust.init $(1)/etc/init.d/mentohust

	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/mentohust.config $(1)/etc/config/mentohust

	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) ./files/mentohust-service.sh $(1)/usr/bin/mentohust-service.sh
	$(INSTALL_BIN) ./files/renewip $(1)/usr/bin/renewip
	$(INSTALL_BIN) ./files/analyse_gsconfig $(1)/usr/bin/analyse_gsconfig
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/gsconfig-tarfix $(1)/usr/bin/gsconfig-tarfix

	$(INSTALL_DIR) $(1)/etc/mentohust
	$(INSTALL_DIR) $(1)/etc/uci-defaults
	$(INSTALL_DATA) ./files/uci-defaults-mentohust $(1)/etc/uci-defaults/99_menhust-plus

	# LuCI controller/model/views (the GS firmware's own recovered Lua/htm).
	$(INSTALL_DIR) $(1)/usr/lib/lua/luci/controller
	$(INSTALL_DATA) ./files/usr/lib/lua/luci/controller/mentohust.lua \
		$(1)/usr/lib/lua/luci/controller/mentohust.lua
	$(INSTALL_DIR) $(1)/usr/lib/lua/luci/model/cbi
	$(INSTALL_DATA) ./files/usr/lib/lua/luci/model/cbi/mentohust.lua \
		$(1)/usr/lib/lua/luci/model/cbi/mentohust.lua
	$(INSTALL_DIR) $(1)/usr/lib/lua/luci/view/admin_status
	$(INSTALL_DATA) ./files/usr/lib/lua/luci/view/admin_status/rjfileok.htm \
		$(1)/usr/lib/lua/luci/view/admin_status/rjfileok.htm
	$(INSTALL_DATA) ./files/usr/lib/lua/luci/view/admin_status/gsconfigok.htm \
		$(1)/usr/lib/lua/luci/view/admin_status/gsconfigok.htm
	$(INSTALL_DATA) ./files/usr/lib/lua/luci/view/admin_status/rjlog.htm \
		$(1)/usr/lib/lua/luci/view/admin_status/rjlog.htm
	$(INSTALL_DIR) $(1)/usr/lib/lua/luci/view/mentohust
	$(INSTALL_DATA) ./files/usr/lib/lua/luci/view/mentohust/status.htm \
		$(1)/usr/lib/lua/luci/view/mentohust/status.htm
endef

$(eval $(call BuildPackage,menhust-plus))
