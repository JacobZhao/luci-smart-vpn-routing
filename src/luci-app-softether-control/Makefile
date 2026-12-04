# SPDX-License-Identifier: GPL-2.0-only

include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-softether-control
PKG_VERSION:=0.6.0
PKG_RELEASE:=1
PKG_PO_VERSION:=$(PKG_VERSION)-r$(PKG_RELEASE)
PKG_LICENSE:=GPL-2.0-only MIT CC-BY-4.0

LUCI_TITLE:=Smart VPN Routing for OpenVPN, L2TP/IPsec, and Proxy Tunnels
LUCI_DEPENDS:=+luci-base +rpcd +openvpn-openssl +firewall4 +ip-full +jsonfilter +jshn +openssl-util \
	+xl2tpd +strongswan-charon +strongswan-swanctl +strongswan-mod-kernel-netlink \
	+strongswan-mod-socket-default +strongswan-mod-random +strongswan-mod-openssl \
	+strongswan-mod-hmac +strongswan-mod-kdf +kmod-nft-xfrm +python3-urllib
LUCI_PKGARCH:=all
LUCI_MINIFY_JS:=0

# Earlier releases owned the route file as an opkg conffile. Preserve the
# router's own copy before opkg removes the obsolete package path on upgrade.
define Package/$(PKG_NAME)/preinst
#!/bin/sh
set -eu
old="$${IPKG_INSTROOT:-}/etc/softether-routes.conf"
dir="$${IPKG_INSTROOT:-}/etc/softether-control"
[ -f "$$old" ] && [ ! -L "$$old" ] || exit 0
[ ! -L "$$dir" ] || exit 1
umask 077
mkdir -p "$$dir"
dest="$$dir/routes.conf"
[ ! -e "$$dest" ] && [ ! -L "$$dest" ] || exit 0
tmp=$$(mktemp "$$dir/.routes-upgrade.XXXXXX")
trap 'rm -f "$$tmp"' EXIT
cat "$$old" > "$$tmp"
mv "$$tmp" "$$dest"
endef

# Place this directory at package/luci-app-softether-control in an SDK/buildroot
# whose feeds/luci is installed, or inside that LuCI feed's applications directory.
include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
