# Smart VPN Routing for OpenWrt

在 iStoreOS / OpenWrt 24.10 的 LuCI 中管理 OpenVPN、L2TP/IPsec 与代理隧道客户端（合并自 PassWall2 的 HTTP、Hysteria、Hysteria2、Shadowsocks、ShadowsocksR、sing-box、Socks5、Trojan、TUIC、V2Ray VMess/VLESS、WireGuard、Xray 协议），并按来源设备、目标 IPv4 地址、地址段或国家和地区选择 VPN。软件包名为 `luci-app-softether-control`，使用 firewall4。

全新安装时，两个客户端列表和分流规则表均为空。VPN 端点、账号、密钥与路由规则由使用者在自己的路由器上设置。客户端在重启后手动连接。

## 安装 Smart VPN Routing

| 文件 | 用途 |
| --- | --- |
| [主程序 IPK](release/0.6.0-r1/luci-app-softether-control_0.6.0-r1_all.ipk) | 必装，包含 LuCI 页面与路由器后端 |
| [简体中文 IPK](release/0.6.0-r1/luci-i18n-softether-control-zh-cn_0.6.0-r1_all.ipk) | 可选，安装在主程序之后 |
| [SHA256SUMS](release/0.6.0-r1/SHA256SUMS) | 核对两个安装包的 SHA-256 |

发布包使用 OpenWrt 24.10.8 x86/64 SDK 构建，软件包架构为 `all`。路由器需启用与固件和内核匹配的软件源，以安装 OpenVPN、strongSwan、xl2tpd、Python 3 和相关内核模块。使用 **Proxy / Tunnel** 标签页中的协议时，请按需在路由器安装对应核心：`sing-box`（支持 HTTP、Socks5、SS、Trojan、VMess、VLESS、Hysteria、Hysteria2、TUIC、WireGuard 与自定义 sing-box 出站）、`xray-core`（支持 XHTTP/mKCP/REALITY 等与自定义 Xray 出站）、`shadowsocks-rust-sslocal` 或 `shadowsocksr-libev-ssr-local`（SSR）。

在 LuCI 的 **系统 → 软件包** 更新软件列表，通过 **上传软件包** 依次安装所需 IPK。也可以把两个 IPK 和校验清单复制到路由器的 `/tmp`，运行以下命令。最后一行安装中文翻译。

```sh
cd /tmp
sha256sum -c SHA256SUMS
opkg update
opkg install ./luci-app-softether-control_0.6.0-r1_all.ipk
opkg install ./luci-i18n-softether-control-zh-cn_0.6.0-r1_all.ipk
```

## 首次使用

1. 打开 **服务 → Smart VPN Routing**。在 **OpenVPN** 中手动添加客户端或导入自己的 `.ovpn`。使用 **L2TP/IPsec** 时，填写服务器、PPP 账号和 IPsec 预共享密钥。使用 **Proxy / Tunnel** 时，可手动填写、批量导入多条 PassWall2 分享链接（`vless://`、`vmess://`、`trojan://`、`ss://`、`ssr://`、`hysteria://`、`hysteria2://`/`hy2://`、`tuic://`、`wireguard://`、`socks5://`、`http://`）及 `sing-box` / `xray` 出站 JSON，或直接从订阅 URL 一次解析导入多个客户端。
2. 在 **Routing** 中填写要分流的来源或目标，选择对应的客户端并保存。OpenVPN 导入的静态路由会显示为建议，可按需添加。
3. 返回客户端列表，启用并手动启动连接。点击客户端状态可查看连接阶段和隧道地址。修改路由规则后，断开并重新连接相关客户端，使新规则生效。

分流只作用于 IPv4。未匹配的流量沿用路由器原有路由。国家和地区匹配使用随包附带的 DB-IP Country Lite 离线地址库，首次安装时没有选中的国家或地区。

从 0.5.0-r1 升级时，安装程序会将路由器已有的旧版路由表迁移到 `/etc/softether-control/routes.conf`。如果目标文件已存在，则继续使用该文件。全新安装会在首次保存有效规则时创建此文件。

## 源码和构建

[软件包源码](src/luci-app-softether-control/)包含 LuCI 前端、rpcd 后端、翻译和 SDK 的 Makefile。在已配置 LuCI feed 的 OpenWrt 24.10 SDK 中，将源码目录复制到 `package/luci-app-softether-control/`。从 SDK 根目录编译，启用简体中文翻译。

```sh
./scripts/feeds update -a
./scripts/feeds install -a
make menuconfig
# 将 LuCI → Applications 下的 luci-app-softether-control 选为模块，并启用简体中文翻译。
make defconfig
make -j2 package/luci-app-softether-control/compile V=s
```

IPK 位于 SDK 的 `bin/packages/` 下。在本仓库根目录可验证公开版默认状态、LuCI 权限和发布包内容。主包的检查逐文件核对源码内容及执行权限。

```sh
cd src/luci-app-softether-control
python3 -B tests/test_public_defaults.py
python3 -B tests/check_package.py
python3 -B tools/update_view_versions.py --check
python3 -B tools/check_release.py ../../release/0.6.0-r1/*.ipk
```

## 许可证

应用采用 [GPL-2.0-only](src/luci-app-softether-control/LICENSE)。内置的 strongSwan VICI Python 绑定采用 [MIT 许可证](src/luci-app-softether-control/root/usr/libexec/softether-control/vici/LICENSE)。离线 IPv4 地址库衍生自 DB-IP Country Lite，采用 CC BY 4.0，来源和处理方式见[数据署名说明](src/luci-app-softether-control/root/usr/share/softether-control/GeoIP-LICENSE.txt)。
