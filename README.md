# 介绍

最好用的 sing-box 一键安装脚本 & 管理脚本

# 特点

- 快速安装
- 无敌好用
- 零学习成本
- 自动化 TLS
- 简化所有流程
- 兼容 sing-box 命令
- 强大的快捷参数
- 支持所有常用协议
- 一键添加 VLESS-REALITY (默认)
- 一键添加 TUIC
- 一键添加 Trojan
- 一键添加 Hysteria2
- 一键添加 AnyTLS
- 一键添加 Shadowsocks 2022
- 一键添加 VMess-(TCP/HTTP/QUIC)
- 一键添加 VMess-(WS/H2/HTTPUpgrade)-TLS
- 一键添加 VLESS-(WS/H2/HTTPUpgrade)-TLS
- 一键添加 Trojan-(WS/H2/HTTPUpgrade)-TLS
- 一键启用 BBR
- 一键启用 TCP Fast Open
- 一键更改伪装网站
- 一键更改 (端口/UUID/密码/域名/路径/加密方式/SNI/等...)
- 还有更多...

# 自签名证书与严格验证

脚本会持久化保存自签名 TLS 证书：

```text
/etc/sing-box/bin/tls.cer
/etc/sing-box/bin/tls.key
```

使用自签名证书的节点不再依赖 `allowInsecure`。脚本从同一张证书生成两种固定值，并按客户端内核使用正确字段：

- Xray-core：完整证书 SHA-256，配置字段为 `pinnedPeerCertSha256`，分享链接参数为 `pcs`。
- Hysteria2：完整证书 SHA-256，原生字段为 `pinSHA256`。
- sing-box：公钥 SPKI SHA-256，字段为 `certificate_public_key_sha256`。

`pinnedPeerCertSha256` 与 `certificate_public_key_sha256` 的输入格式不同，不能互换。服务器证书丢失或重新生成后，客户端保存的固定值也必须更新。

使用 `certificate_public_key_sha256` 的客户端需要 sing-box 1.13.0 或更高版本。

所有带 TLS 或 REALITY 的分享链接都会显式携带 `insecure=0&allowInsecure=0`，VMess JSON 也会写入对应的关闭值，避免 v2rayN 等客户端在参数缺失时继承全局的“不安全连接”默认值。脚本输出的 sing-box 客户端 JSON 同样明确设置 `tls.insecure: false`；使用自签名证书的服务器身份由证书固定值验证。

AnyTLS 官方 URI 没有标准证书固定参数。本 fork 会为指定客户端在 IP 直连 URL 中附加经过百分号编码的 `certificate_public_key_sha256` 扩展参数，同时输出标准 sing-box 客户端 JSON。不识别扩展参数的客户端应使用 JSON；两种方式都不需要域名或跳过证书验证。

# TCP Fast Open

TCP 类型的 sing-box 入站会生成：

```json
"tcp_fast_open": true
```

Hysteria2、TUIC 和 VMess-QUIC 使用 UDP/QUIC，不会加入这个字段。首次使用时还需要在 Linux 内核启用 TFO：

```bash
sing-box tfo
```

该命令会持久化并立即应用：

```text
net.ipv4.tcp_fastopen = 3
```

TCP Fast Open 只减少新建 TCP 连接的握手延迟，不提高已建立连接的持续吞吐量。

升级脚本前已经存在的配置不会被静默改写；需要时可使用 `sing-box fix-all` 重新生成现有配置，再执行 `sing-box test` 检查。

# 设计理念

设计理念为：**高效率，超快速，极易用**

脚本基于作者的自身使用需求，以 **多配置同时运行** 为核心设计

并且专门优化了，添加、更改、查看、删除、这四项常用功能

你只需要一条命令即可完成 添加、更改、查看、删除、等操作

例如，添加一个配置仅需不到 1 秒！瞬间完成添加！其他操作亦是如此！

脚本的参数非常高效率并且超级易用，请掌握参数的使用

# 文档

安装及使用：https://233boy.com/sing-box/sing-box-script/

本 fork 一键安装：

```bash
bash <(wget -qO- https://raw.githubusercontent.com/hyhanyue/sing-box/main/install.sh)
```

安装后执行 `sing-box update sh` 会从 `hyhanyue/sing-box` 检查并下载对应版本 tag，不会切回原作者脚本。

本 fork 安装时只创建 sing-box 基础配置和系统服务，不会自动创建 VLESS-REALITY 或其他节点。安装完成后使用 `sing-box add` 选择协议，或通过快捷命令添加，例如 `sing-box add anytls`、`sing-box add trojan`。

节点别名会复用获取公网 IP 时 Cloudflare 返回的 `loc` 国家/地区代码，并按“地理位置-协议”生成，例如 `US-TROJAN`、`JP-ANYTLS`。定位失败时使用 `IP-协议`，不会因为 GeoIP 查询失败阻止配置生成。

# 配置中心与多机订阅

从现有服务器中选一台作为 HTTPS 配置中心。新建中心默认对外使用 **TCP 58473**，从机注册、同步和个人订阅下载共用这个端口。主机的防火墙和云安全组需要放行该端口。在中心执行 `sing-box sub token`，得到一个默认 10 分钟有效、仅供一台新机认领的注册 Token。新机执行 `sing-box sub join 主服务器IP`，粘贴 Token 后会自动读取端口，完成注册并启用开机服务。中心用注册时观察到的出口 IP 绑定这台机器。

每台新机独立生成一个 256 位长期 Token 和一对 Ed25519 密钥。注册成功后长期 Token 立即生效，机器重启后自动沿用。每次同步都要提供长期 Token、用本机私钥签名，并从登记的 IP 连接。`sing-box sub status` 可查看已登记的机器，`sing-box sub nodes` 可查看全部节点。

每位接收者拥有专属订阅和节点账号。从机新增、修改或删除节点后，会在下一次主动连接时签名通知中心，默认约 15 秒。中心确认清单后，客户端刷新原订阅即可获取更新。每天的定时同步会再核对一遍。

登录主服务器，以 root 身份输入 `sb`，选择 **11) 订阅链接管理**。按 `1` 查看所有订阅地址，按 `2` 给一个人新增订阅，按 `3` 按编号撤销一人或多人，按 `4` 配置个人直连域名，按 `0` 返回主菜单。直连规则见[订阅内网分流说明](docs/subscription-intranet.md)。

```sh
sb sub link                       # 查询所有人的订阅地址
sb sub link add Alice --days 30   # 新增 Alice 的订阅，省略 --days 表示长期有效
sb sub link del Alice             # 撤销 Alice 的订阅及节点账号
```

查询按名称显示两个完整地址。小火箭和 FlClash 共用通用地址，路由器用 FancySS 地址。中心立即拒绝已撤销的链接，各节点应用撤销后也会拒绝这个人此前保存的账号。执行 `sb sub status` 可以查看尚待确认的节点。

主菜单 **12) 协议凭据轮换** 可设置每隔几天更换节点密码和 VLESS UUID。主从升级后，在中心执行 `sb rotate 1 --lead 10 --grace 30` 可启用每日轮换。订阅同步设在北京时间 03:00 时，02:50 开始准备，03:00 起逐台发布已确认的新凭据，发布后保留旧凭据 30 分钟。输入 `sb rotate` 查看时间和各台进度。

使用 `sing-box sub nodes` 查看节点名，`sing-box sub tag` 为节点或整台机器设置标签。FlClash 配置会按标签生成故障切换和延迟优选组。FancySS 可从按标签筛选的专用订阅导入候选节点。

安装步骤和三台服务器的示例见[多机订阅部署](docs/subscription.md)。路由器的订阅格式、候选范围和证书支持见[FancySS 标签与故障切换](docs/fancyss.md)。路由器上还有其他订阅或手动节点时，可使用[混合节点列表的标签故障切换补丁](deploy/fancyss/README.md)。

# 帮助

使用：`sing-box help`

```
sing-box script v1.31 (personal fork)
Usage: sing-box [options]... [args]...

基本:
   v, version                                      显示当前版本
   ip                                              返回当前主机的 IP
   pbk                                             同等于 sing-box generate reality-keypair
   get-port                                        返回一个可用的端口
   ss2022                                          返回一个可用于 Shadowsocks 2022 的密码

一般:
   a, add [protocol] [args... | auto]              添加配置
   c, change [name] [option] [args... | auto]      更改配置
   d, del [name]                                   删除配置**
   i, info [name]                                  查看配置
   qr [name]                                       二维码信息
   url [name]                                      URL 信息
   sub --help                                      配置中心、节点注册、订阅授权与撤销
   sub link                                        列出个人订阅地址
   sub link add 名称 [--days 天数]                 创建个人订阅
   sub link del 名称 [名称 ...]                    撤销个人订阅及节点账号
   sub link direct 名称 [域名 ... | --clear]        查看、替换或清空个人直连域名
   log                                             查看日志
更改:
   full [name] [...]                               更改多个参数
   id [name] [uuid | auto]                         更改 UUID
   host [name] [domain]                            更改域名
   port [name] [port | auto]                       更改端口
   path [name] [path | auto]                       更改路径
   passwd [name] [password | auto]                 更改密码
   key [name] [Private key | auto] [Public key]    更改密钥
   method [name] [method | auto]                   更改加密方式
   sni [name] [ ip | domain]                       更改 serverName
   new [name] [...]                                更改协议
   web [name] [domain]                             更改伪装网站

进阶:
   dns [...]                                       设置 DNS
   dd, ddel [name...]                              删除多个配置**
   fix [name]                                      修复一个配置
   fix-all                                         修复全部配置
   fix-caddyfile                                   修复 Caddyfile
   fix-config.json                                 修复 config.json
   import                                          导入 sing-box/v2ray 脚本配置

管理:
   un, uninstall                                   卸载
   u, update [core | sh | caddy] [ver]             更新
   U, update.sh                                    更新脚本
   s, status                                       运行状态
   start, stop, restart [caddy]                    启动, 停止, 重启
   t, test                                         测试运行
   reinstall                                       重装脚本

测试:
   debug [name]                                    显示一些 debug 信息, 仅供参考
   gen [...]                                       同等于 add, 但只显示 JSON 内容, 不创建文件, 测试使用
   no-auto-tls [...]                               同等于 add, 但禁止自动配置 TLS, 可用于 *TLS 相关协议
其他:
   bbr                                             启用 BBR, 如果支持
   tfo, tcp-fast-open                              启用 TCP Fast Open (客户端 + 服务端)
   bin [...]                                       运行 sing-box 命令, 例如: sing-box bin help
   [...] [...]                                     兼容绝大多数的 sing-box 命令, 例如: sing-box generate uuid
   h, help                                         显示此帮助界面

谨慎使用 del, ddel, 此选项会直接删除配置; 无需确认
反馈问题) https://github.com/233boy/sing-box/issues
文档(doc) https://233boy.com/sing-box/sing-box-script/
```
