# 从节点主动注册到 HTTPS 配置中心

现有三台服务器可选一台兼任配置中心，另外两台运行从节点服务。中心负责签发个人订阅、保存节点清单及每个人的授权。从节点主动通过 HTTPS 注册，领取属于本机的账号变更，应用后上报节点清单和执行结果。中心只需要一个可访问的 HTTPS 地址。新增服务器可以直接加入，中心无需持有各节点的 SSH 私钥。

各机准备本分支的脚本、Python 3.9+、OpenSSL 3+ 和系统 CA 证书。中心准备系统时区数据（`tzdata`）、指向自己的订阅域名以及提供 TLS 的 Caddy。从节点出站能直连中心的 HTTPS 端口，各节点原有的代理端口要能被客户端访问。以下管理命令使用 root 执行。

## 安装本次交付的脚本

已安装本 fork 的主服务器可用下列命令从 GitHub 升级管理脚本，并让订阅服务加载新版。

```sh
sb update sh v1.31
systemctl restart sing-box-subscription
sb sub link
```

使用 OpenRC 的主服务器执行 `rc-service sing-box-subscription restart` 加载新版。也可以下载 GitHub 的 v1.31 源码包 `sing-box-1.31.tar.gz`，复制到服务器后从存放压缩包的目录更新脚本与服务模板。

```sh
tar -xzf sing-box-1.31.tar.gz -C /etc/sing-box/sh --strip-components=1 \
  sing-box-1.31/install.sh sing-box-1.31/sing-box.sh sing-box-1.31/src sing-box-1.31/deploy/subscription
chmod 0755 /etc/sing-box/sh/sing-box.sh
sing-box sub --help
```

已注册的 systemd 从机执行 `sb update sh v1.31` 和 `systemctl restart sing-box-subscription-agent`。OpenRC 从机使用 `rc-service sing-box-subscription-agent restart`。升级后沿用本机已有身份。新机器可以完整解包，在 `sing-box-1.31` 目录中执行 `bash install.sh --local-install`，再通过 `sing-box add` 添加节点。

`sing-box update sh` 按 GitHub 默认分支上的版本下载对应标签。若本机脚本版本更新，自动检查会保留本机版本。使用本地交付包期间，也可继续用同一来源的脚本包更新。

## 初始化中心与日程

在中心执行以下示例。`sub.example.net` 换成你的订阅域名，`local.example.net` 换成客户端连接中心这台机器上的代理时使用的地址。中心也提供代理时才需要第二行。

```sh
sing-box sub init sub.example.net
sing-box sub source-add local local.example.net
sing-box sub schedule 03:00 Asia/Shanghai
```

每天的时间和 IANA 时区由部署者设置。调度器约每分钟检查一次，到点各机同步节点清单。默认保留相同接收者的链接、UUID 和密码。停机错过时间时会补最近应执行的一次，同一日夏令时回拨只刷新一次。在中心手动同步可执行 `sb sub sync`。

## 从机主动上报节点变更

在已注册的从机上执行 `sb add`、`sb change` 或 `sb del`，代理服务会在下一次出站 HTTPS 连接时通知中心，默认间隔约 15 秒。中心在响应中要求更新清单，从机随即上报可发布的节点信息。中心收到有效回执即更新原订阅，客户端下次刷新便能看到变更。从机可以用 `sb sub agent-once` 立即上报一次，中心用 `sb sub nodes` 查看结果。离线期间的修改在重连后合并上报。通过 SSH 管理的来源仍走中心的定时或手动同步。

首次注册时使用短 Token。日常通知和回执自动使用本机长期 Token、一次性挑战和 Ed25519 签名，中心核对已登记的出口 IP。从机只需出站连接中心。通知只带变更摘要，回执包含公开清单，节点原始登录密码和机器签名私钥保存在从机。

## 每隔几天轮换协议密码和 UUID

主服务器和所有参与轮换的来源先升级到 v1.31 或更新版本。在主服务器输入 `sb` 选择 **12) 协议凭据轮换**，或使用以下命令。

```sh
sb rotate                         # 查看下一次准备、发布时间和正在轮换的来源
sb rotate 1 --lead 10 --grace 30  # 每天轮换，提前 10 分钟准备，旧凭据过渡 30 分钟
sb rotate 7 --lead 5 --grace 60   # 每 7 天轮换，提前 5 分钟准备，旧凭据过渡 60 分钟
sb rotate off                     # 停止发起新一轮，完成已开始的交接
```

第一轮以启用后的下一个同步时刻为准，以后按所设天数重复。轮换跟随中心的同步时间和时区，未设置时采用北京时间 03:00。下面是每日轮换、提前 10 分钟准备、过渡 30 分钟时的安排。

- **02:50** 起各来源准备新的 VLESS UUID 和 AnyTLS、Trojan、Hysteria2 密码。此时各来源开始同时接受新旧登录，订阅继续提供旧凭据。
- **03:00** 起，中心按来源发布已经准备并确认的新凭据。离线或应用失败的来源继续提供上次确认的凭据，恢复后单独切换。
- **03:30** 起，按时发布且已确认切换的来源可以清除旧凭据。延迟发布的来源从实际发布时起计算过渡时间。每次使用新配置重启 sing-box 时，当前连接可能短暂重连。

端口、证书和个人订阅地址继续沿用。客户端应在过渡期内刷新订阅，离线客户端恢复后也可用原订阅地址获取新配置。直接保存的单节点链接带有当时的登录凭据，切换后可在来源上用 `sb url <配置名>` 获取新链接。撤销个人分享仍会移除该人的各代账号。

## 启动 HTTPS 发布和调度

在发布机按所用系统执行一组命令。服务文件随脚本安装在 `/etc/sing-box/sh/deploy/subscription`。先执行 `sub init`，再启动服务。

**systemd**

```sh
cd /etc/sing-box/sh/deploy/subscription/systemd
install -m 0644 sing-box-subscription.service sing-box-subscription-tick.service sing-box-subscription-tick.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now sing-box-subscription.service sing-box-subscription-tick.timer
systemctl list-timers sing-box-subscription-tick.timer
```

**Alpine / OpenRC**

```sh
cd /etc/sing-box/sh/deploy/subscription/openrc
for unit in sing-box-subscription sing-box-subscription-tick; do
    install -m 0755 "$unit" "/etc/init.d/$unit"
    rc-update add "$unit" default
    rc-service "$unit" start
done
```

OpenRC 用 `supervise-daemon` 守护发布进程和轮询进程。失败来源写入 `/var/log/sing-box/subscription.log`。systemd 下用 `journalctl -u sing-box-subscription-tick.service` 查看。

新建中心默认对外使用 **TCP 58473**。在主服务器的防火墙和云安全组中放行入站 TCP 58473。从节点向这个端口发起 HTTPS 连接，个人订阅链接也会带 `:58473`。可以在首次初始化时用 `--https-port` 指定其他端口。已初始化的中心沿用其保存的地址，可用 `sing-box sub status` 查看。

本仓库生成的 Caddyfile 包含 `import /etc/caddy/sites/*.conf`。若使用自定义 Caddyfile，请加上此导入。只开放高端口时，请用已有的可信证书，或通过 DNS 验证签发并续期。在下面的命令生成站点文件后，使用已有证书时，在站点块内添加 `tls /实际路径/fullchain.pem /实际路径/privkey.pem` 再验证配置。[Caddy 证书验证方式](https://caddyserver.com/docs/automatic-https#acme-challenges)

```sh
mkdir -p /etc/caddy/sites
sing-box sub caddy > /etc/caddy/sites/sing-box-subscription.conf
caddy validate --config /etc/caddy/Caddyfile
# systemd
systemctl restart caddy
# Alpine / OpenRC 使用 rc-service caddy restart
```

发布程序默认监听 `127.0.0.1:18765`。Caddy 为订阅域名提供 TLS。只向接收者发送 HTTPS 地址，保持此站点及其上游代理的请求路径日志关闭，路径中的随机令牌可直接使用该授权。

## 把一台新服务器挂到中心

1. **在中心签发一个短时 Token。** 每台新机领取一个，默认 10 分钟有效，可以用 `--minutes` 设置为 1 到 60 分钟。在自己的 SSH 终端之间传递完整 Token。首次认领的人可以登记一台机器，因此请把它当作临时密码保管。发错时执行 `sing-box sub invite-clear` 可作废所有待认领的 Token。若希望只允许特定出口认领，可以另加 `--ip 从机出口IP`。

   ```sh
   sing-box sub token
   ```

2. **在新机填主 IP 并粘贴 Token。** 把下面的示例 IP 换成主服务器的实际 IPv4 或 IPv6。按提示粘贴，不回显。新机会直连该 IP，用 Token 携带的中心域名和端口验证 TLS，然后启动 systemd 或 OpenRC 服务并设为开机自动运行。

   ```sh
   sing-box sub join 203.0.113.10
   ```

   新机自动以主机名加随机后缀命名，同名 VPS 可以分别加入。`--name east` 可指定易识别的名称。中心用连接上观察到的公网 IP 作为节点地址。若客户端应连接另一个域名或 NAT 入站地址，可加 `--address east.example.net`。需要自行管理后台进程时，加 `--no-enable`。

   若中心用私有 CA 签发证书，在**主服务器**执行 `sing-box sub token --ca-file /path/to/root-ca.pem`，新机仍只需主 IP 和完整 Token。旧格式裸注册码可通过 `sing-box sub invite` 签发，默认 30 分钟有效。用裸注册码时手动填写中心的完整地址，例如 `sing-box sub join https://sub.example.net:58473 --enable`。

3. **在中心查看结果。** `status` 显示来源、最近联系时间和是否已确认授权，`nodes` 列出各机的节点及标签。以后增加第 4 台时，重复签发和加入即可。已经发出去的个人订阅会在该机确认后包含新节点。

   ```sh
   sing-box sub status
   sing-box sub nodes
   ```

从节点默认每 15 秒联系中心一次，可在 `join` 时通过 `--interval` 调整。在节点上执行 `sing-box sub agent-once` 可立即领取一次任务。

## 短 Token 如何换成长期凭据

新机首次加入时，用操作系统的安全随机源分别生成一个 256 位机器 Token 和一对 Ed25519 密钥。注册请求向中心提交机器 Token 的 SHA-256 摘要和公钥。中心接受注册时，长期凭据立即生效，短 Token 已被该机认领。节点收到确认后会从本机状态中移除短 Token。

长期 Token 和签名私钥保存在节点的 `/etc/sing-box/subscription-agent/`，目录权限为 `0700`，文件为 `0600`。重启、断线重连和每天的清单同步都会复用这份身份，无需重新领码。中心完成该机的退役后，原凭据失去节点访问权限。服务器重装且丢失这份身份时，需要从中心签发新的短 Token 重新加入。

## 公网如何验证这台机器

每次注册、领取任务或提交回执前，中心发一个有效期 60 秒的一次性随机挑战，并告诉从节点本次连接的来源 IP。从节点用本机私钥对挑战、来源名、IP、操作和请求内容一起签名。中心核对登记的 IP、公钥和本次请求，成功后才接受。其他机器即便共用同一出口 IP，也需要各自的私钥。抓取的一次上报无法重放。HTTPS 保护传输内容，Ed25519 用于验证发送方身份和请求内容。[Ed25519 签名标准](https://www.rfc-editor.org/rfc/rfc8032)

用主 IP 加入时，连接会直达中心 Caddy，TLS 仍核对中心配置的域名或 IP。生成的 Caddy 配置使用实际对端地址覆盖来源 IP 请求头。若订阅域名前面有 CDN，新机可填写中心源站 IP，中心便能看见从机的出口 IP。出口 IP 变更时，先通过云服务商面板等独立渠道核对新地址，再在中心执行 `sing-box sub rebind east 203.0.113.9`。之后该机须从新地址使用原私钥签名。

公网只开放个人订阅下载和机器挑战、注册、领取、回执接口。签发和撤销均在中心本机执行。中心保存机器公钥和令牌摘要。节点的签名私钥不会上传。每台机器只拿到属于自己的节点账号配置。服务限制请求体和并发数；同一来源每分钟累计 12 次无效认证会收到 `429`，机器注册、机器控制和订阅下载分别计数。IPv6 按 `/64` 计数。

## 授权、撤销与迁移

在主服务器上，以 root 身份输入 `sb`，选择 **11) 订阅链接管理**。菜单中可以查看全部地址、新增个人授权，或从名单中选择要撤销的编号。新增时有效天数留空即为长期。撤销时可输入多个编号，核对名称并输入 `y` 后生效。按 `0` 返回主菜单。相同的操作也可以直接通过命令执行。

```sh
sb sub link                       # 列出所有有效订阅及到期时间
sb sub link add Alice --days 30   # 单独给 Alice 开通 30 天
sb sub link del Alice             # 撤销 Alice 的所有订阅格式及节点账号
```

每个名称对应一份授权。查询和新增时都会给出两个完整 HTTPS 地址，通用地址供小火箭和 FlClash 使用，FancySS 地址可直接填进路由器的订阅设置。只查一个人可以运行 `sb sub link --name Alice`。按节点标签取地址可以运行 `sb sub link --name Alice --tag home`。标签筛选共用该人的令牌，撤销名称后所有格式和标签地址一并失效。

`--days` 从签发时起按 24 小时计，省略表示长期有效。同时撤销多份订阅可以运行 `sb sub link del Alice Bob`。已有脚本仍可使用 `sb sub grant` 和 `sb sub revoke`。

旧版只保存订阅令牌摘要。升级后，列表会标记尚待原客户端刷新的旧订阅。用原地址成功刷新一次，再次运行 `sb sub link` 就能查到原来的完整地址。中心按摘要校验请求，并用本机独立密钥加密保存可供管理员查询的令牌。迁移或备份主服务器时，请一并保全私有目录 `/etc/sing-box/subscription/` 中的状态和密钥。

在小火箭新建 `Subscribe`（订阅）类型的服务器，在 FlClash 的配置页面添加 URL，填入同一个个人链接即可。FancySS 在这个链接后加 `/fancyss?tag=home`，使用方法见[标签与故障切换](fancyss.md)。日后在已登记的服务器增加节点，发布机到点同步，也可运行 `sing-box sub sync` 提前更新。各客户端在下次刷新订阅时取得新节点，可以按各自的设置自动或手动刷新。

通用 Clash 订阅默认直连本地地址。发布机可按接收者配置额外的直连域名，参见[订阅内网分流说明](subscription-intranet.md)。

已加入配置中心的机器通过 `sing-box add hy2` 新建节点后，运行 `sing-box sub sync` 或等下一次定时同步即可更新个人订阅。较早安装的私有 HY2 节点需要在入站的 `tag` 前加上 `subscription/` 才会加入。支持原生 QUIC、单向 TLS 和密码认证。对于自签证书，FancySS 链接通过 `pinSHA256` 保留证书指纹。

发布机即时拒绝已撤销或已到期的链接。主动注册的来源在下一次轮询领取撤销指令，默认约 15 秒，再删除该人的账号、重启 sing-box 并向中心确认。该人即使保留着旧配置也无法再连接这台节点。**授权变化引起服务重启时，该台服务器上其他人的现有连接也会短暂中断，可以用原配置重连。**

如果以前直接把管理员使用的 `vless://`、`trojan://` 或 `anytls://` 链接交给过别人，可在来源上更换该原始密码或 UUID，或启用上述协议凭据轮换，待过渡期结束后通过个人订阅分享。个人订阅的撤销针对该接收者的独立账号。

有来源尚未回执时，管理命令可能返回 `2`。用 `sing-box sub status` 查看待确认的机器。失去与中心联系的机器仍可能接受已缓存的账号，恢复后会主动补领撤销指令。来源暂时离线时，其他有效接收者仍可获取该来源上次确认的节点清单。

部分旧的 WS、H2 或 HTTPUpgrade 节点使用原始账号凭据作为公开路径。同步会跳过这些节点并提示来源。在源机运行 `sing-box change <配置文件名> path auto` 设置独立路径，更新原有客户端的路径后再执行 `sing-box sub sync`。新建节点默认生成独立路径。

下线节点前，在发布机执行 `sing-box sub source-remove east`，等该来源成功清除共享账号后再停机。卸载发布机也会先撤销链接并清理所有已登记来源，期间保留重试所需的状态。迁移同一发布机时应保全私有目录 `/etc/sing-box/subscription`，节点侧的 `/etc/sing-box/subscription-node` 保存对应的授权版本，`/etc/sing-box/subscription-agent` 保存本机注册身份。备份按凭据保管。

## 已有 SSH 管理的机器

需要继续使用 SSH 管理的来源可用 `sing-box sub source-add east east.example.net --ssh sb-east`。在中心 root 的 SSH 配置设置 `sb-east`、远端用户 `root` 和专用密钥，将已核对的主机密钥加入 `known_hosts`。在远端 `authorized_keys` 中将中心的公钥限制为 `restrict,command="/usr/local/bin/sing-box sub apply"`。注册模式与 SSH 模式可在不同来源上共用；同一台机器只登记一次。

## 本地验证

在仓库根目录执行 `python3 -B -m unittest discover -s tests -p 'test_*.py'` 可运行注册、回执、离线补撤销、清单同步、标签导出和原有来源的回归测试。也可用真实二进制在回环网络验证 HTTPS 注册和撤销后的连接行为。

```sh
python3 -B tests/live_subscription.py --sing-box /path/to/sing-box --mihomo /path/to/mihomo --caddy /path/to/caddy
```
