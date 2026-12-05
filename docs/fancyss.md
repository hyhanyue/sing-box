# FancySS 按标签导入节点与故障切换

同一张个人订阅可以给路由器单独使用。在分享地址末尾加上 `/fancyss?tag=home`，发布机只返回这个接收者已获授权、带 `home` 标签且 FancySS 能安全使用的节点。接收者可以更改标签筛选，所有筛选共用这份授权。要在两台服务器之间容灾，请确认同步后至少有两台不同服务器的节点进入路由器。

## 在发布机设置候选

```sh
sing-box sub nodes
sing-box sub tag east 'Trojan-443' home
sing-box sub tag west '*' home
```

这里的 `east` 和 `west` 是已登记的来源，`Trojan-443` 用第一条命令列出的节点名替换。`'*'` 给该来源的所有节点加标签，单节点还可以有自己的标签。个人订阅的签发、同步与撤销见[多机订阅部署](subscription.md)。

1. 在 FancySS 的“订阅管理”新建配置。地址形如 `https://sub.example/s/<个人令牌>/fancyss?tag=home`。一个地址选择一个标签，中文标签使用 URL 编码，例如 `?tag=%E5%AE%B9%E7%81%BE` 选择“容灾”。省略查询参数时导入该接收者的全部兼容节点。
2. 将“允许不安全”保持关闭，选择“保存并同步”。使用自签名 AnyTLS 时，请先升级到 `hyhanyue/fancyss` 的 3.5.33 Full 版，再刷新订阅。新版有证书指纹时始终校验该指纹。[订阅配置](https://github.com/hyhanyue/fancyss/blob/1be79ef30d5ece1797c571f671bff49d5c6bbc46/fancyss/scripts/ss_node_subscribe.sh#L288)
3. 在“节点管理”核对数量和名称。例如 `【home】【香港】 east/Trojan-443` 中，每个 `【…】` 都是一个完整标签。发布机把这些标记编码在 URI 的名称片段，原版解析器会将它还原为节点名。订阅配置中的“包含关键词”也可以匹配 `【home】`。服务端的 `?tag=home` 按登记标签精确筛选。[订阅导入与关键词过滤](https://github.com/hyhanyue/fancyss/blob/1be79ef30d5ece1797c571f671bff49d5c6bbc46/fancyss/scripts/ss_node_subscribe.sh#L1636)

## 在路由器设置故障转移

先选一个候选作为当前节点并启用。在“故障转移”打开开关，至少勾选一个检测条件，例如连续三次国外状态检测失败。动作选“切换到”，再按节点库的实际情况选择策略，最后点“保存本页设置”。[该版本界面选项](https://github.com/hyhanyue/fancyss/blob/1be79ef30d5ece1797c571f671bff49d5c6bbc46/fancyss/webs/Module_shadowsocks.asp#L16930)

| 路由器上的候选范围 | 配置 | 故障时的行为 |
| --- | --- | --- |
| 指定两个带标签的节点，路由器还保留其他线路 | 选“备用节点”，指定第二台服务器的节点 | 插件对调当前节点与备用节点并重启代理。下次故障可切回原节点。重新订阅后若删除或改名，请复核这两个选择。 |
| 三个及以上候选，整个节点库均属于该标签 | 只向专用节点库导入这一份筛选后的订阅，确认没有其他订阅或手工节点。选“下个节点”，或先运行 Web 延迟测试、启用定时测试，再选“web延迟最低的节点” | 前者按整个节点列表顺序切换。后者读取已有测速结果，跳过当前节点、无效结果及已删除节点，选延迟最低项。没有可用测速结果时会改走全局的“下个节点”。 |
| 混合节点库中，从三个及以上同标签候选测速择优 | 本仓库另提供可选的[混合节点标签补丁](../deploy/fancyss/README.md) | 补丁按节点名称前缀里的完整标签选择备用节点。指定标签下没有有效测速结果时保留当前节点。 |

原版故障转移对“下个节点”和“web延迟最低的节点”都使用全局节点范围。订阅管理里的分组和“包含关键词”只影响导入，Clash 的 `proxy-groups` 也不会配置此处的故障转移。“下个节点”在全局只剩一个节点时会关闭插件。[故障动作](https://github.com/hyhanyue/fancyss/blob/1be79ef30d5ece1797c571f671bff49d5c6bbc46/fancyss/scripts/ss_status_main.sh#L243) · [测速结果选择](https://github.com/hyhanyue/fancyss/blob/1be79ef30d5ece1797c571f671bff49d5c6bbc46/fancyss/scripts/ss_status_main.sh#L26)

混合节点库使用补丁时，请为目标池选一个专用标记。其他订阅或手动节点若在名称前缀中使用同一个 `【home】`，路由器也会将其识别为候选。

## 协议与证书

专用格式为标准 Base64 编码的 URI 列表，每行一个节点。FancySS 在导入时解码，各节点沿用接收者自己的 UUID 或密码。[该版本格式检测](https://github.com/hyhanyue/fancyss/blob/1be79ef30d5ece1797c571f671bff49d5c6bbc46/fancyss/scripts/ss_node_subscribe.sh#L2169)

| 项目中的节点 | 导出结果 |
| --- | --- |
| VLESS + REALITY / TCP | 保留 SNI、X25519 公钥 `pbk`、短 ID `sid`、客户端指纹 `fp` 及原有的 Vision flow。服务端使用空短 ID 时可正常表示。 |
| VLESS + TLS / TCP、WS、HTTPUpgrade | 保留传输、路径、Host 和 SNI。有证书 pin 时写入 `pcs`。 |
| Trojan + TLS / TCP、WS | 保留 SNI 与 `pcs`。WS 会导入为插件的 WebSocket 传输，保留 Host 和路径。 |
| AnyTLS / TCP，使用路由器信任的证书 | Full 版使用独立的 `anytls-zig` 转发 TCP，导入时保留 `insecure=0` 和原有 SNI。Lite 会跳过 AnyTLS。 |
| 带证书 pin 的 AnyTLS | 导出 `insecure=0` 和 `pcs`。本 fork 的 3.5.33 Full 将其保存为 `anytls_pcs`，并在代理连接的 TLS 握手中核对叶证书。错误指纹会使连接失败。Lite 会跳过 AnyTLS。 |
| 旧 H2，包括 VLESS-HTTP2-REALITY，以及 Trojan HTTPUpgrade | 跳过。包内 Xray 26.6.1 已移除旧 H2，FancySS 的 Trojan 生成器只会生成 TCP 或 WS。 |

发布机的 Mihomo `fingerprint` 是叶证书完整 DER 的 SHA-256。导出器将它规范化为 64 个十六进制字符，写入 URI 参数 `pcs`，原版解析器写入 `xray_pcs` 或 `trojan_pcs`，运行配置最终使用 `tlsSettings.pinnedPeerCertSha256`。`client-fingerprint` 单独映射到 VLESS 的 `fp`，用于 TLS ClientHello。证书公钥的 SPKI 哈希使用另一种输入，不能填入 `pcs`。[VLESS 出站](https://github.com/hyhanyue/fancyss/blob/1be79ef30d5ece1797c571f671bff49d5c6bbc46/fancyss/ss/ssconfig.sh#L4297) · [Trojan 出站](https://github.com/hyhanyue/fancyss/blob/1be79ef30d5ece1797c571f671bff49d5c6bbc46/fancyss/ss/ssconfig.sh#L4785) · [AnyTLS 启动参数](https://github.com/hyhanyue/fancyss/blob/1be79ef30d5ece1797c571f671bff49d5c6bbc46/fancyss/ss/ssconfig.sh#L5188) · [Xray TLS 指纹定义](https://xtls.github.io/en/config/transports/tls.html#tlsobject)

混合订阅只输出兼容节点，发布服务日志记录跳过原因与数量。所有候选都无法导出时，渲染器抛出 `ValueError`，HTTP 端点返回 `422`。有效订阅找不到指定标签时返回 `404`。导出器按 Full 的能力生成订阅，Lite 在路由器上再次过滤。Lite 的容灾标签中应有至少两条可用的 VLESS 或 Trojan。固定证书续签或替换后，重新同步发布机和路由器订阅以取得新指纹。

## 3.5.30 的历史验证记录

适配目标为 `hyhanyue/fancyss` 默认分支 `3.0` 的提交 `1be79ef3`，插件版本 `3.5.30`。该分支的 `fancyss_hnd_v8_full.tar.gz` 与实测文件的 Git 对象相同（`7211f43e`）。以下验证在隔离容器中运行包内的 Linux ARM64 程序。[对应源码](https://github.com/hyhanyue/fancyss/tree/1be79ef30d5ece1797c571f671bff49d5c6bbc46) · [该分支安装包](https://github.com/hyhanyue/fancyss/blob/1be79ef30d5ece1797c571f671bff49d5c6bbc46/packages/fancyss_hnd_v8_full.tar.gz)

- `sub-tool 0.1.18` 按订阅脚本使用的 `--format fancyss --include-raw --sub-ai 0` 解析实际渲染结果，验证 full/lite 过滤、中文关键词、IPv6、个人凭据、WS/HTTPUpgrade、REALITY 参数及证书 pin。
- 从导入结果调用发行包的 `ss_webtest_gen.sh`，使用本地字段读写替代路由器 DBus。Xray `26.6.1-94ffd50` 加载了生成的出站配置。用 sing-box 1.14.7 生成自签名叶证书，在容器回环连接 VLESS TCP、WS、HTTPUpgrade 及 Trojan TCP、WS 的测试服务。五种组合均在正确 pin 下收到目标 HTTP 响应，改用错误 pin 后五种均被 Xray TLS 验证拒绝。
- 用测试用节点 ID 执行原版故障转移函数，验证两节点主备双向交换及全局最低延迟选择。REALITY 验证到导入与 Xray 配置加载，AnyTLS 验证到导入与启动脚本。路由器固件安装、透明代理与真实 WAN 断线切换未作真机测试。

在仓库根目录执行以下命令可运行导出回归。将环境变量 `FANCYSS_SUB_TOOL` 设为3.5.33 对应的可执行 `sub-tool` 路径，还会运行包含 AnyTLS 指纹的导入测试。

```sh
python3 -B -m unittest discover -s tests -p test_fancyss.py -v
```
