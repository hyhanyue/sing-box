# sing-box 订阅内网分流改造与使用说明

通用 Clash 订阅会在 `MATCH,PROXY` 前加入私网、环回、链路本地 IP 和 `.local` 域名的 `DIRECT` 规则。管理员还可按接收者配置额外的直连域名，普通链接和带标签的 Clash 链接共用同一份设置。空节点订阅使用 `REJECT`。FancySS 的分流规则由路由器管理。

## 配置个人直连域名

在发布机运行 `sb`，选择 **11) 订阅链接管理 → 4) 配置直连域名**，再按编号选择接收者。可查看、替换或清空自定义列表。替换时用空格或逗号分隔条目，并输入仍需保留的旧条目。

- `office.example.test` 生成 `DOMAIN-SUFFIX`，匹配该域名和子域名。
- `*intranet*` 生成 `DOMAIN-KEYWORD`，匹配域名中出现该关键词的连接。

也可以在发布机运行以下命令。把 `Alice` 换成对应的接收者名称。

```sh
sb sub link direct Alice
sb sub link direct Alice office.example.test '*intranet*'
sb sub link direct Alice --clear
```

命令保存后刷新原订阅即可。清空个人列表后，默认的本地直连规则继续生效。

## 更新订阅发布机

按[多机订阅部署说明](subscription.md)更新发布机脚本。更新前备份旧脚本与 `/etc/sing-box/subscription/` 下的状态和密钥。更新发布机的 `/etc/sing-box/sh/` 后，根据系统重启订阅服务。

```sh
# systemd
systemctl restart sing-box-subscription
# OpenRC
rc-service sing-box-subscription restart
```

如需回滚，恢复旧脚本并重启同一服务，保留现有订阅状态和密钥。

## 验证分流

1. 刷新原订阅，在 Clash 配置中确认个人 `DIRECT` 规则排在 `MATCH,PROXY` 前。另一个接收者的订阅只会包含其自己的自定义规则。
2. 在 FlClash 的请求列表中检查新连接是否走 `DIRECT`。如果客户端扩展会插入匹配所有 TCP 或 UDP 的规则，把内网直连规则排在这些规则前。
3. 直连依赖当前网络可以解析并访问目标。需要公司网络、VPN 或账号权限的服务仍须满足相应条件。
