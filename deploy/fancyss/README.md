# FancySS 混合节点列表的标签故障切换

当路由器同时保留其他订阅或手动节点时，本补丁能将 FancySS 的“切换到 Web 延迟最低节点”限制在指定标签内。它复用插件原有的故障检测、Web 延迟结果和节点切换流程。订阅导出的节点名称以 `【标签】` 开头。

## 在现有路由器上更新

交付文件 `fancyss-3.5.30-tag-failover.sh` 基于 `hyhanyue/fancyss` 的 `3.0` 分支、提交 `1be79ef3`。将它复制到路由器的 `/tmp/fancyss-3.5.30-tag-failover.sh`，然后在路由器上执行以下命令。两次 SHA-256 校验都通过时才备份并替换脚本。若现有文件的校验值不同，使用下节的源码补丁与自己的改动合并。[对应的原文件](https://github.com/hyhanyue/fancyss/blob/1be79ef30d5ece1797c571f671bff49d5c6bbc46/fancyss/scripts/ss_status_main.sh)

```sh
(
    set -e
    cd /koolshare/scripts
    upload=/tmp/fancyss-3.5.30-tag-failover.sh
    printf '%s  %s\n' d74fb7dd05aeaef0557941aab7a884b8d1157385028797610c91f84c01d5f27b ss_status_main.sh | sha256sum -c -
    printf '%s  %s\n' 50d75fc744cfafaa0a2d42bc04e1a1bd54ab12452c744a9b2a684b39f0ec8d4b "$upload" | sha256sum -c -
    cp -p ss_status_main.sh ss_status_main.sh.before-tag-3.5.30
    cp "$upload" ss_status_main.sh.tag-new
    chmod 0755 ss_status_main.sh.tag-new
    mv -f ss_status_main.sh.tag-new ss_status_main.sh
)
```

## 在自己的 FancySS 源码中保留改动

在 FancySS 工作树根目录执行以下命令，之后按原流程构建和安装插件。将改动纳入自己的构建后，后续重新安装插件也会带上标签功能。

```sh
git apply --check /path/to/sing-box/deploy/fancyss/tag-failover.patch
git apply /path/to/sing-box/deploy/fancyss/tag-failover.patch
```

## 设置标签和切换方式

1. 在发布机给来自不同服务器的候选节点设置同一标签，例如 `sing-box sub tag hk '*' home` 和 `sing-box sub tag jp '*' home`。向路由器导入个人订阅地址加 `/fancyss?tag=home` 后取得的节点清单。
2. 在路由器上执行 `dbus set ss_failover_pool_tag=home`。在 FancySS 里启用 Web 延迟测速和故障转移，选择“切换节点”中的“切换到 Web 延迟最低节点”，将一个带有 `【home】` 的节点设为当前节点。保存设置并重启插件，使故障检测进程加载更新后的脚本。

发生故障时，插件会排除当前节点、已删除节点、测速失败的节点和其他标签的节点，再选取剩余候选中延迟最低的一个。如果没有合格备用节点，插件保留当前选择并记日志，下次故障检查时再试。其他节点仍可手动使用。运行 `dbus remove ss_failover_pool_tag` 即可恢复全局选择。

若需恢复原脚本，可将 `/koolshare/scripts/ss_status_main.sh.before-tag-3.5.30` 复制回 `/koolshare/scripts/ss_status_main.sh`，然后重启插件。

在开发机上可用该分支的原文件验证选择器。

```sh
python3 tests/check_fancyss_failover.py /path/to/fancyss/fancyss/scripts/ss_status_main.sh
```
