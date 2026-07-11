_enable_tfo() {
    local tfo_conf=${TFO_SYSCTL_CONF:-/etc/sysctl.conf}
    local sysctl_bin=${TFO_SYSCTL_BIN:-$(type -P sysctl)}
    local tfo_value

    [[ -x $sysctl_bin ]] || err "系统缺少 sysctl，无法启用 TCP Fast Open."

    # Keep the setting idempotent and compatible with the distributions
    # already supported by this project.
    [[ -f $tfo_conf ]] || touch "$tfo_conf" || err "无法创建 sysctl 配置: $tfo_conf"
    sed -i '/^[[:space:]]*net\.ipv4\.tcp_fastopen[[:space:]]*=/d' "$tfo_conf" || err "无法更新 sysctl 配置: $tfo_conf"
    echo "net.ipv4.tcp_fastopen = 3" >>"$tfo_conf" || err "无法写入 sysctl 配置: $tfo_conf"

    "$sysctl_bin" -w net.ipv4.tcp_fastopen=3 &>/dev/null || err "内核拒绝启用 TCP Fast Open."
    tfo_value=$("$sysctl_bin" -n net.ipv4.tcp_fastopen 2>/dev/null)
    [[ $tfo_value == 3 ]] || err "TCP Fast Open 未正确启用，当前值: ${tfo_value:-未知}."

    _green "\n已启用 TCP Fast Open (客户端 + 服务端), net.ipv4.tcp_fastopen = 3\n"
}
