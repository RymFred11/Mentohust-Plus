#!/bin/sh
# menhust-plus service wrapper (rebuilt from GSWIFI K2 r1116).
# Resolves the WAN iface, waits for the NIC, then writes /tmp/root/mentohust.conf
# from UCI and execs mentohust.

. /lib/functions.sh
. /lib/functions/network.sh

umask 077
CFG=mentohust
SEC="@mentohust[0]"
LOGDIR=/tmp/mentohust
LAUNCHER_LOG="$LOGDIR/launcher.log"

mkdir -p "$LOGDIR"
exec >>"$LAUNCHER_LOG" 2>&1

uci_get() { uci -q get "$CFG.$SEC.$1"; }
notice() { printf '[%s] %s\n' "$(date '+%F %T')" "$*"; }

# Resolve the linux network device for a logical UCI interface (works with DSA).
resolve_dev() {
	local iface="$1" dev=""
	network_get_device dev "$iface" 2>/dev/null
	[ -z "$dev" ] && dev=$(uci -q -p /var/state get "network.$iface.ifname" 2>/dev/null)
	[ -z "$dev" ] && dev=$(uci -q get "network.$iface.device" 2>/dev/null)
	echo "$dev"
}

wait_nic() {
	local dev
	notice "正在等待逻辑接口 $iface 对应的网络设备…" >&2
	while :; do
		dev=$(resolve_dev "$iface")
		[ -n "$dev" ] && [ -d "/sys/class/net/$dev" ] && {
			notice "已解析网络设备：$iface -> $dev" >&2
			echo "$dev"
			return
		}
		sleep 1
	done
}

wait_carrier() {
	local dev="$1"
	notice "正在等待 $dev 链路就绪…"
	while :; do
		[ -f "/sys/class/net/$dev/carrier" ] && [ "$(cat "/sys/class/net/$dev/carrier" 2>/dev/null)" = "1" ] && {
			notice "$dev 链路已就绪"
			return
		}
		sleep 1
	done
}

en=$(uci -q get "$CFG.@option[0].enable")
[ "$en" = "1" ] || { notice "menhust-plus 未启用，退出启动器"; exit 0; }

iface=$(uci_get NetNic)
[ -z "$iface" ] && iface="wan"
notice "认证逻辑接口：$iface"

# wait_nic reports progress on stderr and returns only the device name on
# stdout, so command substitution remains unambiguous.
nic=$(wait_nic)
[ -n "$nic" ] && [ -d "/sys/class/net/$nic" ] || {
	notice "无法解析 $iface 对应的网络设备"
	exit 1
}
notice "实际认证设备：$nic"

if [ "$(uci_get DhcpMode)" = "0" ]; then
	# Wait for the device to have an IP (static or already configured).
	notice "正在等待 $nic 进入 up 状态…"
	while [ "$(cat "/sys/class/net/$nic/operstate" 2>/dev/null)" != "up" ]; do sleep 1; done
	notice "$nic 已进入 up 状态"
else
	wait_carrier "$nic"
	sleep 1
fi

mkdir -p /tmp/root/
CONF=/tmp/root/mentohust.conf
{
	echo "[MentoHUST]"
	echo "Username=$(uci_get Username)"
	echo "Password=$(uci_get Password)"
	echo "Nic=$nic"
	echo "IP=$(uci_get IP)"
	echo "Mask=$(uci_get Mask)"
	echo "Gateway=$(uci_get Gateway)"
	echo "DNS=$(uci_get DNS)"
	echo "PingHost=$(uci_get PingHost)"
	echo "Timeout=$(uci_get Timeout)"
	echo "EchoInterval=$(uci_get EchoInterval)"
	echo "RestartWait=$(uci_get RestartWait)"
	echo "MaxFail=$(uci_get MaxFail)"
	echo "StartMode=$(uci_get StartMode)"
	echo "DhcpMode=$(uci_get DhcpMode)"
	# Stay in the foreground so procd supervises the real authenticator.  Its
	# stdout/stderr are redirected to the same per-interface file formerly used
	# by MentoHUST's internal DaemonMode=3 implementation.
	echo "DaemonMode=0"
	echo "ShowNotify=20"
	echo "Version=$(uci_get Version)"
	rjcheck=$(uci_get RjCkVersion)
	[ -z "$rjcheck" ] && rjcheck=$(uci_get RjCheckVersion)
	echo "RjCheckVersion=$rjcheck"
	echo "DataFile=$(uci_get DataFile)"
	echo "DhcpScript=renewip $iface"
	echo "AuthType=$(uci_get AuthType)"
	echo "PortalIP=$(uci_get PortalIP)"
	echo "PktType=$(uci_get PktType)"
	echo "UploadVer=$(uci_get UploadVer)"
	echo "UploadIP=$(uci_get UploadIP)"
	echo "Dr8021x=$(uci_get Dr8021x)"
	echo "UsePlainTextPass=$(uci_get UsePlainTextPass)"
	echo "ForceGatewayMAC=$(uci_get ForceGatewayMAC)"
	echo "GateMAC=$(uci_get GatewayMAC)"
	echo "UseStaticDhcp=$(uci_get UseStaticDhcp)"
} > "$CONF" || exit 1
chmod 0600 "$CONF" || exit 1

AUTH_LOG="$LOGDIR/mentohust-$nic.txt"
notice "配置已生成，正在启动 /usr/sbin/mentohust；认证日志将写入 $AUTH_LOG"
exec /usr/sbin/mentohust >>"$AUTH_LOG" 2>&1
