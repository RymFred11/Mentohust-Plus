-- Reconstructed from Lua 5.1/LNUM bytecode in r1116.
-- Separately licensable original UI contributions only: see LICENSES/LuCI.md.
-- The original generated roughly 700 VM instructions by appending each HTML
-- fragment separately. This version factors that repetition into upload_row().
require("luci.tools.webadmin")

local m = Map(
    "mentohust",
    "menhust-plus",
    "校园网认证与 GSConfig 配置导入"
)

local upload_url = luci.dispatcher.build_url(
    "admin", "services", "mentohust", "upload"
)

local function submit_button(filename, exists)
    local style = exists and "cbi-input-replace" or "cbi-input-apply"
    local label = exists and "替换" or "上传"
    return '<button type="submit" class="cbi-button ' .. style .. '" ' ..
        'name="filename" value="' .. filename .. '" formmethod="post" ' ..
        'formenctype="multipart/form-data" formaction="' .. upload_url .. '" ' ..
        'onclick="this.innerHTML=\'' .. "正在上传…" ..
        '\';">' .. label .. '</button>\n'
end

local function upload_row(field, filename, delete_action)
    local path = "/etc/mentohust/" .. filename
    local html = '<div class="cbi-section-node">\n' ..
        '<div class="cbi-value cbi-value-last">\n' ..
        '<label class="cbi-value-title" for="' .. field .. '">' .. filename .. ':</label>\n' ..
        '<div class="cbi-value-field">\n' ..
        '<input type="file" name="' .. field .. '" id="' .. field .. '" />\n' ..
        submit_button(filename, nixio.fs.access(path))

    if nixio.fs.access(path) then
        html = html .. '<input type="reset" class="cbi-button cbi-input-reset" value="' ..
            "删除" .. '" onclick="location=\'' ..
            luci.dispatcher.build_url("admin", "services", delete_action) .. '\'"/>\n'
    end

    return html .. '</div>\n</div></div>\n'
end

local gsconfig = '</div></div></div>\n' ..
    '<div class="cbi-section-node">\n<div class="cbi-value cbi-value-last">\n' ..
    '<label class="cbi-value-title" for="gsconfig">GSConfig:</label>\n' ..
    '<div class="cbi-value-field">\n' ..
    '<input type="file" name="gsconfig" id="gsconfig" />\n' ..
    '<button type="submit" class="cbi-button cbi-input-apply" ' ..
    'name="filename" value="GSConfig.tar.gz" formmethod="post" ' ..
    'formenctype="multipart/form-data" formaction="' .. upload_url .. '" ' ..
    'onclick="this.innerHTML=\'' .. "正在导入…" ..
    '\';">' .. "导入 GSConfig" .. '</button>\n' ..
    '<div class="cbi-value-description"><span class="cbi-value-helpicon">' ..
    '<img src="/luci-static/resources/cbi/help.gif" alt="帮助"></span>' ..
    "请选择 GSConfig.tar.gz。导入会修改 WAN 和认证配置，并重新连接网络。" .. '</div>\n'

local start = m:section(TypedSection, "option", "服务设置")
start.anonymous = true
local enable = start:option(
    Flag,
    "enable",
    "启用",
    "启用校园网认证服务" .. gsconfig
)
enable.default = "0"

local uploads = upload_row("8021x", "8021x.exe", "delete8021x")
uploads = uploads .. upload_row("w32n55", "W32N55.dll", "deletew32n55")
uploads = uploads .. upload_row("suconfig", "SuConfig.dat", "deletesuconfig")
uploads = uploads .. upload_row("mpfa", "DataPackA.mpf", "deletempfa")
uploads = uploads .. upload_row("mpfb", "DataPackB.mpf", "deletempfb")
uploads = uploads .. upload_row("inode", "iNode.vif", "deleteinode")
uploads = uploads .. upload_row("inodedat", "inode-gs.dat", "deleteinodedat")
uploads = uploads .. upload_row("drfile", "DrAuthSvr.dll", "deletedrcom")

local upload_section = m:section(
    TypedSection,
    "option",
    "客户端文件",
    uploads
)
upload_section.anonymous = true

local s = m:section(TypedSection, "mentohust", "认证参数")
s.anonymous = true

local o = s:option(Value, "Username", "用户名")
o.default = ""

local pw = s:option(Value, "Password", "密码")
pw.password = true
pw.rmempty = false
pw.default = ""

local iface = s:option(ListValue, "NetNic", "网络接口")
iface.default = "wan"
luci.tools.webadmin.cbi_add_networks(iface)

local auth = s:option(ListValue, "AuthType", "认证方式", "默认值为 0")
auth:value("0", "0（锐捷）")
auth:value("1", "1（iNode，开发中）")
auth:value("2", "2（H3C Portal）")
auth:value("3", "3（Dr.COM，开发中）")
auth:value("4", "4（Dr.COM 802.1X，开发中）")
auth:value("5", "5（Dr.COM Socket，开发中）")
auth.default = "0"

local portal = s:option(Value, "PortalIP", "Portal 服务器 IP",
    "填写认证服务器的 IP 地址")
portal.default = "0.0.0.0"
for _, v in ipairs({ "2", "3", "4", "5" }) do portal:depends("AuthType", v) end

local startmode = s:option(ListValue, "StartMode", "发现方式", "默认值为 0")
startmode:value("0", "0（标准）")
startmode:value("1", "1（锐捷）")
startmode:value("2", "2（赛尔）")
startmode:value("3", "3（广播）")
startmode.default = "0"
for _, v in ipairs({ "0", "1", "4" }) do startmode:depends("AuthType", v) end

local pkttype = s:option(ListValue, "PktType", "报文类型", "默认值为 0")
pkttype:value("0", "0（单播）")
pkttype:value("1", "1（组播）")
pkttype.default = "0"
pkttype:depends("AuthType", "0")
pkttype:depends("AuthType", "1")

local uploadver = s:option(ListValue, "UploadVer", "上报客户端版本", "默认值为 1")
uploadver:value("0", "0（否）")
uploadver:value("1", "1（是）")
uploadver.default = "1"
uploadver:depends("AuthType", "1")
uploadver:depends("AuthType", "2")

local uploadip = s:option(ListValue, "UploadIP", "上报 IP 地址", "默认值为 1")
uploadip:value("0", "0（否）")
uploadip:value("1", "1（是）")
uploadip.default = "1"
uploadip:depends("AuthType", "1")
uploadip:depends("AuthType", "2")

local dr8021x = s:option(ListValue, "Dr8021x", "802.1X UDP", "默认值为 0")
dr8021x:value("0", "0（否）")
dr8021x:value("1", "1（是）")
dr8021x.default = "0"
dr8021x:depends("AuthType", "3")
dr8021x:depends("AuthType", "4")

local plaintext = s:option(ListValue, "UsePlainTextPass", "使用明文密码", "默认值为 0")
plaintext:value("0", "0（否）")
plaintext:value("1", "1（是）")
plaintext.default = "0"
plaintext:depends("AuthType", "2")

local dhcp = s:option(ListValue, "DhcpMode", "DHCP 模式", "默认值为 0")
dhcp:value("0", "0（禁用）")
dhcp:value("1", "1（二次认证）")
dhcp:value("2", "2（认证后获取地址）")
dhcp:value("3", "3（认证前获取地址）")
dhcp.default = "0"

local staticdhcp = s:option(Flag, "UseStaticDhcp", "固定 DHCP 地址",
    "将 BOOTP 分配的 IP 用作静态地址")
staticdhcp.default = "0"
for _, v in ipairs({ "1", "2", "3" }) do staticdhcp:depends("DhcpMode", v) end

local function value(name, title, description, default)
    local item = s:option(Value, name, title, description)
    item.default = default
    return item
end

value("IP", "IP 地址", "默认使用本机 IP", "0.0.0.0")
value("Mask", "子网掩码", "默认使用本机子网掩码", "255.255.255.0")
value("Gateway", "网关", "默认为 0.0.0.0", "0.0.0.0")

local forcegw = s:option(Flag, "ForceGatewayMAC", "固定网关 MAC",
    "将网关的 ARP 记录绑定到指定 MAC 地址")
forcegw.default = "0"
local gwmac = value("GatewayMAC", "网关 MAC 地址", "填写网关的 MAC 地址", nil)
gwmac.placeholder = "00:00:00:00:00:00"
gwmac.datatype = "macaddr"
gwmac:depends("ForceGatewayMAC", "1")

value("DNS", "DNS", "默认为 0.0.0.0", "0.0.0.0")
value("PingHost", "连通性检测地址", "填写 0.0.0.0 可关闭检测", "0.0.0.0")
value("Timeout", "认证超时（秒）", "默认为 8 秒", "8")

local echo = value("EchoInterval", "心跳间隔（秒）", "填 0 自动选择", "0")
echo:depends("AuthType", "0")
value("RestartWait", "重试间隔（秒）", "默认为 15 秒", "15")
value("MaxFail", "最大失败次数", "默认为 8 次，填 0 不限制次数", "8")
value("Version", "客户端版本", "默认为 0.00，兼容 xrgsu", "0.00")
value("RjCkVersion", "锐捷校验版本", "填 0.00 自动选择", "0.00")

local datafile = value("DataFile", "自定义数据文件", "默认不使用自定义文件", "/etc/mentohust/")
local files = nixio.fs.glob("/etc/mentohust/*.mpf")
if files then
    for filename in files do datafile:value(filename) end
end
datafile:value("/etc/mentohust/")

return m
