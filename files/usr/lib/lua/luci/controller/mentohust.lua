-- Reconstructed from Lua 5.1/LNUM bytecode in r1116.
-- Separately licensable original UI contributions only: see LICENSES/LuCI.md.
-- Repeated deletion functions have been factored into one helper; behaviour and
-- endpoint names match the bytecode.
module("luci.controller.mentohust", package.seeall)

require("nixio.fs")
require("luci.sys")

local upload_names = {
    ["8021x.exe"]      = true,
    ["W32N55.dll"]     = true,
    ["SuConfig.dat"]   = true,
    ["ruijie-gs.dat"]  = true,
    ["DataPackA.mpf"]  = true,
    ["DataPackB.mpf"]  = true,
    ["DrAuthSvr.dll"]  = true,
    ["iNode.vif"]      = true,
    ["GSConfig.tar.gz"] = true,
    ["inode-gs.dat"]   = true,
}

-- Multipart field names used by the recovered CBI page.  The r1116 controller
-- did not register a handler itself and simply assumed that its old LuCI stack
-- had created /tmp/<filename>.  Modern luci-compat does not do that for these
-- hand-written (non-cbid.*) fields, so this endpoint handles them explicitly.
local upload_fields = {
    ["8021x"]   = "8021x.exe",
    ["w32n55"]  = "W32N55.dll",
    ["suconfig"] = "SuConfig.dat",
    ["ruijiedat"] = "ruijie-gs.dat",
    ["mpfa"]     = "DataPackA.mpf",
    ["mpfb"]     = "DataPackB.mpf",
    ["drfile"]   = "DrAuthSvr.dll",
    ["inode"]    = "iNode.vif",
    ["inodedat"] = "inode-gs.dat",
    ["gsconfig"] = "GSConfig.tar.gz",
}

local function register_upload_handler()
    local fp, temporary, destination
    local state = { filename = nil, error = nil }

    for _, filename in pairs(upload_fields) do
        nixio.fs.unlink("/tmp/" .. filename .. ".upload")
    end

    luci.http.setfilehandler(function(meta, chunk, eof)
        if not fp and meta then
            local filename = upload_fields[meta.name]
            if not filename or not meta.file or #meta.file == 0 then
                return
            end
            destination = "/tmp/" .. filename
            temporary = destination .. ".upload"
            fp = io.open(temporary, "w")
            if not fp then
                state.error = "无法写入上传临时文件"
            end
        end

        if fp and chunk then
            fp:write(chunk)
        end

        if fp and eof then
            fp:close()
            fp = nil
            if nixio.fs.rename(temporary, destination) then
                state.filename = destination:match("([^/]+)$")
            else
                state.error = "无法完成上传文件写入"
                nixio.fs.unlink(temporary)
            end
        end
    end)

    return state
end

local function mentohust_url()
    return luci.dispatcher.build_url("admin", "services", "mentohust", "config")
end

local function import_summary()
    local cursor = require("luci.model.uci").cursor()
    local section = cursor:get_first("mentohust", "mentohust")
    local function value(option, fallback)
        local v = section and cursor:get("mentohust", section, option)
        return (v and #v > 0) and v or (fallback or "-")
    end
    local function yesno(v)
        return v == "1" and "是" or "否"
    end
    local auth_names = {
        ["0"] = "锐捷 802.1X",
        ["1"] = "iNode",
        ["2"] = "H3C Portal",
        ["3"] = "Dr.COM",
        ["4"] = "Dr.COM 802.1X",
        ["5"] = "Dr.COM Socket",
    }
    local start_names = {
        ["0"] = "标准组播",
        ["1"] = "锐捷组播",
        ["2"] = "赛尔",
        ["3"] = "广播",
    }
    local dhcp_names = {
        ["0"] = "不使用",
        ["1"] = "二次认证",
        ["2"] = "认证后",
        ["3"] = "认证前",
    }
    local auth = value("AuthType", "0")
    local start = value("StartMode", "0")
    local dhcp = value("DhcpMode", "0")
    local password = value("Password", "")
    local master = cursor:get_first("mentohust", "option", "enable") or "0"
    local network = function(option)
        return cursor:get("network", "wan", option) or "-"
    end
    local rows = {
        { "启用 menhust-plus", yesno(master) },
        { "用户名", value("Username") },
        { "密码", #password > 0 and "已导入（不显示明文）" or "未导入" },
        { "认证模式", (auth_names[auth] or "未知") .. " (" .. auth .. ")" },
        { "网络接口", value("NetNic", "wan") },
        { "发现模式", (start_names[start] or "未知") .. " (" .. start .. ")" },
        { "DHCP 模式", (dhcp_names[dhcp] or "未知") .. " (" .. dhcp .. ")" },
        { "客户端版本", value("Version", "0.00") },
        { "锐捷校验版本", value("RjCkVersion", "0.00") },
        { "数据文件", value("DataFile") },
        { "WAN 协议", network("proto") },
        { "WAN IP", network("ipaddr") },
        { "WAN 子网掩码", network("netmask") },
        { "WAN 网关", network("gateway") },
        { "WAN DNS", network("dns") },
    }
    local files = {}
    for _, filename in ipairs({
        "8021x.exe", "W32N55.dll", "SuConfig.dat", "DataPackA.mpf",
        "DataPackB.mpf", "iNode.vif", "DrAuthSvr.dll"
    }) do
        local stat = nixio.fs.stat("/etc/mentohust/" .. filename)
        if stat then
            files[#files + 1] = { filename, stat.size }
        end
    end
    return rows, files
end

local function runtime_status()
    local cursor = require("luci.model.uci").cursor()
    local enabled = cursor:get_first("mentohust", "option", "enable") == "1"
    local section = cursor:get_first("mentohust", "mentohust")
    local iface = section and cursor:get("mentohust", section, "NetNic") or "wan"
    local state = {
        enabled = enabled,
        logical_iface = iface or "wan",
        actual_iface = "-",
        procd_running = false,
        process_running = false,
        authenticated = false,
        pid = "-",
        procd_pid = "-",
        phase = enabled and "等待后端启动" or "服务未启用",
        log = "",
    }

    -- The wrapper itself remains a procd instance while it waits for WAN.
    -- ubus output is intentionally parsed as text to keep this compatible with
    -- both old jsonc and current luci-compat runtime variants.
    local procd = luci.sys.exec("ubus call service list '{\"name\":\"mentohust\"}' 2>/dev/null") or ""
    state.procd_running = procd:match('"running"%s*:%s*true') ~= nil
    state.procd_pid = procd:match('"pid"%s*:%s*(%d+)') or "-"

    local pids = {}
    local pidfiles = nixio.fs.glob("/var/run/mentohust-*.pid")
    if pidfiles then
        for path in pidfiles do
            local pid = (nixio.fs.readfile(path) or ""):match("(%d+)")
            local dev = path:match("mentohust%-(.+)%.pid$") or "?"
            local running = pid and nixio.fs.access("/proc/" .. pid)
            if running then
                state.process_running = true
                state.actual_iface = dev
                state.pid = pid
                state.authenticated = nixio.fs.access("/tmp/state/ifstate/" .. dev .. "-ok.sta")
                state.phase = state.authenticated and "认证成功" or "正在认证/等待服务器"
            end
            pids[#pids + 1] = string.format("%s(PID %s%s)", dev, pid or "?",
                running and "，运行中" or "，已退出")
        end
    end

    local launcher = nixio.fs.readfile("/tmp/mentohust/launcher.log")
    if launcher and #launcher > 0 then
        state.log = state.log .. "===== 启动日志 =====\n" .. launcher
        local resolved = launcher:match("已解析网络设备：[^\n]*%-%> ([^\r\n]+)")
        if resolved and state.actual_iface == "-" then
            state.actual_iface = resolved
        end
        if not state.process_running then
            if launcher:match("等待.+链路") then
                state.phase = "等待 WAN 链路"
            elseif launcher:match("等待.+网络设备") then
                state.phase = "等待 WAN 网络设备"
            elseif launcher:match("等待.+up 状态") then
                state.phase = "等待 WAN 设备 up"
            end
        end
    end
    local logs = nixio.fs.glob("/tmp/mentohust/mentohust-*.txt")
    if logs then
        for path in logs do
            local content = nixio.fs.readfile(path) or ""
            state.log = state.log .. "\n===== 认证日志：" .. path .. " =====\n" .. content
        end
    end
    if #state.log == 0 then
        state.log = "尚未生成日志。请检查是否启用服务，以及 WAN 设备/网线是否就绪。"
    end
    state.processes = #pids > 0 and table.concat(pids, "；") or "未发现"
    return state
end

local function runtime_log()
    local state = runtime_status()
    return table.concat({
        "menhust-plus 运行状态",
        "配置启用：" .. (state.enabled and "是" or "否"),
        "procd 实例：" .. (state.procd_running and "运行中" or "未运行"),
        "逻辑接口：" .. state.logical_iface,
        "实际网卡：" .. state.actual_iface,
        "认证进程：" .. state.processes,
        "当前阶段：" .. state.phase,
        "\n" .. state.log,
    }, "\n")
end

local function clear_runtime_logs()
    nixio.fs.writefile("/tmp/mentohust/launcher.log", "")
    local logs = nixio.fs.glob("/tmp/mentohust/mentohust-*.txt")
    if logs then
        for path in logs do
            nixio.fs.writefile(path, "")
        end
    end
end

function index()
    if nixio.fs.access("/etc/config/mentohust") then
        local root = entry(
            { "admin", "services", "mentohust" },
            firstchild(),
            "校园网认证 (menhust-plus)",
            49
        )
        root.dependent = true

        local config = entry(
            { "admin", "services", "mentohust", "config" },
            cbi("mentohust"),
            "认证配置",
            10
        )
        config.leaf = true

        local status = entry(
            { "admin", "services", "mentohust", "status" },
            call("action_status"),
            "运行状态与日志",
            20
        )
        status.leaf = true

        entry(
            { "admin", "services", "mentohust", "status_data" },
            call("action_status_data")
        ).leaf = true

        entry(
            { "admin", "services", "mentohust", "clear_log" },
            call("action_clear_log")
        ).leaf = true
    end

    local upload = entry(
        { "admin", "services", "mentohust", "upload" },
        call("action_upload")
    )
    upload.leaf = true

    page2 = entry(
        { "admin", "services", "rjlog" },
        call("action_rjlog")
    )
    page2.leaf = true

    entry({ "admin", "services", "delete8021x" }, call("delete8021x"))
    entry({ "admin", "services", "deletew32n55" }, call("deletew32n55"))
    entry({ "admin", "services", "deletesuconfig" }, call("deletesuconfig"))
    entry({ "admin", "services", "deleteruijiedat" }, call("deleteruijiedat"))
    entry({ "admin", "services", "deletempfa" }, call("deletempfa"))
    entry({ "admin", "services", "deletempfb" }, call("deletempfb"))
    entry({ "admin", "services", "deleterjlog" }, call("deleterjlog"))
    entry({ "admin", "services", "deleteinode" }, call("deleteinode"))
    entry({ "admin", "services", "deleteinodedat" }, call("deleteinodedat"))
    entry({ "admin", "services", "deletedrcom" }, call("deletedrcom"))
end

function action_upload()
    local state = register_upload_handler()

    -- The first formvalue access consumes the multipart stream and invokes the
    -- handler above.  This endpoint is separate from CBI, so uploading cannot
    -- create pending UCI deletes or accidentally save unrelated fields.
    local filename = luci.http.formvalue("filename")

    -- Result pages used to POST their OK button back to this upload endpoint.
    -- A POST without a file is not an upload; return to the configuration page
    -- instead of rendering the misleading "invalid filename" result.
    if not filename and not state.filename and not state.error then
        luci.http.redirect(mentohust_url())
        return
    end
    filename = filename or state.filename

    local function checksum_and_install(filename)
        local checksum = luci.sys.exec("md5sum %q" % ("/tmp/" .. filename))
            :match("^([^%s]+)")
        nixio.fs.mkdirr("/etc/mentohust")
        local installed = nixio.fs.rename(
            "/tmp/" .. filename,
            "/etc/mentohust/" .. filename
        )
        return checksum, installed
    end

    if not upload_names[filename] then
        luci.template.render("admin_status/rjfileok", {
            filename = "文件名错误！",
            checksum = "文件名错误！",
            size = 0,
        })
    elseif state.error or state.filename ~= filename then
        luci.template.render("admin_status/gsconfigok", {
            success = false,
            message = state.error or "未收到所选文件，请重新选择后上传。",
        })
    elseif filename == "GSConfig.tar.gz" then
        local logfile = "/tmp/analyse_gsconfig.log"
        local status = luci.sys.call(
            "/usr/bin/analyse_gsconfig >" .. logfile .. " 2>&1"
        )
        local message = nixio.fs.readfile(logfile) or ""
        nixio.fs.unlink(logfile)
        local rows, files
        if status == 0 then
            rows, files = import_summary()
        end
        luci.template.render("admin_status/gsconfigok", {
            success = (status == 0),
            message = message,
            rows = rows,
            files = files,
        })
    else
        local checksum, installed = checksum_and_install(filename)
        local stat = installed and nixio.fs.stat("/etc/mentohust/" .. filename)
        luci.template.render("admin_status/rjfileok", {
            filename = filename,
            checksum = checksum or "校验失败",
            size = stat and stat.size or 0,
        })
    end
end

local function delete_file(filename)
    luci.sys.call("rm /etc/mentohust/" .. filename)
    luci.http.redirect(mentohust_url())
end

function delete8021x()    delete_file("8021x.exe") end
function deletew32n55()   delete_file("W32N55.dll") end
function deletesuconfig() delete_file("SuConfig.dat") end
function deleteruijiedat() delete_file("ruijie-gs.dat") end
function deletempfa()     delete_file("DataPackA.mpf") end
function deletempfb()     delete_file("DataPackB.mpf") end
function deleteinode()    delete_file("iNode.vif") end
function deleteinodedat() delete_file("inode-gs.dat") end
function deletedrcom()    delete_file("DrAuthSvr.dll") end

function deleterjlog()
    clear_runtime_logs()
    luci.http.redirect(luci.dispatcher.build_url("admin", "services", "mentohust", "status"))
end

function action_rjlog()
    luci.http.redirect(luci.dispatcher.build_url("admin", "services", "mentohust", "status"))
end

function action_status()
    luci.template.render("mentohust/status", { status = runtime_status() })
end

function action_status_data()
    luci.http.prepare_content("application/json")
    luci.http.write_json(runtime_status())
end

function action_clear_log()
    clear_runtime_logs()
    luci.http.redirect(luci.dispatcher.build_url("admin", "services", "mentohust", "status"))
end
