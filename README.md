# menhust-plus

面向 OpenWrt 和 ImmortalWrt 的校园网认证客户端。一个软件包内置改进版 MentoHUST C 客户端和中文 LuCI 管理界面，支持锐捷 802.1X 和 H3C Portal v2.0。支持GSWIFi锐捷配置一键导入。已有 GSConfig 格式的锐捷配置可在 LuCI 中**一键导入**。

https://gsxyw.lanzouy.com/i8aZ41bsshqh

## 功能

- **认证配置**　可在 LuCI 中选择网络接口，设置 DHCP 模式、认证超时和失败重试间隔，上传客户端校验文件。
- **接口识别**　根据所选逻辑接口查找实际网卡，等待链路就绪后启动认证。
- **服务管理**　由 procd 管理认证进程，在进程异常退出时尝试重启。
- **状态与日志**　查看实际网卡、认证阶段、启动记录和客户端日志。页面每 3 秒刷新一次。

iNode 和 Dr.COM 仍在开发中，暂不支持完整认证。

## 快速开始

安装后，打开 **服务 → 校园网认证 (menhust-plus) → 认证配置**。首次安装时服务默认关闭。

### 一键导入 GSConfig

> 导入会按文件内容更新 WAN 和认证配置，并重新连接 WAN。建议先备份现有配置，通过局域网操作，避免远程连接中断。

1. 在「服务设置」中选择可信的 `GSConfig.tar.gz`，无需解压。
2. 点击 **导入 GSConfig**，核对结果页中的配置和已安装文件。
3. 返回「认证配置」，确认服务已启用，网络接口与实际接线一致。导入会保留本机选择的认证接口。
4. 打开 **运行状态与日志**，确认认证结果。导入成功只表示配置已写入。

### 手动配置

1. 勾选 **启用**，填写校园网账号和密码，选择接入校园网的网络接口，默认为 `wan`。
2. 按学校要求选择认证方式。使用锐捷 802.1X 时，按需上传校验文件。使用 H3C Portal 时，填写 Portal 服务器 IP。
3. 根据学校的地址分配方式设置 DHCP 模式，点击 **保存并应用**，然后查看认证日志。

## 编译与安装

将项目目录放到已配置好目标设备和软件源的 OpenWrt 或 ImmortalWrt 源码树中，确保文件路径为 `package/menhust-plus/Makefile`。在源码树根目录执行

```sh
make menuconfig
```

在 **Network → Campus VPN → menhust-plus** 中选择 `M` 生成独立软件包，或选择 `*` 随固件一起编译。依赖项为 `libpcap` 和 `luci-compat`。

单独编译并查找安装包

```sh
make package/menhust-plus/compile V=s
find bin/packages -type f \( -name 'menhust-plus*.ipk' -o -name 'menhust-plus*.apk' \)
```

在路由器的 LuCI 软件包管理页面上传并安装与固件版本及设备架构匹配的包。软件包已包含 LuCI 界面，无需另装 `luci-app-mentohust`。如已安装其他 MentoHUST 软件包，请先备份配置并移除冲突包。

## 服务与排查

软件包名为 `menhust-plus`，服务名、命令和配置路径沿用 `mentohust`。

```sh
/etc/init.d/mentohust restart
tail -n 50 /tmp/mentohust/launcher.log
```

| 现象 | 检查项 |
| --- | --- |
| 一直等待网络设备 | 确认所选逻辑接口存在，并检查网线和端口的链路状态。 |
| 导入提示缺少 `DataPackA.mpf` | 检查配置包是否包含 `etc/mentohust/DataPackA.mpf`，或确认本机已有该文件且内容非空。 |
| 导入成功但未上线 | 检查服务开关、认证接口和认证方式，再查看「运行状态与日志」中的服务器提示。 |

认证配置保存在 `/etc/config/mentohust`，客户端文件位于 `/etc/mentohust/`。日志位于 `/tmp/mentohust/`，重启后会清空。反馈问题时请隐去账号、密码、IP 和 MAC 地址，避免公开上传完整配置包。

## 许可

- **LuCI 界面**　项目有权单独授权的原创界面内容采用 [PolyForm Noncommercial 1.0.0](LICENSES/PolyForm-Noncommercial-1.0.0.txt)。除许可明确允许的情形外，未经另行授权，禁止将这些内容用于商业销售、付费固件或商业预装。详见 [LuCI 许可范围](LICENSES/LuCI.md)。
- **C 客户端**　沿用 [GPL-3.0-or-later](LICENSE)。LuCI 的非商业限制不适用于客户端，第三方代码保留各自的许可和版权声明。
