# menhust-plus 来源与许可

2026-12-29，本地版本从 mentohust-gs 分出，调整 OpenWrt 包名、LuCI 中文界面及配置文件处理。保留原客户端的命令、服务和配置路径。

- `src/myfunc.c`、`src/mystate.c`、`src/mycheck.c` 和 `src/myini.c` 等基于 MentoHUST 上游。原包声明 GPL-3.0-or-later，许可文本见 `LICENSE`。
- `src/md5.c` 与 `src/md5.h` 使用 RSA Data Security, Inc. MD5 Message-Digest Algorithm。相关许可及声明见文件头。
- RHash、Ampheck 等第三方代码保留各自文件头的版权及许可。部分 LuCI 模板包含 Steven Barth 与 Jo-Philipp Wich 的代码，Apache 2.0 文本见 `LICENSES/Apache-2.0.txt`。
- 部分客户端模块、LuCI 页面和服务脚本来自对 GSWIFI K2 r1116 的重建或改写。原包的许可声明不能证明所有此类内容均可再分发，公开发布前仍需核实相关授权。
