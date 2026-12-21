# Open AG Patcher for Antigravity 2.42（macOS arm64）

[![CI](https://github.com/JieZhangNeo/open-ag-patcher-2.42/actions/workflows/ci.yml/badge.svg)](https://github.com/JieZhangNeo/open-ag-patcher-2.42/actions/workflows/ci.yml)
[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](LICENSE)
![Platform](https://img.shields.io/badge/platform-macOS%20arm64-lightgrey)
![Antigravity](https://img.shields.io/badge/Antigravity-2.42.0-green)

[English](README.md) | **简体中文**

一个零依赖的 Python 小脚本：在原版
[Open AG Patcher](https://github.com/AvenCores/open-antigravity-patcher) v1.3.8 失效后，
为 Apple Silicon 上的 Google Antigravity **2.42.0** 重新应用 `hasValidAuth` 校验补丁。

> [!WARNING]
> 非官方社区项目，与 Google、AvenCores 均无关联，使用风险自负。补丁会修改已签名的应用
> 二进制并做 ad-hoc 重签名；每次 Antigravity 更新后都可能失效，且可能不符合 Google 服务条款。
> 本仓库**不包含**任何 Google 的二进制文件。

## 为什么需要新补丁

原版 Open AG Patcher v1.3.8 用固定的 ARM64 指令字节签名去匹配
`authclient.(*PersonalAuthValidator).Validate`。2.42.0 重构了同一段逻辑：基址寄存器从
`x0` 变成 `x3`，标志寄存器从 `w3` 变成 `w4`，栈偏移也变了，于是旧签名匹配不到，报
`gate signature not found (unsupported version?)`。

完整分析见 [docs/REVERSE_ENGINEERING.md](docs/REVERSE_ENGINEERING.md)。

```text
2.35.2（旧签名）                          2.42.0（本仓库）
ldrb w3, [x0, #8]                        ldrb w4, [x3, #8]
tbz  w3, #0, skip                        tbz  w4, #0, skip
ldp  x3, x4, [sp, #0x80]                 ldp  x4, x5, [sp, #0x98]
stp  x3, x4, [x0, #0x60]                 stp  x4, x5, [x3, #0x60]
```

## 原理

脚本在 `/Applications/Antigravity.app/Contents/Resources/bin/language_server` 中定位
16 字节的校验窗口，只替换前 8 字节：

```text
修改前: ldrb w4, [x3, #8] ; tbz  w4, #0, skip   (64 20 40 39 a4 01 00 36)
修改后: mov  w4, #1       ; strb w4, [x3, #8]   (24 00 80 52 64 20 00 39)
```

随后自然落入附加 token 的代码块，使结果中的 `hasValidAuth` 恒为 true。写入前会把原文件备份为
`language_server.agybak`，写入后对 `Antigravity.app` 和二进制做 ad-hoc 重签名。

## 环境要求

- Apple Silicon Mac（`arm64`），系统自带 `codesign`、`xattr`、`chflags`、`pgrep`
- Python 3.9 及以上（无需安装任何第三方包）
- 已安装 Antigravity **2.42.0**，路径 `/Applications/Antigravity.app`
- 终端有权限修改 `/Applications/Antigravity.app`（见“常见问题”）

## 用法

先完全退出 Antigravity（⌘Q）。

```bash
# 查看当前状态（只读）
python3 open_ag_patcher.py status

# 备份、打补丁并重签名
python3 open_ag_patcher.py apply

# 从备份还原原版二进制
python3 open_ag_patcher.py restore
```

| 命令                | 说明                                              |
| ------------------- | ------------------------------------------------- |
| `status`            | 显示版本、架构、校验点位置、状态和备份状态        |
| `apply [--force]`   | 备份、打补丁、重签名并校验                        |
| `restore [--force]` | 从 `language_server.agybak` 还原                  |
| `--app PATH`        | 指定其它 `Antigravity.app` 路径                   |
| `--force`           | 跳过“Antigravity 仍在运行”的检查                  |
| `--version`         | 显示脚本版本                                      |

退出码：`0` 成功，`1` 内部/补丁错误，`2` 不支持的版本或二进制，`3` Antigravity 仍在运行。

## 常见问题

**创建 `language_server.agybak` 时报 `Operation not permitted`**

macOS 的“App 管理”保护阻止终端修改其它 App 的包内容。二选一：

1. 打开 **系统设置 → 隐私与安全性 → App 管理**，为你的终端（Terminal / iTerm）打开权限，再运行 `apply`；
2. 或者用 `sudo python3 open_ag_patcher.py apply` 运行。

**`Unsupported build: gate signature not found`**

本脚本只适配 2.42.0 arm64。Antigravity 的自动更新可能随时替换 `language_server`；用 `status`
查看版本，如果高于 2.42.0，需要等待新的校验点适配，或者带 `status` 输出提 issue。

**更新后补丁又没了**

自动更新会整个替换应用包。想保留补丁，可在 Antigravity 设置里把更新模式改回手动/关闭，并在每次更新后用 `status`
确认。

**打补丁后 Antigravity 打不开**

先运行 `python3 open_ag_patcher.py restore`，必要时用官方安装包重装。

## 其他说明

- 脚本不联网、不收集任何数据。
- 原版项目来自 [AvenCores/open-antigravity-patcher](https://github.com/AvenCores/open-antigravity-patcher)
  （Open AG Patcher v1.3.8），原仓库目前无法访问；本项目是针对 2.42.0 的独立重实现与适配。

## 许可证

[GNU General Public License v3.0 或更高版本](LICENSE)（GPL-3.0-or-later）。
