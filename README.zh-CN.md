# Open AG Patcher for Antigravity 2.42 / 2.43.0（macOS arm64 / Windows x64）

[![CI](https://github.com/JieZhangNeo/open-ag-patcher-2.42/actions/workflows/ci.yml/badge.svg)](https://github.com/JieZhangNeo/open-ag-patcher-2.42/actions/workflows/ci.yml)
[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](LICENSE)
![macOS arm64](https://img.shields.io/badge/macOS-arm64-lightgrey)
![Windows x64](https://img.shields.io/badge/Windows-x64-lightgrey)
![Antigravity](https://img.shields.io/badge/Antigravity-2.42.0%20%2F%202.43.0-green)

[English](README.md) | **简体中文**

一个零依赖的 Python 小脚本：在原版
[Open AG Patcher](https://github.com/AvenCores/open-antigravity-patcher) v1.3.8 失效后，
为 **macOS arm64** 和 **Windows 10/11 x64** 上的 Google Antigravity 重新应用
`hasValidAuth` 校验补丁。

| 支持的版本 | macOS arm64 | Windows x64 |
| --- | --- | --- |
| **Antigravity 2.42.0** | ✅ | ✅ |
| **Antigravity 2.43.0** | ✅ | ✅ |
| Antigravity 2.43.1 | ❌ 已撤回（新增校验规则） | ❌ 已撤回（新增校验规则） |

> [!NOTE]
> v0.3.0 曾在 Windows 上短暂支持 2.43.1；因为 2.43.1 增加了新的校验规则，v0.4.0 已回滚该支持。
> 脚本还会按检测到的应用版本拦截 2.43.1（即使它的 Windows 二进制布局与 2.43.0 相同）。

> [!WARNING]
> 非官方社区项目，与 Google、AvenCores 均无关联，使用风险自负。补丁会修改应用二进制；
> 每次 Antigravity 更新后都可能失效，且可能不符合 Google 服务条款。
> 本仓库**不包含**任何 Google 的二进制文件。

## 为什么需要新补丁

**macOS arm64** —— 原版 v1.3.8 用固定的 ARM64 指令字节签名去匹配
`authclient.(*PersonalAuthValidator).Validate`。2.42.0 同一逻辑换了寄存器（`x0→x3`、
`w3→w4`）和栈偏移，旧签名匹配不到，报 `gate signature not found (unsupported version?)`。

```text
2.35.2（旧签名）                          2.42.0（本仓库）
ldrb w3, [x0, #8]                        ldrb w4, [x3, #8]
tbz  w3, #0, skip                        tbz  w4, #0, skip
ldp  x3, x4, [sp, #0x80]                 ldp  x4, x5, [sp, #0x98]
stp  x3, x4, [x0, #0x60]                 stp  x4, x5, [x3, #0x60]
```

2.43.0 保留相同的寄存器布局，只把 `ldp` 的栈槽从 `0x98` 改成 `0xa8`，因此单独登记一个校验点
（文件偏移 `0x1f392c4`）。

**Windows x64** —— 校验点在 `authclient.ValidateAndOnboardAccount` 内，并用 32 位栈偏移读取
token（`mov rdx, [rsp+slot]`）。原版 x64 签名只覆盖了短位移/旧的栈槽，因此新版同样报
`gate signature not found`。栈槽在 2.42.0 是 `0x88`、2.43.0 是 `0x98`，本仓库为两者分别登记
校验点，6 字节补丁完全相同。**2.43.1** 的 Windows 二进制沿用 2.43.0 的布局，但新增了校验规则，
v0.4.0 已撤回对它的支持，并由版本检查直接拒绝。

```text
未打补丁（2.42.0 / 2.43.0 x64）            打补丁后（本仓库）
cmp byte ptr [rax+8], 0                  mov byte ptr [rax+8], 1
je  short skip                           nop ; nop
mov rdx, [rsp+0x88 / 0x98]               mov rdx, [rsp+0x88 / 0x98]
mov [rax+0x60], rdx                      mov [rax+0x60], rdx
```

两个平台的完整分析见 [docs/REVERSE_ENGINEERING.md](docs/REVERSE_ENGINEERING.md)。

## 原理

脚本在已安装的 `language_server` 二进制中定位校验窗口，只替换校验指令的前几个字节：

**macOS**（`/Applications/Antigravity.app/Contents/Resources/bin/language_server`）
```text
修改前: ldrb w4, [x3, #8] ; tbz  w4, #0, skip   (64 20 40 39 a4 01 00 36)
修改后: mov  w4, #1       ; strb w4, [x3, #8]   (24 00 80 52 64 20 00 39)
```

**Windows**（`...\Antigravity\resources\bin\language_server.exe`）
```text
修改前: 80 78 08 00 74 ??                       (cmp byte [rax+8],0 ; je)
修改后: c6 40 08 01 90 90                       (mov byte [rax+8],1 ; nop ; nop)
```

Windows 校验点覆盖栈槽 `0x88`（2.42.0）和 `0x98`（2.43.0）；macOS 2.43.0 前 8 字节相同，只是后面的
`ldp` 栈槽从 `0x98` 变为 `0xa8`（单独校验点）。随后自然落入附加 token 的代码块，使结果中的 `hasValidAuth` 恒为 true。写入前会把原文件
备份到旁边（`language_server.agybak` 或 `language_server.exe.agybak`）。macOS 写入后对
`Antigravity.app` 和二进制做 ad-hoc 重签名；Windows 本地运行修改后的 exe 不需要重签名。

## 环境要求

- **macOS**：Apple Silicon（`arm64`），系统自带 `codesign`、`xattr`、`chflags`、`pgrep`；
  Python 3.9 及以上；Antigravity **2.42.0 或 2.43.0** 位于 `/Applications`（或 `~/Applications`）
- **Windows**：Windows 10 或 11（64 位 `x64`）；从
  [python.org](https://www.python.org/downloads/windows/) 安装 Python 3.9+（勾选
  *Add python.exe to PATH*）；已安装 Antigravity **2.42.0 或 2.43.0**（当前用户或所有用户均可；2.43.1 不支持）
- 无需安装任何第三方包

## 用法

先完全退出 Antigravity（macOS 按 ⌘Q；Windows 退出托盘图标，并在任务管理器确认
`Antigravity.exe` 和 `language_server.exe` 已结束）。

### macOS / 类 Unix 终端

```bash
# 查看当前状态（只读）
python3 open_ag_patcher.py status

# 备份、打补丁并做 ad-hoc 重签名
python3 open_ag_patcher.py apply

# 从备份还原原版
python3 open_ag_patcher.py restore
```

macOS 已打补丁后的 `status` 示例：

```text
App:      /Applications/Antigravity.app
Product:  com.google.antigravity 2.42.0
Binary:   /Applications/Antigravity.app/Contents/Resources/bin/language_server (229967248 bytes, macho-arm64)
Gate:     PersonalAuthValidator.Validate: hasValidAuth=true (arm64, 2.42.0, macOS)
Location: file 0x1ef3ae8 (vaddr ~0x101ef3ae8)
Status:   patched
Backup:   yes (.../language_server.agybak)
```

### Windows（PowerShell 或 cmd）

```powershell
py -3 open_ag_patcher.py status
py -3 open_ag_patcher.py apply
py -3 open_ag_patcher.py restore
```

默认会自动查找安装目录（`%LOCALAPPDATA%\Programs\Antigravity`、`Program Files`、
`Program Files (x86)`、`%APPDATA%` 以及卸载注册表项）。装在自定义目录时手动指定：

```powershell
py -3 open_ag_patcher.py apply --app "D:\Apps\Antigravity"
py -3 open_ag_patcher.py apply --app "C:\Users\me\AppData\Local\Programs\Antigravity\resources\bin\language_server.exe"
```

Windows 已打补丁后的 `status` 示例：

```text
App:      C:\Users\me\AppData\Local\Programs\Antigravity
Product:  antigravity 2.43.0
Binary:   C:\Users\me\AppData\Local\Programs\Antigravity\resources\bin\language_server.exe (256059136 bytes, pe-x86_64)
Gate:     ValidateAndOnboardAccount: hasValidAuth=true (x64, 2.43.0, Windows)
Location: file 0x2588002
Status:   patched
Backup:   yes (...\language_server.exe.agybak)
```

### 命令

| 命令                  | 说明                                                                 |
| --------------------- | -------------------------------------------------------------------- |
| `status`              | 显示版本、平台、架构、校验点位置、状态和备份状态                      |
| `apply [--force]`     | 备份、打补丁、校验（macOS 还会 ad-hoc 重签名）                        |
| `restore [--force]`   | 从 `*.agybak` 还原原版二进制                                          |
| `--app PATH`          | 手动指定：macOS 的 `Antigravity.app`，或 Windows 的安装目录/exe       |
| `--force`             | 跳过“Antigravity 仍在运行”的检查                                       |
| `--version`           | 显示脚本版本                                                           |

退出码：`0` 成功，`1` 内部/补丁错误，`2` 不支持的版本或找不到安装，`3` Antigravity 仍在运行。

## 常见问题

**macOS：创建 `language_server.agybak` 时报 `Operation not permitted`**

macOS 的“App 管理”保护阻止终端修改其它 App 的包内容。可在 **系统设置 → 隐私与安全性 →
App 管理** 中为终端打开权限，或使用 `sudo python3 open_ag_patcher.py apply`。

**Windows：报 `Access is denied` / `PermissionError`**

Antigravity 或 `language_server.exe` 仍在运行，或终端没有写权限。先完全退出 Antigravity
（在任务管理器确认 `Antigravity.exe`、`language_server.exe` 都已结束）再运行；必要时右键
开始菜单 → *终端(管理员)* 重试。

**Windows：提示找不到安装**

用 `--app` 指向 Antigravity 安装目录（里面有 `resources\bin\language_server.exe`），或直接
指向 `language_server.exe`。

**`Unsupported build: gate signature not found`**

本脚本支持 macOS arm64 与 Windows x64 上的 **2.42.0** 和 **2.43.0**。Antigravity **2.43.1**
新增了校验规则，会被版本检查直接拒绝（即使其 Windows 二进制与 2.43.0 的校验点布局相同）；请使用
2.43.0，或等待后续适配。如果此前用 v0.3.0 给 2.43.1 打过补丁，可运行 `restore` 还原原文件。
未知版本/未知构建不会写入任何内容。

**更新后补丁又没了**

自动更新会替换应用文件。想保留补丁，可在 Antigravity 设置里把更新模式改为手动/关闭，并在每次
更新后用 `status` 确认。

**打补丁后 Antigravity 打不开**

运行 `open_ag_patcher.py restore`，必要时用官方安装包重装。

## 验证

- 单元测试覆盖校验点识别（含 Windows 分支位移通配）、补丁替换、二进制格式识别与目标路径解析：
  `python3 -m unittest discover -s tests -v`。
- CI 在 Ubuntu（Python 3.9/3.12/3.13）和 Windows（Python 3.12）上运行。
- Windows x64 校验点已用官方二进制实测：
  - 2.42.0（`251,691,160` 字节）：原始 `2d697d329d0653b2cc0252898e2bf59e877d977aa9e53e554c89f8a6dc91073c`
    → 补丁后 `167f98503bb1c6ef29547bb8dc9f4fe326efe80b6d6c9159e413102acabf523e`
  - 2.43.0（`256,059,136` 字节）：原始 `549edf224263ae64d0fda3c66f7d27357f207b6260d9d6e023fc3400e584f3d8`
    → 补丁后 `91c01d35d86d2527f8d6f0ad46abd615047c56b1ef52c8308252a125e1086dcd`
  两者 `restore` 都能恢复原始哈希；详见 `docs/REVERSE_ENGINEERING.md`。
- macOS arm64 2.43.0 已在官方应用副本上验证：原始二进制 SHA-256
  `f99dd61feaf00864f1a22759ff58969b4b9329b81f28ceaef5b24665b5b8fa30`；`apply` 后状态为
  `patched`，`codesign --verify` 通过，补丁后的二进制可用 `--help` 正常启动。

## 其他说明

- 脚本不联网、不收集任何数据。
- 原版项目来自 [AvenCores/open-antigravity-patcher](https://github.com/AvenCores/open-antigravity-patcher)
  （Open AG Patcher v1.3.8），原仓库目前无法访问；本项目是针对 2.42.0 的独立重实现与适配。
- 请不要分发修改后的 Google 二进制文件，只在本地运行脚本。

## 许可证

[GNU General Public License v3.0 或更高版本](LICENSE)（GPL-3.0-or-later）。
