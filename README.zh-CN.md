# packet-tracer-pkt-format

离线读取、修改、生成和自动批改 Cisco Packet Tracer `.pkt` 实验文件与 `.pka` 评分活动，不需要安装 Packet Tracer。

本仓库记录了 Packet Tracer 的文件格式（覆盖 PT 4.1–5.3.2 旧版和 PT 5.3.3–9.0.1 现代容器），提供可将未修改文件逐字节还原的 Python 库（`pkt_core`）、命令行工具（`pkt`）、无头 `.pka`/`.pkt` 自动评分器（`pkt grade`）以及离线实验构建器，可以直接生成包含设备、模块、连线、IOS 配置、PC IP、实验说明、活动向导密码和评分树的 `.pkt`/`.pka` 文件。

<img src="https://raw.githubusercontent.com/aacanadaa/packet-tracer-pkt-format/main/docs/img/pt_full_topology.png" alt="由代码生成并在 Packet Tracer 9.0.1 中打开的 392 台设备企业级拓扑" width="100%">

*由代码生成并在 Packet Tracer 9.0.1 中打开（IRUMA-AB 与 Y-AMLT 模型：386 / 392 台设备，752 条链路，29,073 行配置，共 12 层）。*

[![GitHub Release](https://img.shields.io/github/v/release/aacanadaa/packet-tracer-pkt-format.svg)](https://github.com/aacanadaa/packet-tracer-pkt-format/releases/latest)
[![Docs](https://img.shields.io/badge/docs-aacanadaa.github.io-4c1.svg)](https://aacanadaa.github.io/packet-tracer-pkt-format/)
[![License: GPL v3](https://img.shields.io/badge/license-GPLv3-blue.svg)](LICENSE)
[![Ko-fi](https://img.shields.io/badge/Ko--fi-Support%20me-ff5e5b?logo=kofi&logoColor=white)](https://ko-fi.com/suoim)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![No Packet Tracer needed](https://img.shields.io/badge/Packet_Tracer-not_required-32d74b.svg)](#快速上手)
[![Cisco Packet Tracer](https://img.shields.io/badge/Cisco_Packet_Tracer-1BA0D7?style=flat&logo=cisco&logoColor=white)](#格式支持)

**Languages:** [English](README.md) | 简体中文 | [日本語](README_ja.md)

<p align="center">
  <img src="https://count.getloli.com/@aacanadaa-pkt-format?name=aacanadaa-pkt-format&theme=moebooru&padding=8&offset=0&align=top&scale=1.3&pixelated=1&darkmode=auto" alt="Visitors"/>
</p>

## 安装

```console
$ pip install git+https://github.com/aacanadaa/packet-tracer-pkt-format.git

# 或通过 GitHub Pages PEP 503 索引同时安装与可选 Rust 加速轮子：
$ pip install "pydantic>=2.0.0"
$ pip install --no-deps --index-url https://aacanadaa.github.io/packet-tracer-pkt-format/simple/ packet-tracer-pkt-format pkt-core-native
# 这里特意使用 --index-url 加 --no-deps：这两个包只会从本项目的索引获取，不会去 PyPI 查找（请勿改回 --extra-index-url）。
```

也可以指定发布标签（例如 `@v3.3.1`），直接从 [GitHub Releases](https://github.com/aacanadaa/packet-tracer-pkt-format/releases) 安装 `.whl`，或使用容器镜像（`ghcr.io/aacanadaa/packet-tracer-pkt-format:latest`，已内置 `pkt_core_native`）。*（PyPI 上遗留的 `0.4.1` 版本已不再维护。）*

需要 Python 3.10+，运行时仅依赖 `pydantic`，不需要安装 Packet Tracer、编译器或系统加密库。库内自带纯 Python 实现的 Twofish、Serpent 和 CAST-256；如果环境中有 `libgcrypt` 或安装了可选的 Rust 扩展（`pkt_core_native`，可在 [GitHub Releases](https://github.com/aacanadaa/packet-tracer-pkt-format/releases) 下载预编译 wheel 或从 `native/pkt_core_native/` 构建），会自动优先使用加速后端。

## 快速上手

查看、解包和重新打包已有的 `.pkt` 或 `.pka` 文件：

```console
$ pkt info my_lab.pkt
$ pkt export my_lab.pkt --format graphviz -o topology.dot
$ pkt unpack my_lab.pkt -o out/
$ pkt pack out/my_lab.xml -o rebuilt.pkt
```

在 Python 中读取拓扑信息：

```python
from pkt_core import decode
from pkt_core.models import Lab

lab = Lab.from_bytes(decode("my_lab.pkt").xml)
print(len(lab.devices), "devices,", len(lab.links), "links")
for dev in lab.devices:
    print(dev.name, dev.kind, dev.model)
```

## 离线生成实验

`pkt_core.Lab` 内置了基础种子文件、146 个设备模板和 78 个硬件模块模板，`pip install` 后即可直接生成 `.pkt`：

```python
from pkt_core import Lab

lab = Lab()
lab.prune_seed_devices()
r  = lab.add_device("2911", "R1", 250, 350, install="HWIC-2T",
                    ios_config=["interface GigabitEthernet0/0",
                                " ip address 192.168.1.1 255.255.255.0", " no shutdown", "end"])
sw = lab.add_device("2960-24TT", "SW1", 450, 350)
pc = lab.add_device("PC-PT", "PC1", 650, 350,
                    pc_ip=("192.168.1.10", "255.255.255.0", "192.168.1.1"))
lab.link(r, "GigabitEthernet0/0", sw, "GigabitEthernet0/1")
lab.link(sw, "FastEthernet0/1", pc, "FastEthernet0")
lab.save("my_lab.pkt")
```

如果克隆了本仓库，也可以用 [`tools/`](tools) 里的脚本从 JSON 拓扑描述直接生成带评分和密码的 `.pka`：

```console
$ python3 tools/make_scored_lab.py --out mylab.pka --spec topology.json --password hunter2
```

## 容器格式简介

现代 `.pkt`/`.pka` 文件没有魔数头，整体经过加密和混淆：

```text
.pkt -> [ 字节反转 + 位置 XOR ] -> [ Twofish-EAX, key=0x89*16, iv=0x10*16 ] ->
        [ XOR (len - i) ] -> [ Qt qCompress (4 字节大端长度 + zlib) ] -> UTF-8 XML
```

- **加密算法**：Twofish（Crypto++ EAX 模式），128 位密钥为 `0x89 * 16`，IV 为 `0x10 * 16`，末尾附带 16 字节认证标签。
- **外层混淆（Layer A）**：字节反转后与 `(n * (1 - i)) & 0xff` 异或。
- **内层混淆（Layer B）**：每个字节与 `(len - i) & 0xff` 异或。
- **内部载荷**：Qt `qCompress` 压缩的 UTF-8 XML（根标签通常为 `<PACKETTRACER5>` 或 `<PACKETTRACER5_ACTIVITY>`）。

各格式密钥表和逆向细节见 [FORMAT.md](FORMAT.md)，完整格式规范（含旧版容器）见 [docs/FORMAT_SPECIFICATION.md](docs/FORMAT_SPECIFICATION.md)。

## Python API (`pkt_core`)

```python
from pkt_core import decode, encode_bytes

container = decode("lab.pkt")          # 通过 EAX 标签或旧版探测自动识别格式
print(container.root_tag)              # 'PACKETTRACER5'
print(container.is_activity)           # False (.pka -> PACKETTRACER5_ACTIVITY)

# 重新编码。传入 original= 时，若 XML 未修改则直接复用原文件的压缩流，
# 在任何 Python 环境下都能逐字节还原 lab.pkt。
rebuilt = encode_bytes(container.xml, container.format_name, original=container)
```

| 模块 | 说明 |
| --- | --- |
| `pkt_core.crypto.primitives` | CMAC（RFC 4493）、大端 CTR、Crypto++ EAX |
| `pkt_core.crypto.keys` | 各容器格式的算法、密钥字节与 IV 字节定义 |
| `pkt_core.crypto.stream` | Layer A / Layer B 混淆 |
| `pkt_core.crypto.ciphers_pure` | 纯 Python 的 Twofish、Serpent、CAST-256 |
| `pkt_core.codec.qcompress` | Qt `qCompress` / `qUncompress` 封包 |
| `pkt_core.codec.container` | 容器格式检测、解码和编码 |
| `pkt_core.xml` | 惰性、保留原始字节的 XML 解析器（`XmlElement.attr_dict()`、`child_elements()`，兼容 PT 特殊字符和内嵌 HTML） |
| `pkt_core.models` | 类型化视图（`Lab`、`Device`、`Port`、`Link`、`Cluster`、`RunningConfig`、`startup_config`、`instructions_html`/`instructions_text`、服务记录） |
| `pkt_core.builder` | 离线实验构建器（`Lab`、`Layout`） |
| `pkt_core.resources` | 内置设备/模块模板库和种子 XML |
| `pkt_core.audit` | 服务记录统计、重复项检查与模板残留清理 |
| `pkt_core.grade` | 高速无头 `.pka`/`.pkt` 自动评分器（`grade_file`、`grade_batch`、`grade_lab`） |
| `pkt_core.diff` | 设备、链路和运行配置的语义对比 |
| `pkt_core.export` | 导出为 Graphviz DOT、NetBox JSON 和 containerlab YAML |
| `pkt_core.errors` | 统一异常类型 |

模型对象直接包装底层的 `XmlElement`，未修改的节点在写回时保持原始字节不变，未建模的子元素可通过 `extra_fields` 访问。IOS `<LINE>` 配置保持为 `bytes`，避免破坏 `banner motd ^C...^C` 中的 `\x03` 等控制字符。

本仓库生成的测试样例位于 [`corpus/samples/`](corpus/samples/)，无需额外下载即可直接运行测试。分析过程中使用的第三方语料文件未提交到仓库；复现方法见 [`corpus/README.md`](corpus/README.md) 和 [`corpus/fetch_corpus.py`](corpus/fetch_corpus.py)。

## 命令行用法

```console
$ pkt info    my_lab.pkt                      # 容器元数据、大小、根标签
$ pkt unpack  my_lab.pkt -o out/              # 导出 XML、各设备 IOS 配置和拓扑图
$ pkt pack    out/my_lab.xml -o rebuilt.pkt   # 将 XML 重新打包为容器
$ pkt pack    out/my_lab.xml -o rebuilt.pkt --original my_lab.pkt   # XML 未修改时逐字节完全还原
$ pkt diff         before.pkt after.pkt                         # 语义差异对比
$ pkt diff         lab.pka --activity initial:answer             # 对比 .pka 内部嵌入的网络
$ pkt instructions lab.pka                                       # 提取活动说明文本或 HTML
$ pkt config       my_lab.pkt --startup                          # 导出设备 IOS running/startup 配置
$ pkt export       my_lab.pkt --format graphviz                  # 导出 graphviz / netbox / containerlab
$ pkt audit        my_lab.pkt --bundled-templates                # 审计服务记录与模板残留项
$ pkt grade        student.pka --against master.pka --csv grades.csv   # 无头自动评分
$ pkt grade        master.pka --rubric                           # 列出评分细则项
```

在仓库目录中也可以直接运行单文件参考脚本 `pt9.py`（直接调用 `libgcrypt`，未包含在安装包中）：

```console
$ python3 pt9.py info   my_lab.pkt
$ python3 pt9.py decode my_lab.pkt -o my_lab.xml
$ python3 pt9.py encode my_lab.xml -o my_lab.pkt
$ pytest tests/
```

### 无头自动评分（`pkt grade` 与 `pkt_core.grade`）

无需启动 Packet Tracer，在毫秒级时间内离线批改 `.pka` 活动作业或 `.pkt` 拓扑——非常适合 CI/CD、GitHub Classroom 或批量批改全班作业目录：

```console
# 对比 .pka 内置的答案网络与评分树进行自动评分
$ pkt grade submission.pka

# 防篡改批量评分：使用教师端母版 master_activity.pka 批改并导出 CSV 成绩单
$ pkt grade submissions/*.pka --against master_activity.pka --csv gradebook.csv

# 对比参考答案 solution.pkt 批改普通 .pkt 作业
$ pkt grade student.pkt --against solution.pkt --pass-threshold 80 --json
```

在 Python 中调用：

```python
from pkt_core import grade_file, grade_batch

report = grade_file("student.pka", against="master.pka")
print(report.passed, f"{report.percentage}%", f"({report.points_earned}/{report.points_possible} pts)")
for item in report.failed_items:
    print("MISS:", item.device, item.item, "expected=", item.expected, "actual=", item.actual)
```

### 审计生成的实验（`pkt audit`）

从真实文件采集的设备模板往往残留默认服务记录（例如默认的 AAA 客户端、`serverPool` DHCP 地址池或默认 FTP 账号）。`pkt audit` 会同时输出设备、IP、配置行与服务的原始数量和去重后数量，配合 `--bundled-templates`（或 `--templates`）标出模板残留项，遇到重复项时返回非零退出码：

```console
$ pkt audit JASDF_AEWC_JADGE.pkt --bundled-templates
device_names: 290 raw, 290 distinct
config lines  : min=78 median=143 max=250 total=22,648 (143 IOS/ASA devices,
                by model); 22,896 <LINE> elements in 205 RUNNINGCONFIG blocks
services      : 496 DNS records (248 distinct x 2 servers)
  aaa_clients: 202 raw, 140 distinct, 62 duplicate instances
               (e.g. 192.168.10.1 x63), 63 template leftovers -> 139 authored
  dhcp_pools : 259 raw, 133 distinct, 126 duplicate instances
               (e.g. serverPool / 0.0.0.0 / 0.0.0.0 x65), 128 template leftovers
  ...
RESULT: FAILED (15 failures, 0 warnings)
```

## 格式支持

已在 1,058 个真实容器文件（PT 4.1 至 9.0.1）上验证 `encode(decode(f)) == f` 逐字节一致（详见 [`docs/CORPUS_VERIFICATION.md`](docs/CORPUS_VERIFICATION.md)）：

- **未修改的文件始终可逐字节还原**：将解码得到的容器作为 `original=` 传给 `encode_bytes`/`encode`（或在 `pkt pack` 时传入 `--original`），只要 XML 未改动，就会直接复用原始压缩流，不受 Python 所链接的 zlib 实现影响。
- **重新压缩的输出**（修改过 XML，或未传 `original=`）仅在经典 zlib 下与 Packet Tracer 原始字节完全相同。链接了 zlib-ng 的环境（例如 Windows 官方 CPython 3.14，可通过 `zlib.ZLIB_RUNTIME_VERSION` 查看）会生成不同但同样合法的压缩流，解码后的 XML 完全相同，Packet Tracer 可正常打开。

| 容器家族 | 对应 PT 版本 | 封装流程 | 已验证文件数 |
| --- | --- | --- | ---: |
| 现代 | 5.3.3 – 9.0.1 | layer A → Crypto++ EAX (Twofish) → layer B → qCompress | 865 |
| 旧版 | 4.1 – 5.3.2 | layer B → qCompress（无加密） | 193 |

- 现代容器通过 EAX 标签识别，旧版容器通过 6 字节 `qCompress`/zlib 特征识别。
- 内部 XML 并不严格符合 XML 1.0（包含 `\x03` 等控制字节、PT 4.1 末尾的 NUL 字节以及 `.pka` 中的 HTML 说明），常规严格解析器会报错。
- 常见根元素包括 `PACKETTRACER5`、`PACKETTRACER5_ACTIVITY` 和 `PACKETTRACER_ACTIVITY`（PT 4.x）。
- `pkt_core` 通过内置纯 Python 实现和可选 Rust 扩展完整支持 `.pkt`/`.pka`（Twofish）、`.pta`/`.pkc`（Serpent）以及 `sm`/`userapp`（CAST-256）。`pt9.py` 依赖 `libgcrypt`，支持 Twofish 和 Serpent，不支持 CAST-256。

## 逆向分析简介

对带符号表的 Linux 版 `PacketTracer` 二进制进行静态分析，定位了 `CNetworkFile::openFile`、`Util::encrypt*`/`decrypt*`、`Util::cipher/decipher<Cipher>` 以及 Crypto++ 的 `EAX_Base` / `AuthenticatedDecryptionFilter`；随后在 `Xvfb` + `gdb` 下拦截中间缓冲区，确认了 CTR 计数器格式与两层混淆算法。

## 脚本与大型拓扑

仓库的 [`tools/`](tools) 目录包含更多辅助脚本（相关说明见 [`docs/SCENE_GRAPH.md`](docs/SCENE_GRAPH.md)、[`docs/CONFIGURATION.md`](docs/CONFIGURATION.md)、[`docs/ACTIVITY.md`](docs/ACTIVITY.md) 和 [`docs/CAPABILITIES.md`](docs/CAPABILITIES.md)）：

- `tools/harvest_merge.py`：从现有 `.pkt` 采集各型号设备并合并到同一画布，自动重映射物理工作区。
- `tools/build_wired_lab.py`：采集设备并自动将以太网设备连线到核心交换机。
- `tools/build_configured_lab.py`：生成带完整配置的多路由器实验（`PC1-SW1-R1=R2-SW2-PC2`）。
- `tools/activity.py` + `tools/scoring.py`：编写 `.pka` 评分活动（HTML 说明、向导密码、权限、初始/答案网络、评分树）。
- `tools/make_scored_lab.py`：根据 JSON 拓扑描述一次性生成评分 `.pka`，内置 146 个设备模板、78 个模块模板和 14 种评分形态。
- `tools/harvest_library.py`：从自己的 `.pkt`/`.pka` 文件扩展模板库。
- `demo/build_demo.py`：6 设备 OSPF 示例，直接 `pip install` 后即可运行。

使用这套工具链生成的两个大型企业级拓扑（已在 PT 9.0.1 中验证打开，来自内部 `large-scale-packet-tracer` 基准集）：

| 网络 | 设备数 | 链路数 | 配置行数 | 文件大小 |
| --- | ---: | ---: | ---: | ---: |
| Y-AMLT（横滨海运码头） | 386 | 380 | 15,345 | 1.33 MB |
| IRUMA-AB（航空自卫队基地） | 392 | 372 | 13,728 | 1.40 MB |

完整的格式规范、Schema 文档和验证报告发布在 [aacanadaa.github.io/packet-tracer-pkt-format](https://aacanadaa.github.io/packet-tracer-pkt-format/)。

## 法律与合规说明

- 本项目用于文件格式互操作性研究、文档记录、工具开发与个人实验归档，分析基于本地合法授权的 Packet Tracer 与作者自己的文件。
- 不涉及绕过 DRM 或软件授权保护；容器使用固定密钥，不含用户加密口令。
- 请勿用于获取、篡改或提交考试、评测或竞赛答案。

## 许可证

**GNU General Public License v3.0 或更高版本**（[LICENSE](LICENSE)）。遵循 GPLv3 条款即可自由使用、修改和再分发，包括用于商业用途。

## Star history

<a href="https://www.star-history.com/?repos=aacanadaa%2Fpacket-tracer-pkt-format&type=date&legend=top-left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=aacanadaa/packet-tracer-pkt-format&type=date&theme=dark&legend=top-left" />
    <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=aacanadaa/packet-tracer-pkt-format&type=date&legend=top-left" />
    <img alt="Star history chart" src="https://api.star-history.com/chart?repos=aacanadaa/packet-tracer-pkt-format&type=date&legend=top-left" />
  </picture>
</a>

## Commit history

<a href="https://github.com/aacanadaa/packet-tracer-pkt-format/graphs/contributors">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/aacanadaa/packet-tracer-pkt-format/commit-history-assets/commit-history-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/aacanadaa/packet-tracer-pkt-format/commit-history-assets/commit-history-light.svg" />
    <img alt="Repository and contributor commit history chart" src="https://raw.githubusercontent.com/aacanadaa/packet-tracer-pkt-format/commit-history-assets/commit-history-light.svg" />
  </picture>
</a>

