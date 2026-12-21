# packet-tracer-pkt-format

无需安装 Packet Tracer，离线读取、编辑、生成和批改 Cisco Packet Tracer `.pkt` 实验与 `.pka` 活动文件。记录了旧版（PT 4.1–5.3.2）与新版（PT 5.3.3–9.0.1）容器格式，未修改文件可逐字节还原。

> 本项目为独立非官方项目，与 Cisco Systems 无关联，亦未获得其认可。
> “Cisco” 和 “Packet Tracer” 是 Cisco Systems, Inc. 的商标。

<img src="https://raw.githubusercontent.com/aacanadaa/packet-tracer-pkt-format/main/docs/img/pt_full_topology.png" alt="由代码生成并在 Packet Tracer 9.0.1 中打开的 392 台设备企业级拓扑" width="100%">

*由代码生成并在 Packet Tracer 9.0.1 中打开（IRUMA-AB：392 台设备；Y-AMLT：386 台设备）。*

[![GitHub Release](https://img.shields.io/github/v/release/aacanadaa/packet-tracer-pkt-format.svg)](https://github.com/aacanadaa/packet-tracer-pkt-format/releases/latest)
[![Docs](https://img.shields.io/badge/docs-aacanadaa.github.io-4c1.svg)](https://aacanadaa.github.io/packet-tracer-pkt-format/)
[![License: GPL v3](https://img.shields.io/badge/license-GPLv3-blue.svg)](LICENSE)
[![Ko-fi](https://img.shields.io/badge/Ko--fi-Support%20me-ff5e5b?logo=kofi&logoColor=white)](https://ko-fi.com/suoim)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)

**Languages:** [English](README.md) | 简体中文 | [日本語](README_ja.md)

<p align="center">
  <img src="https://count.getloli.com/@aacanadaa-pkt-format?name=aacanadaa-pkt-format&theme=moebooru&padding=8&offset=0&align=top&scale=1.3&pixelated=1&darkmode=auto" alt="Visitors"/>
</p>

## 安装

```console
$ pip install git+https://github.com/aacanadaa/packet-tracer-pkt-format.git

# 或从 GitHub Pages PEP 503 索引安装预编译 wheel 及可选 Rust 加速扩展：
$ pip install "pydantic>=2.0.0"
$ pip install --no-deps --index-url https://aacanadaa.github.io/packet-tracer-pkt-format/simple/ packet-tracer-pkt-format pkt-core-native
# --index-url 配合 --no-deps 可避免回退到 PyPI 获取这两个包。
```

也可以指定发布标签（如 `@v3.4.1`）、直接从 [GitHub Releases](https://github.com/aacanadaa/packet-tracer-pkt-format/releases) 下载 `.whl`，或使用容器镜像 `ghcr.io/aacanadaa/packet-tracer-pkt-format:latest`（已内置 `pkt_core_native`）。PyPI 上遗留的 `0.4.1` 版本已不再维护。

需要 Python 3.10+ 和 `pydantic`。库内自带纯 Python 实现的 Twofish、Serpent 和 CAST-256；如果环境安装了 `pkt_core_native` 或 `libgcrypt`，会自动优先启用。

## 命令行工具

```console
$ pkt info         my_lab.pkt                                     # 查看容器元数据、大小和根标签
$ pkt unpack       my_lab.pkt -o out/                             # 解包 XML、IOS 配置和拓扑 DOT/JSON
$ pkt pack         out/my_lab.xml -o rebuilt.pkt                  # 将 XML 重新打包为容器
$ pkt pack         out/my_lab.xml -o rebuilt.pkt --original my_lab.pkt
$ pkt diff         before.pkt after.pkt                           # 语义对比两个文件
$ pkt diff         lab.pka --activity initial:answer              # 对比 .pka 内部嵌入的网络
$ pkt instructions lab.pka                                        # 提取活动说明
$ pkt config       my_lab.pkt --startup                           # 导出 IOS running/startup 配置
$ pkt export       my_lab.pkt --format graphviz                   # 导出 graphviz、netbox 或 containerlab
$ pkt audit        my_lab.pkt --bundled-templates                 # 检查服务记录统计与模板残留项
$ pkt grade        submission.pka                                 # 按内置答案网络评分
$ pkt grade        submissions/*.pka --against master.pka --csv grades.csv
$ pkt grade        master.pka --rubric                            # 列出评分细则项
```

在仓库目录中也可直接使用单文件脚本 `pt9.py`（直接调用 `libgcrypt`，未打入安装包），支持 `info`、`decode` 和 `encode`。

## Python API

解码、读取和逐字节重打包：

```python
from pkt_core import decode, encode_bytes
from pkt_core.models import Lab

container = decode("my_lab.pkt")
lab = Lab.from_bytes(container.xml)
print(len(lab.devices), "devices,", len(lab.links), "links")

# XML 未修改时传入 original= 会复用原始压缩流，实现逐字节还原。
rebuilt = encode_bytes(container.xml, container.format_name, original=container)
```

离线构建实验（`Lab` 内置基础种子 XML、137 个设备模板和 78 个模块模板）：

```python
from pkt_core import Lab

lab = Lab()
lab.prune_seed_devices()
r = lab.add_device(
    "2911", "R1", 250, 350,
    install="HWIC-2T",
    ios_config=["interface GigabitEthernet0/0", " ip address 192.168.1.1 255.255.255.0", " no shutdown", "end"],
)
sw = lab.add_device("2960-24TT", "SW1", 450, 350)
pc = lab.add_device("PC-PT", "PC1", 650, 350, pc_ip=("192.168.1.10", "255.255.255.0", "192.168.1.1"))
lab.link(r, "GigabitEthernet0/0", sw, "GigabitEthernet0/1")
lab.link(sw, "FastEthernet0/1", pc, "FastEthernet0")
lab.save("my_lab.pkt")
```

离线评分：

```python
from pkt_core import grade_file

report = grade_file("student.pka", against="master.pka")
print(report.passed, f"{report.percentage}% ({report.points_earned}/{report.points_possible})")
for item in report.failed_items:
    print("MISS:", item.device, item.item, item.expected, item.actual)
```

模型对象直接封装 `XmlElement` 节点，未修改的部分按原样字节写回，未建模字段可通过 `extra_fields` 读取。IOS `<LINE>` 配置保持为 `bytes`，以保留 `banner motd` 中的 `\x03` 等控制字节。

## 容器格式

现代 `.pkt` 和 `.pka` 文件没有魔数头：

```text
.pkt -> [ 字节反转 + XOR ] -> [ Twofish-EAX, key=0x89*16, iv=0x10*16 ] ->
        [ XOR (len - i) ] -> [ Qt qCompress (4 字节大端长度 + zlib) ] -> UTF-8 XML
```

| 家族 | PT 版本 | 封装流程 | 已验证文件数 |
| --- | --- | --- | ---: |
| 现代 | 5.3.3 – 9.0.1 | layer A → Crypto++ EAX (Twofish) → layer B → qCompress | 865 |
| 旧版 | 4.1 – 5.3.2 | layer B → qCompress（未加密） | 193 |

- 已在 1,058 个真实文件上验证 `encode(decode(f)) == f` 逐字节一致，详情见 [docs/CORPUS_VERIFICATION.md](docs/CORPUS_VERIFICATION.md)。
- `pkt_core` 支持 `.pkt`/`.pka`（Twofish）、`.pta`/`.pkc`（Serpent）和 `sm`/`userapp`（CAST-256），通过 EAX 标签或 6 字节 `qCompress`/zlib 探测识别格式。
- 编辑 XML 后或未传入 `original=` 重新压缩时，仅在经典 zlib 下与 Packet Tracer 输出字节完全一致。链接 zlib-ng 的构建（例如官方 Windows CPython 3.14）生成的流不同但同样合法，解码 XML 一致且可由 Packet Tracer 正常打开。
- 内部 XML 根元素为 `<PACKETTRACER5>`、`<PACKETTRACER5_ACTIVITY>` 或 `<PACKETTRACER_ACTIVITY>`，不严格遵循 XML 1.0（含原始 `\x03` 字节、PT 4.1 末尾的 NUL 字节及 `.pka` 内嵌 HTML 说明）。
- 完整密钥表和逆向笔记见 [FORMAT.md](FORMAT.md) 与 [docs/FORMAT_SPECIFICATION.md](docs/FORMAT_SPECIFICATION.md)。

## 文档与工具

- 文档站点：[aacanadaa.github.io/packet-tracer-pkt-format](https://aacanadaa.github.io/packet-tracer-pkt-format/)
- 测试用示例容器存放在 [`corpus/samples/`](corpus/samples/)；第三方语料未提交至仓库（见 [`corpus/README.md`](corpus/README.md)）。
- 生成与评分脚本位于 [`tools/`](tools/)（例如用 [`tools/make_scored_lab.py`](tools/make_scored_lab.py) 从 JSON 生成评分 `.pka`）；[`demo/build_demo.py`](demo/build_demo.py) 是一个 6 台设备的 OSPF 示例。
- 可选 Rust 加速扩展的源码与编译说明见 [`native/pkt_core_native/`](native/pkt_core_native/)。

## 使用规范与许可证

本项目面向格式文档记录、互操作工具开发及个人文件归档，基于本地合法授权的 Packet Tracer 环境分析完成。容器使用固定密钥，不涉及绕过 DRM 或用户密码。请勿将本工具用于获取、修改或提交考试、评测或竞赛答案。

基于 **GNU General Public License v3.0 或更高版本**（[LICENSE](LICENSE)）开源。

## Star history

<a href="https://www.star-history.com/?repos=aacanadaa%2Fpacket-tracer-pkt-format&type=date&legend=top-left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=aacanadaa/packet-tracer-pkt-format&type=date&theme=dark&legend=top-left" />
    <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=aacanadaa/packet-tracer-pkt-format&type=date&legend=top-left" />
    <img alt="Star history chart" src="https://api.star-history.com/chart?repos=aacanadaa/packet-tracer-pkt-format&type=date&legend=top-left" />
  </picture>
</a>
