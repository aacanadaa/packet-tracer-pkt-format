# packet-tracer-pkt-format

Packet Tracer をインストールせずに、Cisco Packet Tracer の `.pkt` ラボファイルや `.pka` アクティビティをオフラインで読み取り・編集・生成・採点するツールキットです。旧形式（PT 4.1–5.3.2）および現行形式（PT 5.3.3–9.0.1）の仕様を文書化しており、未変更のファイルはバイト単位でそのまま再生成できます。

> 本プロジェクトは独立した非公式プロジェクトであり、Cisco Systems とは提携しておらず、同社の承認も受けていません。
> 「Cisco」および「Packet Tracer」は Cisco Systems, Inc. の商標です。

<img src="https://raw.githubusercontent.com/aacanadaa/packet-tracer-pkt-format/main/docs/img/pt_full_topology.png" alt="コードから生成され Packet Tracer 9.0.1 で開かれた 392 台構成のエンタープライズトポロジ" width="100%">

*コードから生成して Packet Tracer 9.0.1 で開いた画面（IRUMA-AB：392 台、Y-AMLT：386 台）。*

[![GitHub Release](https://img.shields.io/github/v/release/aacanadaa/packet-tracer-pkt-format.svg)](https://github.com/aacanadaa/packet-tracer-pkt-format/releases/latest)
[![Docs](https://img.shields.io/badge/docs-aacanadaa.github.io-4c1.svg)](https://aacanadaa.github.io/packet-tracer-pkt-format/)
[![License: GPL v3](https://img.shields.io/badge/license-GPLv3-blue.svg)](LICENSE)
[![Ko-fi](https://img.shields.io/badge/Ko--fi-Support%20me-ff5e5b?logo=kofi&logoColor=white)](https://ko-fi.com/suoim)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)

**Languages:** [English](README.md) | [简体中文](README.zh-CN.md) | 日本語

<p align="center">
  <img src="https://count.getloli.com/@aacanadaa-pkt-format?name=aacanadaa-pkt-format&theme=moebooru&padding=8&offset=0&align=top&scale=1.3&pixelated=1&darkmode=auto" alt="Visitors"/>
</p>

## インストール

```console
$ pip install git+https://github.com/aacanadaa/packet-tracer-pkt-format.git

# または GitHub Pages の PEP 503 インデックスからホイールと任意の Rust 拡張をインストール：
$ pip install "pydantic>=2.0.0"
$ pip install --no-deps --index-url https://aacanadaa.github.io/packet-tracer-pkt-format/simple/ packet-tracer-pkt-format pkt-core-native
# --index-url と --no-deps の併用で PyPI へのフォールバックを防ぎます。
```

リリースタグ指定（例: `@v3.4.0`）、[GitHub Releases](https://github.com/aacanadaa/packet-tracer-pkt-format/releases) からの `.whl` ダウンロード、コンテナイメージ `ghcr.io/aacanadaa/packet-tracer-pkt-format:latest`（`pkt_core_native` 同梱）でも利用できます。PyPI に残っている旧版 `0.4.1` はメンテナンスされていません。

Python 3.10 以上と `pydantic` が必要です。ピュア Python による Twofish、Serpent、CAST-256 実装を内蔵しており、`pkt_core_native` または `libgcrypt` がある場合は自動的に優先使用されます。

## CLI

```console
$ pkt info         my_lab.pkt                                     # メタデータ、サイズ、ルートタグ表示
$ pkt unpack       my_lab.pkt -o out/                             # XML、IOS 設定、トポロジ DOT/JSON 展開
$ pkt pack         out/my_lab.xml -o rebuilt.pkt                  # XML をコンテナに再パック
$ pkt pack         out/my_lab.xml -o rebuilt.pkt --original my_lab.pkt
$ pkt diff         before.pkt after.pkt                           # セマンティック差分比較
$ pkt diff         lab.pka --activity initial:answer              # .pka 内のネットワーク比較
$ pkt instructions lab.pka                                        # アクティビティ説明文の抽出
$ pkt config       my_lab.pkt --startup                           # IOS running/startup 設定出力
$ pkt export       my_lab.pkt --format graphviz                   # graphviz / netbox / containerlab 出力
$ pkt audit        my_lab.pkt --bundled-templates                 # サービス数とテンプレート残存確認
$ pkt grade        submission.pka                                 # 埋め込み解答ネットワークで採点
$ pkt grade        submissions/*.pka --against master.pka --csv grades.csv
$ pkt grade        master.pka --rubric                            # 採点ルーブリック一覧表示
```

リポジトリのチェックアウトでは、`libgcrypt` を直接呼ぶ単体スクリプト `pt9.py`（パッケージには未収録）から `info`、`decode`、`encode` を実行できます。

## Python API

デコード、確認、バイト単位の再エンコード：

```python
from pkt_core import decode, encode_bytes
from pkt_core.models import Lab

container = decode("my_lab.pkt")
lab = Lab.from_bytes(container.xml)
print(len(lab.devices), "devices,", len(lab.links), "links")

# XML 未変更時に original= を渡すと元の圧縮ストリームを再利用して完全一致で復元します。
rebuilt = encode_bytes(container.xml, container.format_name, original=container)
```

オフラインでのラボ構築（`Lab` にはシード XML、137 種類の機器テンプレート、78 種類のモジュールテンプレートが同梱されています）：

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

オフライン自動採点：

```python
from pkt_core import grade_file

report = grade_file("student.pka", against="master.pka")
print(report.passed, f"{report.percentage}% ({report.points_earned}/{report.points_possible})")
for item in report.failed_items:
    print("MISS:", item.device, item.item, item.expected, item.actual)
```

モデルクラスは `XmlElement` ノードを直接ラップしているため、未変更の要素は元のバイト列のまま書き戻され、未対応のタグも `extra_fields` から参照できます。IOS `<LINE>` エントリは `banner motd` 内の `\x03` などの制御文字を壊さないよう `bytes` で保持されます。

## コンテナ形式

現行の `.pkt` / `.pka` ファイルにはマジックヘッダがありません：

```text
.pkt -> [ バイト反転 + XOR ] -> [ Twofish-EAX, key=0x89*16, iv=0x10*16 ] ->
        [ XOR (len - i) ] -> [ Qt qCompress (4 バイト BE 長 + zlib) ] -> UTF-8 XML
```

| 系統 | PT バージョン | 変換パイプライン | 検証済みファイル数 |
| --- | --- | --- | ---: |
| 現行（Modern） | 5.3.3 – 9.0.1 | layer A → Crypto++ EAX (Twofish) → layer B → qCompress | 865 |
| 旧形式（Legacy） | 4.1 – 5.3.2 | layer B → qCompress（非暗号化） | 193 |

- 実ファイル 1,058 個で `encode(decode(f)) == f` のバイト完全一致を検証済みです（[docs/CORPUS_VERIFICATION.md](docs/CORPUS_VERIFICATION.md)）。
- `pkt_core` は `.pkt`/`.pka`（Twofish）、`.pta`/`.pkc`（Serpent）、`sm`/`userapp`（CAST-256）に対応し、EAX タグまたは 6 バイトの `qCompress`/zlib プローブで形式を判別します。
- XML 編集後や `original=` なしで新規圧縮した出力が Packet Tracer とバイト一致するのは従来の zlib 環境のみです。zlib-ng にリンクされた環境（公式 Windows 版 CPython 3.14 など）では異なる正当な圧縮ストリームが生成されますが、同一の XML にデコードでき Packet Tracer でも開けます。
- 内部 XML のルート要素は `<PACKETTRACER5>`、`<PACKETTRACER5_ACTIVITY>`、`<PACKETTRACER_ACTIVITY>` のいずれかで、厳密な XML 1.0 準拠ではありません（生の `\x03` バイト、PT 4.1 末尾の NUL、`.pka` 説明文内の HTML を含む）。
- 鍵テーブルやリバースエンジニアリングの詳細は [FORMAT.md](FORMAT.md) と [docs/FORMAT_SPECIFICATION.md](docs/FORMAT_SPECIFICATION.md) を参照してください。

## ドキュメントとツール

- ドキュメントサイト：[aacanadaa.github.io/packet-tracer-pkt-format](https://aacanadaa.github.io/packet-tracer-pkt-format/)
- テスト用のサンプルコンテナは [`corpus/samples/`](corpus/samples/) に同梱されています。サードパーティ製コーパスはリポジトリに含まれません（[`corpus/README.md`](corpus/README.md) 参照）。
- オーサリングおよび採点スクリプトは [`tools/`](tools/) にあります（JSON から採点付き `.pka` を作る [`tools/make_scored_lab.py`](tools/make_scored_lab.py) など）。[`demo/build_demo.py`](demo/build_demo.py) は 6 台構成の OSPF サンプルです。
- 任意の Rust 暗号拡張のソースコードとビルド手順は [`native/pkt_core_native/`](native/pkt_core_native/) にあります。

## 利用方針とライセンス

正規ライセンスの Packet Tracer ファイルを用いたフォーマット文書化、相互運用ツール開発、アーカイブ目的で作成されています。コンテナ鍵は固定であり、DRM やユーザーパスワードの回避は行いません。試験、課題評価、競技会などの解答抽出・改ざん・提出には使用しないでください。

**GNU General Public License v3.0 以降**（[LICENSE](LICENSE)）のもとで公開されています。

## Star history

<a href="https://www.star-history.com/?repos=aacanadaa%2Fpacket-tracer-pkt-format&type=date&legend=top-left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=aacanadaa/packet-tracer-pkt-format&type=date&theme=dark&legend=top-left" />
    <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=aacanadaa/packet-tracer-pkt-format&type=date&legend=top-left" />
    <img alt="Star history chart" src="https://api.star-history.com/chart?repos=aacanadaa/packet-tracer-pkt-format&type=date&legend=top-left" />
  </picture>
</a>
