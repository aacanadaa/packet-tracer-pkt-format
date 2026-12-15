# jasdf_layout — layout patch for `jasdf_aewc`

`generators/jasdf_aewc/build_jasdf_aewc.py` originally placed devices using hard-coded section offsets that overlapped and overflowed a 3900×3900 canvas (see [`docs/LAYOUT_INVESTIGATION.md`](../../docs/LAYOUT_INVESTIGATION.md)). This directory keeps the placement fix as a separate re-appliable patch ([`layout.patch`](layout.patch)).

## What `layout.patch` changes

Two hunks against [`generators/jasdf_aewc/build_jasdf_aewc.py`](../jasdf_aewc/build_jasdf_aewc.py):

1. `__init__` instantiates `lab_api.Layout` from [`tools/lab_api.py`](../../tools/lab_api.py) (label-inclusive row-major packer).
2. `JASDF.add()` routes placement through `Layout`, treating the positional `x, y` arguments as hints and packing devices row-major by semantic tier (`airborne`, `radar`, `airbase`, `crc`, `nosc`, `hq`, `backbone`, `coalition`, `dc`) with an 80-unit minimum center spacing inside 3900×3900 page columns.

All 57 `self.add(...)` call sites stay unchanged.

## Applying

```sh
patch -p1 --forward < generators/jasdf_layout/layout.patch
```

`tools/repack_layout.py` applies the same `lab_api.Layout` tier mapping to existing `.pkt` files.
