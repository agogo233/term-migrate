"""redb 4.3.0 数据库最小只读解析器 (纯标准库)。

格式依据 cberner/redb v4.3.0 源码核实:
  src/tree_store/page_store/header.rs   (文件头/事务槽)
  src/tree_store/page_store/base.rs     (PageNumber 8B 编码)
  src/tree_store/page_store/layout.rs   (region 寻址)
  src/tree_store/btree_base.rs          (叶/分支页节点布局)
  src/tree_store/table_tree_base.rs     (表定义树)

仅支持只读遍历; 不验证 xxh3 校验和 (崩溃中的库可能读到脏数据, 使用前请先
关闭 NyaTerm 或使用其 GUI 导出的便携快照)。
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path

REDB_MAGIC = b"redb\x1a\n\xa9\r\n"
DB_HEADER_SIZE = 320
SLOT0_OFFSET = 64
SLOT_SIZE = 128
GOD_BYTE_OFFSET = 9
PAGE_SIZE_OFFSET = 12
REGION_HEADER_PAGES_OFFSET = 16
REGION_MAX_DATA_PAGES_OFFSET = 20
NUM_FULL_REGIONS_OFFSET = 24
TRAILING_REGION_DATA_PAGES_OFFSET = 28

LEAF = 1
BRANCH = 2
MAX_BTREE_DEPTH = 128


class RedbError(Exception):
    pass


@dataclass(frozen=True)
class PageNumber:
    region: int
    page_index: int
    page_order: int

    @staticmethod
    def decode(raw: bytes) -> "PageNumber":
        temp = struct.unpack_from("<Q", raw, 0)[0]
        order = temp >> 59
        index = temp & (0x000F_FFFF >> order)
        region = (temp >> 20) & 0x000F_FFFF
        return PageNumber(region, index, order)

    def encode(self) -> bytes:
        temp = (self.page_index & (0x000F_FFFF >> self.page_order)) \
            | (self.region & 0x000F_FFFF) << 20 \
            | (0b0001_1111 & self.page_order) << 59
        return struct.pack("<Q", temp)


@dataclass(frozen=True)
class BtreeHeader:
    root: PageNumber
    checksum: int       # 16B u128 LE (读取但不验证)
    length: int = 0     # 条目数 (遍历用不到, 仅为完整解码)

    @staticmethod
    def decode(raw: bytes) -> "BtreeHeader":
        root = PageNumber.decode(raw[:8])
        checksum = int.from_bytes(raw[8:24], "little")
        length = struct.unpack_from("<Q", raw, 24)[0]
        return BtreeHeader(root, checksum, length)


@dataclass
class _TableDef:
    name: str
    root: BtreeHeader | None
    fixed_key_size: int | None
    fixed_value_size: int | None


class RedbFile:
    def __init__(self, path: str | Path):
        self._load(Path(path).read_bytes())

    @classmethod
    def from_bytes(cls, data: bytes) -> "RedbFile":
        obj = cls.__new__(cls)
        obj._load(data)
        return obj

    def _load(self, data: bytes) -> None:
        self.data = data
        if len(self.data) < DB_HEADER_SIZE or self.data[:9] != REDB_MAGIC:
            raise RedbError("不是 redb 数据库文件 (magic 不符)")
        self.page_size = struct.unpack_from("<I", self.data, PAGE_SIZE_OFFSET)[0]
        self.region_header_pages = struct.unpack_from("<I", self.data, REGION_HEADER_PAGES_OFFSET)[0]
        self.region_max_data_pages = struct.unpack_from("<I", self.data, REGION_MAX_DATA_PAGES_OFFSET)[0]
        self.num_full_regions = struct.unpack_from("<I", self.data, NUM_FULL_REGIONS_OFFSET)[0]
        self.trailing_data_pages = struct.unpack_from("<I", self.data, TRAILING_REGION_DATA_PAGES_OFFSET)[0]
        if self.page_size == 0 or self.page_size % 8 != 0:
            raise RedbError(f"非法 page_size: {self.page_size}")

        god = self.data[GOD_BYTE_OFFSET]
        slot_offset = SLOT0_OFFSET + (SLOT_SIZE if god & 1 else 0)
        slot = self.data[slot_offset:slot_offset + SLOT_SIZE]
        user_non_null = slot[1] != 0
        system_non_null = slot[2] != 0
        self.user_root = BtreeHeader.decode(slot[8:40]) if user_non_null else None
        self.system_root = BtreeHeader.decode(slot[40:72]) if system_non_null else None
        self._defs_cache: dict[str, _TableDef] | None = None

    # ---------------------------------------------------------- 页寻址

    def page_address(self, pn: PageNumber) -> int:
        full_region_len = (self.region_header_pages + self.region_max_data_pages) * self.page_size
        region_base = self.page_size + pn.region * full_region_len
        data_start = region_base + self.region_header_pages * self.page_size
        return data_start + (pn.page_index << pn.page_order) * self.page_size

    def page(self, pn: PageNumber) -> memoryview:
        size = self.page_size << pn.page_order
        addr = self.page_address(pn)
        if addr + size > len(self.data):
            raise RedbError(f"页 {pn} 超出文件边界 (addr={addr}, size={size})")
        return memoryview(self.data)[addr:addr + size]

    # ---------------------------------------------------------- B-tree

    def _leaf_pairs(self, page: memoryview, fixed_key: int | None,
                    fixed_value: int | None) -> list[tuple[bytes, bytes]]:
        if page[0] != LEAF:
            raise RedbError("叶页标记不符")
        num_pairs = struct.unpack_from("<H", page, 2)[0]
        if num_pairs == 0:
            return []
        # 变长 key/value 的 offset 表; redb 对 &str/&[u8] 均为变长
        key_off_table = 4
        val_off_table = 4 + 4 * num_pairs
        key_section_start = 4 + 8 * num_pairs
        if val_off_table + 4 * num_pairs > len(page):
            raise RedbError("叶页 offset 表超界, 文件疑似损坏")

        def key_end(n: int) -> int:
            if fixed_key is not None:
                return key_section_start + fixed_key * (n + 1)
            return struct.unpack_from("<I", page, key_off_table + 4 * n)[0]

        def value_end(n: int) -> int:
            if fixed_value is not None:
                return key_end(num_pairs - 1) + fixed_value * (n + 1)
            return struct.unpack_from("<I", page, val_off_table + 4 * n)[0]

        pairs = []
        for n in range(num_pairs):
            k_start = key_section_start if n == 0 else key_end(n - 1)
            k_end = key_end(n)
            v_start = key_end(num_pairs - 1) if n == 0 else value_end(n - 1)
            v_end = value_end(n)
            if k_end < k_start or v_end < v_start or v_end > len(page):
                raise RedbError("叶页 offset 异常, 文件疑似损坏")
            pairs.append((bytes(page[k_start:k_end]), bytes(page[v_start:v_end])))
        return pairs

    def _walk(self, root: BtreeHeader, fixed_key: int | None, fixed_value: int | None,
              out: list, depth: int = 0) -> None:
        if depth > MAX_BTREE_DEPTH:
            raise RedbError("B-tree 深度超限, 文件疑似损坏")
        page = self.page(root.root)
        node_type = page[0]
        if node_type == LEAF:
            out.extend(self._leaf_pairs(page, fixed_key, fixed_value))
        elif node_type == BRANCH:
            num_keys = struct.unpack_from("<H", page, 2)[0]
            children = num_keys + 1
            child_pages_base = 8 + 16 * children
            if child_pages_base + 8 * children > len(page):
                raise RedbError("分支页 child 表超界, 文件疑似损坏")
            for n in range(children):
                raw = bytes(page[child_pages_base + 8 * n: child_pages_base + 8 * n + 8])
                child = PageNumber.decode(raw)
                self._walk(BtreeHeader(child, 0, 0), fixed_key, fixed_value, out, depth + 1)
        else:
            raise RedbError(f"未知节点类型 {node_type}")

    # ---------------------------------------------------------- 表

    def _table_defs(self) -> dict[str, _TableDef]:
        # 用户表定义树挂在 header 的 user_root (get_data_root);
        # system_root 是 redb 内部系统表命名空间 (.freed_pages 等), 不在此找
        if self._defs_cache is not None:
            return self._defs_cache
        defs: dict[str, _TableDef] = {}
        if self.user_root is None:
            return defs
        rows: list[tuple[bytes, bytes]] = []
        self._walk(self.user_root, None, None, rows)
        for name_bytes, value in rows:
            name = name_bytes.decode("utf-8", "replace")
            # InternalTableDefinition: type u8, length u64, root(non_null u8 + 32B),
            # fixed_key(non_null + u32), fixed_value(non_null + u32), aligns, type names
            try:
                off = 1
                off += 8  # table_length
                table_root = None
                if value[off] != 0:
                    table_root = BtreeHeader.decode(value[off + 1:off + 33])
                off += 33
                fixed_key = None
                if value[off] != 0:
                    fixed_key = struct.unpack_from("<I", value, off + 1)[0]
                off += 5
                fixed_value = None
                if value[off] != 0:
                    fixed_value = struct.unpack_from("<I", value, off + 1)[0]
            except (struct.error, IndexError) as exc:
                raise RedbError(f"表定义 {name!r} 损坏: {exc}") from exc
            defs[name] = _TableDef(name, table_root, fixed_key, fixed_value)
        self._defs_cache = defs
        return defs

    def tables(self) -> list[str]:
        return sorted(self._table_defs().keys())

    def iter_table(self, name: str) -> list[tuple[bytes, bytes]]:
        """返回表内全部 (key, value) 原始字节对; 表不存在返回空列表。"""
        table = self._table_defs().get(name)
        if table is None or table.root is None:
            return []
        rows: list[tuple[bytes, bytes]] = []
        self._walk(table.root, table.fixed_key_size, table.fixed_value_size, rows)
        return rows
