#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""扫描 APK 中所有 ELF 的 svc #0 地址，并生成 SvcHook 使用的 C 目标表。

功能概述：
  1. 递归解析 APK/ZIP 以及其中嵌套的 ZIP、GZIP、BZIP2、XZ、TAR、ZSTD、LZ4、7Z、UnityFS；
  2. 按文件魔数识别 ELF（不依赖扩展名，.png、无后缀名均可识别）；
  3. 扫描 AArch64 的 `svc #0`（以及可选的任意 svc 立即数），并附带扫描 ARM32 的 ARM/Thumb svc；
  4. 输出 JSON/文本报告，并生成 hook/svc_targets_generated.c 供 libsvchook.so 编译使用；
  5. 从 AndroidManifest.xml 解析包名，写入 hook/target_info.txt 供 注入so.bat 使用。

常用命令：
  python svcscan.py target.apk
  python svcscan.py target.apk --c-out hook/svc_targets_generated.c --info-out hook/target_info.txt
"""
from __future__ import annotations

import argparse
import bisect
import bz2
import datetime as _dt
import gzip
import hashlib
import io
import json
import lzma
import os
import re
import struct
import sys
import tarfile
import time
import zipfile
from collections import Counter

# ============================= 常量集中区 =============================
# 修改扫描行为时优先改这里，避免散落在代码各处的魔法数字。
SCAN_FORMAT_VERSION = 1
TOOL_VERSION = "1.43"

# 单次读取文件头用于判断格式的字节数（TAR 的 ustar 魔数在 257 偏移处，所以至少 512）。
HEAD_BYTES = 512

# 递归压缩容器的最大层数，防止压缩炸弹/无限嵌套。
DEFAULT_MAX_DEPTH = 8

# 单个嵌套条目允许读入内存的最大体积（1 GiB）。
DEFAULT_MAX_ENTRY_MB = 1024

# 默认只扫描 svc #0；加 --all-svc 时扫描所有立即数。
SVC_A64_0_BYTES = b"\x01\x00\x00\xd4"
SVC_A64_0_WORD = 0xD4000001
SVC_A64_MASK = 0xFFE0001F
SVC_A64_VALUE = 0xD4000001

# ARM32：ARM 状态 SVC #0 = cond(高4位) + 0x0F000000；Thumb 状态 SVC #0 = 0xDF00。
SVC_ARM_MASK = 0x0FFFFFFF
SVC_ARM_0_VALUE = 0x0F000000
SVC_ARM_ALL_MASK = 0x0F000000
SVC_ARM_ALL_VALUE = 0x0F000000
SVC_THUMB_MASK = 0xFF00
SVC_THUMB_ALL_VALUE = 0xDF00

# ELF 常量。
ELF_MAGIC = b"\x7fELF"
ELFCLASS32 = 1
ELFCLASS64 = 2
ELFDATA2LSB = 1
ELF_MACHINE_ARM = 40
ELF_MACHINE_AARCH64 = 183
PT_LOAD = 1
PF_X = 1
SHT_NOBITS = 8
SHF_EXECINSTR = 4
MACHINE_NAMES = {
    0: "EM_NONE",
    3: "EM_386",
    40: "EM_ARM",
    62: "EM_X86_64",
    183: "EM_AARCH64",
    243: "EM_RISCV",
}

# 压缩格式魔数与标签。
MAGIC_GZIP = b"\x1f\x8b"
MAGIC_XZ = b"\xfd7zXZ\x00"
MAGIC_BZIP2 = b"BZh"
MAGIC_ZSTD = b"\x28\xb5\x2f\xfd"
MAGIC_LZ4_FRAME = b"\x04\x22\x4d\x18"
MAGIC_7Z = b"7z\xbc\xaf\x27\x1c"
MAGIC_ZIP_LOCAL = b"PK\x03\x04"
MAGIC_ZIP_EMPTY = b"PK\x05\x06"
MAGIC_ZIP_SPAN = b"PK\x07\x08"
MAGIC_UNITYFS = b"UnityFS"

# UnityFS 解析常量。
UNITYFS_MIN_VERSION = 6
UNITYFS_BLOCKS_AT_END = 0x80
UNITYFS_BLOCKINFO_PADDING = 0x200
UNITYFS_COMPRESSION_NONE = 0
UNITYFS_COMPRESSION_LZMA = 1
UNITYFS_COMPRESSION_LZ4 = 2
UNITYFS_COMPRESSION_LZ4HC = 3

# Android 二进制 XML 常量。
AXML_STRING_POOL_TYPE = 0x0001
AXML_START_ELEMENT_TYPE = 0x0102
AXML_UTF8_FLAG = 0x00000100

# ============================= 可选第三方库 =============================
try:
    import zstandard as _zstandard  # type: ignore
except Exception:  # pragma: no cover - 环境缺少库时走降级路径
    _zstandard = None

try:
    import lz4.block as _lz4_block  # type: ignore
    import lz4.frame as _lz4_frame  # type: ignore
except Exception:  # pragma: no cover
    _lz4_block = None
    _lz4_frame = None

try:
    import py7zr as _py7zr  # type: ignore
except Exception:  # pragma: no cover
    _py7zr = None


# ============================= 通用小工具 =============================
def _utc_now() -> str:
    """返回本地时间的 ISO 字符串，写入报告便于对照。"""
    return _dt.datetime.now().astimezone().isoformat(timespec="seconds")


def _hex(value: int) -> str:
    return f"0x{value:x}"


def _module_name_from_chain(chain: list[str]) -> str:
    """从压缩链中推导运行时 maps 里会出现的 ELF 文件名。

    例如：
      ["assets/cd", "p", "lib/arm64-v8a/libmid.so"] -> libmid.so
      ["[UnityFS]lib/arm64-v8a/libx.so"]          -> libx.so
      ["libx.so.gz", "(gzip)"]                     -> libx.so
    """
    for item in reversed(chain):
        if item.startswith("(") and item.endswith(")"):
            continue
        name = item
        if name.startswith("[UnityFS]"):
            name = name[len("[UnityFS]"):]
        base = os.path.basename(name)
        low = base.lower()
        for suffix in (".gz", ".xz", ".bz2", ".zst", ".lz4", ".lzma"):
            if low.endswith(suffix):
                return base[: -len(suffix)]
        return base
    return ""


def _kind_of(head: bytes) -> str:
    """根据文件头魔数判断格式（不依赖扩展名）。"""
    if head.startswith(ELF_MAGIC):
        return "elf"
    if head.startswith(MAGIC_ZIP_LOCAL) or head.startswith(MAGIC_ZIP_EMPTY) or head.startswith(MAGIC_ZIP_SPAN):
        return "zip"
    if head.startswith(MAGIC_GZIP):
        return "gzip"
    if head.startswith(MAGIC_XZ):
        return "xz"
    if head.startswith(MAGIC_BZIP2):
        return "bzip2"
    if head.startswith(MAGIC_ZSTD):
        return "zstd"
    if head.startswith(MAGIC_LZ4_FRAME):
        return "lz4"
    if head.startswith(MAGIC_7Z):
        return "7z"
    if head.startswith(MAGIC_UNITYFS):
        return "unityfs"
    if len(head) >= 262 and head[257:262] == b"ustar":
        return "tar"
    return "unknown"


def _u16(data: bytes, off: int) -> int:
    return struct.unpack_from("<H", data, off)[0]


def _u32(data: bytes, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def _u64(data: bytes, off: int) -> int:
    return struct.unpack_from("<Q", data, off)[0]


def _i32be(data: bytes, off: int) -> int:
    return struct.unpack_from(">i", data, off)[0]


def _u32be(data: bytes, off: int) -> int:
    return struct.unpack_from(">I", data, off)[0]


def _u64be(data: bytes, off: int) -> int:
    return struct.unpack_from(">Q", data, off)[0]


def _i64be(data: bytes, off: int) -> int:
    return struct.unpack_from(">q", data, off)[0]


# ============================= AndroidManifest 包名解析 =============================
def _decode_axml_length8(data: bytes, pos: int) -> tuple[int, int]:
    """读取 AXML UTF-8 字符串的长度（1 或 2 字节变体），返回 (长度, 新位置)。"""
    first = data[pos]
    pos += 1
    if first & 0x80:
        second = data[pos]
        pos += 1
        return ((first & 0x7F) << 8) | second, pos
    return first, pos


def _decode_axml_string_pool(data: bytes, start: int) -> list[str]:
    """解析 AXML StringPool 块，返回字符串列表。"""
    if start + 8 > len(data):
        return []
    chunk_type, header_size, chunk_size = struct.unpack_from("<HHI", data, start)
    if chunk_type != AXML_STRING_POOL_TYPE or start + chunk_size > len(data):
        return []
    string_count, _style_count, flags, strings_start, _styles_start = struct.unpack_from(
        "<IIIII", data, start + 8
    )
    offsets_pos = start + header_size
    if string_count > 5_000_000 or offsets_pos + string_count * 4 > len(data):
        return []
    offsets = struct.unpack_from(f"<{string_count}I", data, offsets_pos)
    utf8 = bool(flags & AXML_UTF8_FLAG)
    base = start + strings_start
    result: list[str] = []
    for off in offsets:
        pos = base + off
        try:
            if utf8:
                _char_len, pos = _decode_axml_length8(data, pos)
                byte_len, pos = _decode_axml_length8(data, pos)
                raw = data[pos:pos + byte_len]
                result.append(raw.decode("utf-8", "replace"))
            else:
                if pos + 2 > len(data):
                    result.append("")
                    continue
                first = _u16(data, pos)
                pos += 2
                if first & 0x8000:
                    if pos + 2 > len(data):
                        result.append("")
                        continue
                    char_len = ((first & 0x7FFF) << 16) | _u16(data, pos)
                    pos += 2
                else:
                    char_len = first
                raw = data[pos:pos + char_len * 2]
                result.append(raw.decode("utf-16-le", "replace"))
        except Exception:
            result.append("")
    return result


def extract_package_from_manifest(manifest: bytes) -> str:
    """从二进制 AndroidManifest.xml 中提取 <manifest package="..."> 的值。"""
    if len(manifest) < 8:
        return ""
    try:
        root_type, _root_header, root_size = struct.unpack_from("<HHI", manifest, 0)
        if root_type != 0x0003:
            return ""
        limit = min(len(manifest), root_size)
        pos = 8
        strings: list[str] = []
        while pos + 8 <= limit:
            ctype, hsize, csize = struct.unpack_from("<HHI", manifest, pos)
            if csize < 8 or pos + csize > limit:
                break
            if ctype == AXML_STRING_POOL_TYPE:
                strings = _decode_axml_string_pool(manifest, pos)
            elif ctype == AXML_START_ELEMENT_TYPE:
                # ResXMLTree_node(8) + lineNumber(4) + comment(4) = 16
                if pos + 36 <= len(manifest):
                    name_idx = _u32(manifest, pos + 16 + 4)
                    attr_start = _u16(manifest, pos + 16 + 8)
                    attr_size = _u16(manifest, pos + 16 + 10)
                    attr_count = _u16(manifest, pos + 16 + 12)
                    if attr_size < 20:
                        attr_size = 20
                    attr_pos = pos + 16 + attr_start
                    if 0 <= name_idx < len(strings) and strings[name_idx] == "manifest":
                        for i in range(attr_count):
                            ap = attr_pos + i * attr_size
                            if ap + 20 > len(manifest):
                                break
                            attr_name_idx = _u32(manifest, ap + 4)
                            raw_value = _u32(manifest, ap + 8)
                            data_type = manifest[ap + 15]
                            data_value = _u32(manifest, ap + 16)
                            attr_name = strings[attr_name_idx] if attr_name_idx < len(strings) else ""
                            if attr_name != "package":
                                continue
                            if raw_value != 0xFFFFFFFF and raw_value < len(strings):
                                return strings[raw_value]
                            if data_type == 0x03 and data_value < len(strings):
                                return strings[data_value]
            pos += csize
    except Exception:
        return ""
    return ""


# ============================= ELF 解析与 svc 扫描 =============================
def _elf_ranges(data: bytes, is64: bool, e_type: int) -> tuple[list[dict], str | None]:
    """返回需要扫描的可执行文件区间列表。

    每个区间：{start, end, vaddr, source}，其中 vaddr 是该区间首个字节对应的虚拟地址。
    优先扫描带 SHF_EXECINSTR 标志的节；只有在无法读取节表或没有可执行节时，
    才退回扫描可执行的 PT_LOAD 段。Android ELF 常把 .rodata、.gcc_except_table
    等只读数据也放进 R E 段，直接扫描整段会把数据里的 svc 字节误报为 svc 站点。
    """
    load_ranges: list[dict] = []
    section_ranges: list[dict] = []
    if len(data) < (64 if is64 else 52):
        return [], "ELF 文件头不完整"
    try:
        if is64:
            e_phoff = _u64(data, 32)
            e_shoff = _u64(data, 40)
            e_phentsize = _u16(data, 54)
            e_phnum = _u16(data, 56)
            e_shentsize = _u16(data, 58)
            e_shnum = _u16(data, 60)
        else:
            e_phoff = _u32(data, 28)
            e_shoff = _u32(data, 32)
            e_phentsize = _u16(data, 42)
            e_phnum = _u16(data, 44)
            e_shentsize = _u16(data, 46)
            e_shnum = _u16(data, 48)
    except struct.error:
        return [], "ELF 头字段读取失败"

    # 程序头：可执行 PT_LOAD 只作为没有可执行节时的兜底。
    if e_phoff and e_phnum:
        if e_phentsize < (56 if is64 else 32) or e_phoff + e_phentsize * e_phnum > len(data):
            return [], "程序头表越界"
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            try:
                if is64:
                    p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz, _p_align = struct.unpack_from(
                        "<IIQQQQQQ", data, off
                    )
                else:
                    p_type, p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz, p_flags, _p_align = struct.unpack_from(
                        "<8I", data, off
                    )
            except struct.error:
                break
            if p_type != PT_LOAD or not (p_flags & PF_X) or p_filesz == 0:
                continue
            start = p_offset
            end = min(len(data), p_offset + p_filesz)
            if start >= end:
                continue
            load_ranges.append({"start": start, "end": end, "vaddr": p_vaddr, "source": "PT_LOAD"})

    # 节头：可执行节是正常 ELF 的代码来源（ET_REL 没有程序头时尤其重要）。
    if e_shoff and e_shnum:
        if e_shentsize < (64 if is64 else 40) or e_shoff + e_shentsize * e_shnum > len(data):
            if not load_ranges:
                return [], "节头表越界"
        else:
            for i in range(e_shnum):
                off = e_shoff + i * e_shentsize
                try:
                    if is64:
                        _sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
                            "<IIQQQQ", data, off
                        )
                    else:
                        _sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
                            "<6I", data, off
                        )
                except struct.error:
                    break
                if sh_type == SHT_NOBITS or not (sh_flags & SHF_EXECINSTR) or sh_size == 0:
                    continue
                start = sh_offset
                end = min(len(data), sh_offset + sh_size)
                if start >= end:
                    continue
                section_ranges.append({"start": start, "end": end, "vaddr": sh_addr, "source": "SHF_EXECINSTR"})

    # 有可执行节时只扫节，避免把 R E PT_LOAD 中的只读数据当成代码。
    # 节表缺失/无 SHF_EXECINSTR 节（常见于被裁剪的库）时才退回整个可执行段。
    ranges = section_ranges if section_ranges else load_ranges
    if not ranges:
        return ranges, "没有找到可执行段/可执行节"
    return ranges, None


def _scan_aarch64(data: bytes, ranges: list[dict], all_svc: bool) -> list[dict]:
    """扫描 AArch64 的 svc 指令。默认只接受 svc #0。"""
    found: dict[tuple[int, str], dict] = {}
    for rng in ranges:
        start, end, vaddr_base = rng["start"], rng["end"], rng["vaddr"]
        if all_svc:
            # 仅在满足 4 字节对齐的虚拟地址上取 32 位指令。
            first = start + ((-(vaddr_base - start)) % 4)
            for pos in range(first, end - 3, 4):
                word = _u32(data, pos)
                if (word & SVC_A64_MASK) != SVC_A64_VALUE:
                    continue
                imm = (word >> 5) & 0xFFFF
                key = (pos, "aarch64")
                found[key] = {
                    "file_offset": pos,
                    "vaddr": vaddr_base + (pos - start),
                    "kind": "aarch64-svc",
                    "imm": imm,
                    "source": rng["source"],
                }
        else:
            pos = start
            while True:
                pos = data.find(SVC_A64_0_BYTES, pos, end)
                if pos < 0:
                    break
                vaddr = vaddr_base + (pos - start)
                if vaddr % 4 == 0:
                    key = (pos, "aarch64")
                    found.setdefault(key, {
                        "file_offset": pos,
                        "vaddr": vaddr,
                        "kind": "aarch64-svc",
                        "imm": 0,
                        "source": rng["source"],
                    })
                pos += 1
    return sorted(found.values(), key=lambda x: (x["file_offset"], x["vaddr"], x["kind"]))


def _scan_arm32(data: bytes, ranges: list[dict], all_svc: bool) -> list[dict]:
    """扫描 ARM32 的 ARM 状态 SVC 与 Thumb 状态 SVC。

    说明：没有按 ARM/Thumb 交织信息区分时，同一条字节流可能同时命中两种模式，
    所以 ARM32 结果仅作参考；真正注入 hook 只使用 AArch64 站点。
    """
    found: dict[tuple[int, str], dict] = {}
    for rng in ranges:
        start, end, vaddr_base = rng["start"], rng["end"], rng["vaddr"]

        # ARM 状态：4 字节指令。
        first = start + ((-(vaddr_base - start)) % 4)
        for pos in range(first, end - 3, 4):
            word = _u32(data, pos)
            if all_svc:
                if (word & SVC_ARM_ALL_MASK) != SVC_ARM_ALL_VALUE:
                    continue
                imm = word & 0x00FFFFFF
            else:
                if (word & SVC_ARM_MASK) != SVC_ARM_0_VALUE:
                    continue
                imm = 0
            vaddr = vaddr_base + (pos - start)
            key = (pos, "arm")
            found[key] = {
                "file_offset": pos,
                "vaddr": vaddr,
                "kind": "arm-svc",
                "imm": imm,
                "source": rng["source"],
            }

        # Thumb 状态：2 字节指令（SVC 是 16 位 Thumb 指令）。
        first = start + ((-(vaddr_base - start)) % 2)
        for pos in range(first, end - 1, 2):
            half = _u16(data, pos)
            if all_svc:
                if (half & SVC_THUMB_MASK) != SVC_THUMB_ALL_VALUE:
                    continue
                imm = half & 0x00FF
            else:
                if half != SVC_THUMB_ALL_VALUE:
                    continue
                imm = 0
            vaddr = vaddr_base + (pos - start)
            key = (pos, "thumb")
            found.setdefault(key, {
                "file_offset": pos,
                "vaddr": vaddr,
                "kind": "thumb-svc",
                "imm": imm,
                "source": rng["source"],
            })
    return sorted(found.values(), key=lambda x: (x["file_offset"], x["vaddr"], x["kind"]))


def scan_elf_bytes(data: bytes, all_svc: bool = False) -> dict:
    """解析一个 ELF 并返回扫描结果。

    返回字典字段：
      ok, arch, machine, machine_name, e_type, sites, reason
    """
    result: dict = {
        "ok": False,
        "arch": "",
        "machine": None,
        "machine_name": "",
        "e_type": None,
        "sites": [],
        "reason": "",
    }
    if len(data) < 16 or data[:4] != ELF_MAGIC:
        result["reason"] = "不是 ELF（魔术字不匹配）"
        return result
    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (ELFCLASS32, ELFCLASS64):
        result["reason"] = f"未知 ELF 位宽 class={ei_class}"
        return result
    if ei_data != ELFDATA2LSB:
        result["reason"] = "大端 ELF 未支持"
        return result
    is64 = ei_class == ELFCLASS64
    try:
        e_type = _u16(data, 16)
        e_machine = _u16(data, 18)
    except struct.error:
        result["reason"] = "ELF 基础字段读取失败"
        return result
    result["e_type"] = e_type
    result["machine"] = e_machine
    result["machine_name"] = MACHINE_NAMES.get(e_machine, f"EM_{e_machine}")
    if is64 and e_machine == ELF_MACHINE_AARCH64:
        result["arch"] = "aarch64"
    elif (not is64) and e_machine == ELF_MACHINE_ARM:
        result["arch"] = "arm"
    else:
        result["reason"] = f"不支持的机器/位宽：{result['machine_name']} (class={ei_class})"
        return result

    ranges, err = _elf_ranges(data, is64, e_type)
    if not ranges:
        result["reason"] = err or "没有可执行区域"
        return result

    if result["arch"] == "aarch64":
        sites = _scan_aarch64(data, ranges, all_svc)
    else:
        sites = _scan_arm32(data, ranges, all_svc)
    result["ok"] = True
    result["sites"] = sites
    return result


# ============================= 扫描器主体 =============================
class ApkScanner:
    """递归扫描 APK/压缩容器的扫描器。"""

    def __init__(self, all_svc: bool, max_depth: int, max_entry_bytes: int, scan_unityfs: bool = True):
        self.all_svc = all_svc
        self.max_depth = max_depth
        self.max_entry_bytes = max_entry_bytes
        self.scan_unityfs = scan_unityfs

        self.modules: list[dict] = []
        self.unsupported_elfs: list[dict] = []
        self.warnings: list[str] = []
        self.stats: Counter = Counter()
        self.containers: list[str] = []
        self.package = ""
        self.apk_sha256 = ""
        self.apk_size = 0
        self.root_path = ""
        self._seen_package_manifests: set[int] = set()

    # ---------- 对外入口 ----------
    def scan_input(self, path: str) -> None:
        self.root_path = os.path.abspath(path)
        ext = os.path.splitext(path)[1].lower()
        self.apk_size = os.path.getsize(path)
        self.apk_sha256 = self._sha256_file(path)
        with open(path, "rb") as f:
            head = f.read(HEAD_BYTES)
        kind = _kind_of(head)
        # ZIP/APK 根用路径打开，避免把整个 APK 读进内存。
        if kind == "zip":
            if ext in (".apk", ".apks", ".xapk", ".aab", ".zip", ".jar"):
                self._scan_zip_path(path, [os.path.basename(path)], 0)
            else:
                self._scan_zip_path(path, [os.path.basename(path)], 0)
        elif kind == "elf":
            with open(path, "rb") as f:
                self._handle_elf(f.read(), [os.path.basename(path)], path)
        elif kind == "unknown":
            self.warnings.append(f"无法识别根文件格式，已跳过：{path}")
        else:
            with open(path, "rb") as f:
                data = f.read()
            self._handle_bytes(data, [os.path.basename(path)], 0, root=True)

    @staticmethod
    def _sha256_file(path: str) -> str:
        h = hashlib.sha256()
        try:
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(4 * 1024 * 1024), b""):
                    h.update(chunk)
        except OSError:
            return ""
        return h.hexdigest()

    # ---------- 通用分发 ----------
    def _handle_bytes(self, data: bytes, chain: list[str], depth: int, root: bool = False) -> None:
        kind = _kind_of(data[:HEAD_BYTES])
        if kind == "elf":
            self._handle_elf(data, chain, "!/".join(chain))
            return
        if kind == "zip":
            if depth > self.max_depth:
                self.warnings.append(f"嵌套 ZIP 超过最大深度 {self.max_depth}，已跳过：{'!/'.join(chain)}")
                return
            try:
                with zipfile.ZipFile(io.BytesIO(data)) as zf:
                    self._scan_zip_entries(zf, chain, depth)
            except Exception as exc:
                self.warnings.append(f"ZIP 解析失败：{'!/'.join(chain)}：{exc}")
            return
        if kind in ("gzip", "xz", "bzip2", "zstd", "lz4", "lzma"):
            if depth > self.max_depth:
                self.warnings.append(f"嵌套压缩超过最大深度 {self.max_depth}，已跳过：{'!/'.join(chain)}")
                return
            self._handle_compressed(kind, data, chain, depth)
            return
        if kind == "tar":
            if depth > self.max_depth:
                self.warnings.append(f"嵌套 TAR 超过最大深度 {self.max_depth}，已跳过：{'!/'.join(chain)}")
                return
            self._scan_tar_bytes(data, chain, depth)
            return
        if kind == "unityfs":
            self._scan_unityfs(data, chain, depth)
            return
        if kind == "7z":
            if depth > self.max_depth:
                self.warnings.append(f"嵌套 7Z 超过最大深度 {self.max_depth}，已跳过：{'!/'.join(chain)}")
                return
            self._scan_7z(data, chain, depth)
            return
        # 其它格式：不扫描；如果扩展名是 .lzma，尝试 raw LZMA。
        if chain and chain[-1].lower().endswith(".lzma"):
            self._handle_compressed("lzma", data, chain, depth)

    # ---------- ZIP / APK ----------
    def _scan_zip_path(self, path: str, chain: list[str], depth: int) -> None:
        self.stats["containers"] += 1
        self.containers.append("!/".join(chain))
        try:
            with zipfile.ZipFile(path) as zf:
                self._scan_zip_entries(zf, chain, depth)
        except Exception as exc:
            self.warnings.append(f"ZIP 解析失败：{path}：{exc}")

    def _scan_zip_entries(self, zf: zipfile.ZipFile, chain: list[str], depth: int) -> None:
        for info in zf.infolist():
            if info.is_dir():
                continue
            name = info.filename
            sub_chain = chain + [name]
            if info.flag_bits & 0x1:
                self.stats["encrypted_entries"] += 1
                self.warnings.append(f"加密条目无法解密：{'!/'.join(sub_chain)}")
                continue
            if info.file_size > self.max_entry_bytes:
                self.stats["skipped_large_entries"] += 1
                self.warnings.append(
                    f"条目超过上限 {self.max_entry_bytes} 字节，已跳过：{'!/'.join(sub_chain)}"
                )
                continue
            # 根 APK 的 AndroidManifest.xml 不依赖魔数，单独读全量解析包名。
            if name == "AndroidManifest.xml" and not self.package:
                try:
                    with zf.open(info) as f:
                        manifest = f.read(16 * 1024 * 1024)
                    pkg = extract_package_from_manifest(manifest)
                    if pkg:
                        self.package = pkg
                except Exception as exc:
                    self.warnings.append(f"读取 AndroidManifest.xml 失败：{exc}")
                continue
            try:
                with zf.open(info) as f:
                    head = f.read(min(HEAD_BYTES, info.file_size))
                    kind = _kind_of(head)
                    if kind == "unknown":
                        continue
                    data = head + f.read()
            except Exception as exc:
                self.stats["unreadable_entries"] += 1
                self.warnings.append(f"读取条目失败：{'!/'.join(sub_chain)}：{exc}")
                continue
            if kind == "elf":
                self._handle_elf(data, sub_chain, "!/".join(sub_chain))
            elif kind == "zip":
                if depth + 1 > self.max_depth:
                    self.warnings.append(f"嵌套 ZIP 超过最大深度，已跳过：{'!/'.join(sub_chain)}")
                    continue
                self.stats["containers"] += 1
                self.containers.append("!/".join(sub_chain))
                try:
                    with zipfile.ZipFile(io.BytesIO(data)) as inner:
                        self._scan_zip_entries(inner, sub_chain, depth + 1)
                except Exception as exc:
                    self.warnings.append(f"ZIP 解析失败：{'!/'.join(sub_chain)}：{exc}")
            elif kind in ("gzip", "xz", "bzip2", "zstd", "lz4"):
                if depth + 1 > self.max_depth:
                    self.warnings.append(f"嵌套压缩超过最大深度，已跳过：{'!/'.join(sub_chain)}")
                    continue
                self._handle_compressed(kind, data, sub_chain, depth + 1)
            elif kind == "tar":
                if depth + 1 > self.max_depth:
                    self.warnings.append(f"嵌套 TAR 超过最大深度，已跳过：{'!/'.join(sub_chain)}")
                    continue
                self._scan_tar_bytes(data, sub_chain, depth + 1)
            elif kind == "unityfs":
                self._scan_unityfs(data, sub_chain, depth + 1)
            elif kind == "7z":
                if depth + 1 > self.max_depth:
                    self.warnings.append(f"嵌套 7Z 超过最大深度，已跳过：{'!/'.join(sub_chain)}")
                    continue
                self._scan_7z(data, sub_chain, depth + 1)

    # ---------- 压缩流 ----------
    def _handle_compressed(self, kind: str, data: bytes, chain: list[str], depth: int) -> None:
        self.stats["containers"] += 1
        inner: bytes | None = None
        try:
            if kind == "gzip":
                inner = gzip.decompress(data)
            elif kind == "xz":
                inner = lzma.decompress(data)
            elif kind == "bzip2":
                inner = bz2.decompress(data)
            elif kind == "lzma":
                inner = lzma.decompress(data)
            elif kind == "zstd":
                if _zstandard is None:
                    self.warnings.append("缺少 zstandard 库，跳过 ZSTD 压缩数据")
                    return
                dctx = _zstandard.ZstdDecompressor()
                reader = dctx.stream_reader(io.BytesIO(data))
                inner = reader.read(self.max_entry_bytes + 1)
                reader.close()
                if len(inner) > self.max_entry_bytes:
                    self.warnings.append("ZSTD 解压结果超过大小上限，已跳过")
                    return
            elif kind == "lz4":
                if _lz4_frame is None:
                    self.warnings.append("缺少 lz4 库，跳过 LZ4 帧压缩数据")
                    return
                inner = _lz4_frame.decompress(data)
            else:
                return
        except Exception as exc:
            self.warnings.append(f"{kind} 解压失败：{'!/'.join(chain)}：{exc}")
            return
        if len(inner) > self.max_entry_bytes:
            self.warnings.append(f"{kind} 解压结果超过大小上限，已跳过：{'!/'.join(chain)}")
            return
        inner_chain = chain + [f"({kind})"]
        inner_kind = _kind_of(inner[:HEAD_BYTES])
        if inner_kind == "elf":
            self._handle_elf(inner, inner_chain, "!/".join(inner_chain))
        else:
            self._handle_bytes(inner, inner_chain, depth + 1)

    # ---------- TAR ----------
    def _scan_tar_bytes(self, data: bytes, chain: list[str], depth: int) -> None:
        self.stats["containers"] += 1
        self.containers.append("!/".join(chain))
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    sub_chain = chain + [member.name]
                    if member.size > self.max_entry_bytes:
                        self.warnings.append(f"TAR 条目超过大小上限，已跳过：{'!/'.join(sub_chain)}")
                        continue
                    try:
                        f = tf.extractfile(member)
                        if f is None:
                            continue
                        raw = f.read()
                    except Exception as exc:
                        self.warnings.append(f"TAR 条目读取失败：{'!/'.join(sub_chain)}：{exc}")
                        continue
                    sub_kind = _kind_of(raw[:HEAD_BYTES])
                    if sub_kind == "elf":
                        self._handle_elf(raw, sub_chain, "!/".join(sub_chain))
                    elif sub_kind in ("zip", "gzip", "xz", "bzip2", "zstd", "lz4", "tar", "unityfs", "7z"):
                        self._handle_bytes(raw, sub_chain, depth + 1)
        except Exception as exc:
            self.warnings.append(f"TAR 解析失败：{'!/'.join(chain)}：{exc}")

    # ---------- 7Z ----------
    def _scan_7z(self, data: bytes, chain: list[str], depth: int) -> None:
        self.stats["containers"] += 1
        self.containers.append("!/".join(chain))
        if _py7zr is None:
            self.warnings.append("缺少 py7zr 库，跳过 7Z 压缩数据")
            return
        try:
            with _py7zr.SevenZipFile(io.BytesIO(data), mode="r") as zf:
                names = zf.getnames()
                for name in names:
                    sub_chain = chain + [name]
                    try:
                        extracted = zf.read({name})
                        if not extracted:
                            continue
                        raw = next(iter(extracted.values()))
                    except Exception as exc:
                        self.warnings.append(f"7Z 条目读取失败：{'!/'.join(sub_chain)}：{exc}")
                        continue
                    if len(raw) > self.max_entry_bytes:
                        self.warnings.append(f"7Z 解压结果超过大小上限，已跳过：{'!/'.join(sub_chain)}")
                        continue
                    sub_kind = _kind_of(raw[:HEAD_BYTES])
                    if sub_kind == "elf":
                        self._handle_elf(raw, sub_chain, "!/".join(sub_chain))
                    elif sub_kind in ("zip", "gzip", "xz", "bzip2", "zstd", "lz4", "tar", "unityfs", "7z"):
                        self._handle_bytes(raw, sub_chain, depth + 1)
        except Exception as exc:
            self.warnings.append(f"7Z 解析失败：{'!/'.join(chain)}：{exc}")

    # ---------- UnityFS ----------
    def _scan_unityfs(self, data: bytes, chain: list[str], depth: int) -> None:
        """解析 UnityFS 资产包，只检查包内每个节点的头部是否为 ELF/压缩包。

        UnityFS 的包体数据按块压缩（常见 LZ4/LZ4HC/LZMA）。此处按块流式解压，
        第一遍只取每个节点开头用于判断格式；若发现候选节点，再解压一遍取完整节点。
        这样即使 200MB+ 的 datapack.unity3d 也不会一次性展开到内存。
        """
        if not self.scan_unityfs:
            self.warnings.append(f"已按参数跳过 UnityFS：{'!/'.join(chain)}")
            return
        label = "!/".join(chain)
        try:
            bundle = _parse_unityfs_header(data)
        except Exception as exc:
            self.warnings.append(f"UnityFS 解析失败：{label}：{exc}")
            return
        self.stats["containers"] += 1
        self.stats["unityfs_containers"] += 1
        self.containers.append(label)
        nodes = bundle["nodes"]
        if not nodes:
            return
        reader = _UnityFSReader(data, bundle)
        # 第一遍：读取所有节点头部（按偏移排序，尽量复用块缓存）。
        order = sorted(range(len(nodes)), key=lambda i: (nodes[i]["offset"], nodes[i]["size"]))
        candidates: list[tuple[int, str]] = []
        try:
            for idx in order:
                node = nodes[idx]
                if node["size"] <= 0:
                    continue
                self.stats["unityfs_nodes"] += 1
                head = reader.read(node["offset"], min(HEAD_BYTES, node["size"]))
                kind = _kind_of(head)
                if kind != "unknown":
                    candidates.append((idx, kind))
        except Exception as exc:
            self.warnings.append(f"UnityFS 读取节点失败：{label}：{exc}")
            return
        if candidates:
            self.stats["unityfs_elf_candidates"] += len(candidates)
        for idx, kind in candidates:
            node = nodes[idx]
            sub_chain = chain + [f"[UnityFS]{node['path']}"]
            if node["size"] > self.max_entry_bytes:
                self.warnings.append(f"UnityFS 节点超过大小上限，已跳过：{'!/'.join(sub_chain)}")
                continue
            try:
                raw = reader.read(node["offset"], node["size"])
            except Exception as exc:
                self.warnings.append(f"UnityFS 节点解压失败：{'!/'.join(sub_chain)}：{exc}")
                continue
            if kind == "elf":
                self._handle_elf(raw, sub_chain, "!/".join(sub_chain))
            else:
                self._handle_bytes(raw, sub_chain, depth + 1)

    # ---------- 单个 ELF ----------
    def _handle_elf(self, data: bytes, chain: list[str], display_path: str) -> None:
        self.stats["elf_total"] += 1
        result = scan_elf_bytes(data, self.all_svc)
        module = {
            "path": display_path,
            "chain": chain,
            "module_name": _module_name_from_chain(chain),
            "size": len(data),
            "arch": result["arch"] or "unsupported",
            "machine": result["machine_name"],
            "svc_count": len(result["sites"]),
            "svc": result["sites"],
        }
        if not result["ok"]:
            self.stats["elf_unsupported"] += 1
            self.unsupported_elfs.append({
                "path": display_path,
                "size": len(data),
                "machine": result["machine_name"],
                "reason": result["reason"] or "未知原因",
            })
            return
        if result["arch"] == "aarch64":
            self.stats["elf_aarch64"] += 1
        elif result["arch"] == "arm":
            self.stats["elf_arm"] += 1
        self.modules.append(module)
        self.stats["elf_with_svc"] += 1 if result["sites"] else 0
        self.stats["svc_total"] += len(result["sites"])

    # ---------- 结果输出 ----------
    def arm64_target_sites(self) -> list[dict]:
        """返回按模块路径、文件偏移排序的 AArch64 svc 站点（供生成 C 表）。"""
        out: list[dict] = []
        for mod in sorted(self.modules, key=lambda m: m["path"]):
            if mod["arch"] != "aarch64":
                continue
            for site in mod["svc"]:
                if site["kind"] != "aarch64-svc" or site.get("imm", 0) != 0:
                    continue
                out.append({
                    "module": mod.get("module_name") or _module_name_from_chain(mod["chain"]),
                    "path": mod["path"],
                    "vaddr": site["vaddr"],
                    "file_offset": site["file_offset"],
                })
        return out

    def build_report(self) -> dict:
        modules = sorted(self.modules, key=lambda m: m["path"])
        return {
            "format": SCAN_FORMAT_VERSION,
            "vendor": "svcscan.py",
            "tool_version": TOOL_VERSION,
            "generated_at": _utc_now(),
            "input": self.root_path,
            "input_size": self.apk_size,
            "input_sha256": self.apk_sha256,
            "package": self.package,
            "options": {
                "all_svc": self.all_svc,
                "max_depth": self.max_depth,
                "max_entry_bytes": self.max_entry_bytes,
                "scan_unityfs": self.scan_unityfs,
            },
            "stats": dict(self.stats),
            "containers": self.containers,
            "modules": modules,
            "unsupported_elfs": self.unsupported_elfs,
            "warnings": self.warnings,
        }

    def build_text(self) -> str:
        lines: list[str] = []
        lines.append("============================== svc 扫描报告 ==============================")
        lines.append(f"扫描器版本: {TOOL_VERSION}")
        lines.append(f"输入文件: {self.root_path}")
        lines.append(f"文件大小: {self.apk_size} 字节")
        lines.append(f"文件 SHA256: {self.apk_sha256}")
        lines.append(f"解析包名: {self.package or '(未解析到)'}")
        lines.append(f"扫描时间: {_utc_now()}")
        lines.append("")
        stats = self.stats
        lines.append("统计:")
        lines.append(f"  ELF 文件总数: {stats.get('elf_total', 0)}")
        lines.append(f"  ├─ arm64-v8a: {stats.get('elf_aarch64', 0)}")
        lines.append(f"  ├─ arm32 (arm/thumb): {stats.get('elf_arm', 0)}")
        lines.append(f"  └─ 不支持/跳过: {stats.get('elf_unsupported', 0)}")
        lines.append(f"  含 svc 的 ELF: {stats.get('elf_with_svc', 0)}")
        lines.append(f"  svc 站点总数: {stats.get('svc_total', 0)}")
        lines.append(f"  压缩容器数: {stats.get('containers', 0)}")
        if stats.get("unityfs_containers", 0):
            lines.append(
                f"  UnityFS 资产包: {stats.get('unityfs_containers', 0)} 个，"
                f"节点: {stats.get('unityfs_nodes', 0)} 个，"
                f"可疑节点: {stats.get('unityfs_elf_candidates', 0)} 个"
            )
        lines.append("")
        lines.append("含 svc 的模块（仅 AArch64 用于实际 hook；ARM32 仅供参考）:")
        any_svc = False
        for mod in sorted(self.modules, key=lambda m: m["path"]):
            if mod["svc_count"] == 0:
                continue
            any_svc = True
            lines.append(f"  [{mod['arch']}] {mod['path']}")
            lines.append(f"      大小={mod['size']} svc={mod['svc_count']}")
            for site in mod["svc"]:
                if site["kind"] == "aarch64-svc":
                    lines.append(
                        f"      vaddr={_hex(site['vaddr'])} file_off={_hex(site['file_offset'])} "
                        f"kind={site['kind']} imm={site['imm']}"
                    )
                else:
                    lines.append(
                        f"      vaddr={_hex(site['vaddr'])} file_off={_hex(site['file_offset'])} "
                        f"kind={site['kind']} imm={site['imm']}"
                    )
        if not any_svc:
            lines.append("  (未发现 svc 指令)")
        lines.append("")
        no_svc = [m for m in self.modules if m["svc_count"] == 0]
        if no_svc:
            lines.append(f"扫描到但未含 svc 的 ELF（{len(no_svc)} 个）:")
            for mod in sorted(no_svc, key=lambda m: m["path"]):
                lines.append(f"  [{mod['arch']}] {mod['path']} ({mod['size']} 字节)")
            lines.append("")
        if self.unsupported_elfs:
            lines.append(f"不支持/跳过的 ELF（{len(self.unsupported_elfs)} 个）:")
            for item in self.unsupported_elfs:
                lines.append(f"  {item['path']} [{item['machine']}] 原因: {item['reason']}")
            lines.append("")
        if self.warnings:
            lines.append(f"警告（{len(self.warnings)} 条）:")
            for w in self.warnings:
                lines.append(f"  - {w}")
        lines.append("=========================================================================")
        return "\n".join(lines) + "\n"


# ============================= UnityFS 解析辅助 =============================
def _parse_unityfs_header(data: bytes) -> dict:
    """解析 UnityFS 头、块表与节点表。返回 {version, flags, blocks, nodes, data_start...}。"""
    if not data.startswith(MAGIC_UNITYFS):
        raise ValueError("不是 UnityFS")
    pos = 8
    version = _u32be(data, pos)
    pos += 4
    if version < UNITYFS_MIN_VERSION:
        raise ValueError(f"UnityFS 版本过旧：{version}")
    for _ in range(2):
        end = data.index(b"\x00", pos)
        pos = end + 1
    pos += 8 + 4 + 4 + 4  # size(8) + compressedBlocksInfoSize(4) + uncompressedBlocksInfoSize(4) + flags(4)
    if pos > len(data):
        raise ValueError("UnityFS 头越界")
    # 回退 4 个字节取出 flags（上面的 pos 已经加过 flags）。
    flags = _u32be(data, pos - 4)
    compressed_blocks_info_size = _u32be(data, pos - 12)
    uncompressed_blocks_info_size = _u32be(data, pos - 8)
    if version >= 7:
        pos = (pos + 15) // 16 * 16
    else:
        pos += 16  # 旧版本有 16 字节 hash
    blocks_info_pos = pos
    if flags & UNITYFS_BLOCKS_AT_END:
        # 包尾布局：数据块在头部之后，blocksInfo 在文件末尾。
        raise ValueError("暂不支持 blocksInfoAtTheEnd 布局")
    if blocks_info_pos + compressed_blocks_info_size > len(data):
        raise ValueError("blocksInfo 越界")
    blocks_info_comp = data[blocks_info_pos:blocks_info_pos + compressed_blocks_info_size]
    blocks_info = _decompress_unityfs_part(blocks_info_comp, flags & 0x3F, uncompressed_blocks_info_size)
    pos = blocks_info_pos + compressed_blocks_info_size
    if flags & UNITYFS_BLOCKINFO_PADDING:
        pos = (pos + 15) // 16 * 16
    data_start = pos

    # blocksInfo: 16 字节 hash + int32 blockCount + 每块 10 字节 + int32 nodeCount + 节点。
    q = 16
    block_count = _i32be(blocks_info, q)
    q += 4
    if block_count < 0 or block_count > 2_000_000:
        raise ValueError(f"异常块数量：{block_count}")
    blocks = []
    for _ in range(block_count):
        if q + 10 > len(blocks_info):
            raise ValueError("块表越界")
        u_size = _u32be(blocks_info, q)
        c_size = _u32be(blocks_info, q + 4)
        b_flags = struct.unpack_from(">H", blocks_info, q + 8)[0]
        q += 10
        blocks.append({"uncompressed_size": u_size, "compressed_size": c_size, "flags": b_flags})
    if q + 4 > len(blocks_info):
        raise ValueError("节点数量越界")
    node_count = _i32be(blocks_info, q)
    q += 4
    nodes = []
    for _ in range(node_count):
        if q + 20 > len(blocks_info):
            raise ValueError("节点表越界")
        off = _i64be(blocks_info, q)
        size = _i64be(blocks_info, q + 8)
        _nflags = _u32be(blocks_info, q + 16)
        q += 20
        end = blocks_info.find(b"\x00", q)
        if end < 0:
            raise ValueError("节点路径字符串未结束")
        path = blocks_info[q:end].decode("utf-8", "replace")
        q = end + 1
        nodes.append({"offset": off, "size": size, "path": path})
    # 块起始的未压缩偏移表
    bases = []
    base = 0
    block_file_offsets = []
    file_offset = data_start
    for block in blocks:
        bases.append(base)
        base += block["uncompressed_size"]
        block_file_offsets.append(file_offset)
        file_offset += block["compressed_size"]
    return {
        "version": version,
        "flags": flags,
        "blocks": blocks,
        "bases": bases,
        "block_file_offsets": block_file_offsets,
        "nodes": nodes,
        "data_start": data_start,
        "uncompressed_total": base,
    }


def _decompress_unityfs_part(comp: bytes, compression: int, uncompressed_size: int) -> bytes:
    if compression == UNITYFS_COMPRESSION_NONE:
        return comp
    if compression in (UNITYFS_COMPRESSION_LZ4, UNITYFS_COMPRESSION_LZ4HC):
        if _lz4_block is None:
            raise RuntimeError("缺少 lz4 库，无法解压 UnityFS")
        return _lz4_block.decompress(comp, uncompressed_size=uncompressed_size)
    if compression == UNITYFS_COMPRESSION_LZMA:
        return lzma.decompress(comp)
    raise RuntimeError(f"不支持的 UnityFS 压缩类型：{compression}")


class _UnityFSReader:
    """UnityFS 节点的按需随机读取器（带少量解压块缓存）。"""

    def __init__(self, data: bytes, bundle: dict, cache_blocks: int = 4):
        self.data = data
        self.bundle = bundle
        self.cache_blocks = max(1, cache_blocks)
        self._cache: dict[int, bytes] = {}
        self._order: list[int] = []

    def _block(self, idx: int) -> bytes:
        cached = self._cache.get(idx)
        if cached is not None:
            return cached
        block = self.bundle["blocks"][idx]
        file_off = self.bundle["block_file_offsets"][idx]
        end = file_off + block["compressed_size"]
        if end > len(self.data):
            raise ValueError(f"UnityFS 块 {idx} 越界")
        comp = self.data[file_off:end]
        raw = _decompress_unityfs_part(comp, block["flags"] & 0x3F, block["uncompressed_size"])
        self._cache[idx] = raw
        self._order.append(idx)
        while len(self._order) > self.cache_blocks:
            old = self._order.pop(0)
            self._cache.pop(old, None)
        return raw

    def read(self, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0 or offset + size > self.bundle["uncompressed_total"]:
            raise ValueError("UnityFS 节点范围越界")
        if size == 0:
            return b""
        blocks = self.bundle["blocks"]
        bases = self.bundle["bases"]
        idx = bisect.bisect_right(bases, offset) - 1
        if idx < 0:
            idx = 0
        out = bytearray()
        need = size
        while need > 0:
            if idx >= len(blocks):
                raise ValueError("UnityFS 节点读取越过块表")
            raw = self._block(idx)
            in_block = offset - bases[idx]
            if in_block < 0 or in_block > len(raw):
                raise ValueError("UnityFS 块内偏移异常")
            take = min(need, len(raw) - in_block)
            out += raw[in_block:in_block + take]
            offset += take
            need -= take
            idx += 1
        return bytes(out)


# ============================= 生成 C 文件与目标信息 =============================
def _c_escape(text: str) -> str:
    out = []
    for ch in text:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ord(ch) < 32 or ord(ch) > 126:
            out.append("\\x%02x" % (ord(ch) & 0xFF))
        else:
            out.append(ch)
    return "".join(out)


def _c_comment(text: str) -> str:
    return text.replace("*/", "* /").replace("\r", " ").replace("\n", " ")


def write_targets_c(scanner: ApkScanner, out_path: str) -> None:
    sites = scanner.arm64_target_sites()
    lines: list[str] = []
    lines.append("// 本文件由 svcscan.py 自动生成，请勿手动修改。")
    lines.append("// 生成时间：" + _utc_now())
    lines.append("// 源 APK：" + _c_comment(scanner.root_path))
    lines.append("// APK SHA256：" + scanner.apk_sha256)
    lines.append("#include \"svchook_targets.h\"")
    lines.append("")
    lines.append(f"const char g_svc_target_package[] = \"{_c_escape(scanner.package)}\";")
    lines.append(f"const char g_svc_target_apk_sha256[] = \"{_c_escape(scanner.apk_sha256)}\";")
    lines.append(f"const char g_svc_target_apk_name[] = \"{_c_escape(os.path.basename(scanner.root_path))}\";")
    lines.append("")
    lines.append("const svc_target_site_t g_svc_target_sites[] = {")
    if sites:
        for site in sites:
            lines.append(
                f"    {{ \"{_c_escape(site['module'])}\", 0x{site['vaddr']:x}ULL, 0x{site['file_offset']:x}ULL }},"
                f" // {_c_comment(site['path'])}"
            )
    else:
        lines.append("    { NULL, 0ULL, 0ULL }, // 未扫描到可 hook 的 AArch64 svc #0 站点")
    lines.append("};")
    lines.append(f"const size_t g_svc_target_site_count = {len(sites)};")
    lines.append("")
    parent = os.path.dirname(os.path.abspath(out_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines))


def write_target_info(scanner: ApkScanner, out_path: str, lib_name: str = "libsvchook.so") -> None:
    sites = scanner.arm64_target_sites()
    module_names = []
    seen = set()
    for site in sites:
        if site["module"] not in seen:
            seen.add(site["module"])
            module_names.append(site["module"])
    rows = [
        ("PACKAGE", scanner.package),
        ("APK", scanner.root_path),
        ("APK_SHA256", scanner.apk_sha256),
        ("APK_SIZE", str(scanner.apk_size)),
        ("LIB_NAME", lib_name),
        ("SVC_SITES", str(len(sites))),
        ("SVC_MODULES", str(len(module_names))),
        ("SVC_MODULE_LIST", ",".join(module_names)),
        ("GENERATED_AT", _utc_now()),
    ]
    parent = os.path.dirname(os.path.abspath(out_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(out_path, "w", encoding="utf-8", newline="\r\n") as f:
        for key, value in rows:
            f.write(f"{key}={value}\n")


def write_text_report(scanner: ApkScanner, out_path: str) -> None:
    text = scanner.build_text()
    parent = os.path.dirname(os.path.abspath(out_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(out_path, "w", encoding="utf-8", newline="\r\n") as f:
        f.write(text)


def write_json_report(scanner: ApkScanner, out_path: str) -> None:
    parent = os.path.dirname(os.path.abspath(out_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(scanner.build_report(), f, ensure_ascii=False, indent=2)


# ============================= 命令行入口 =============================
def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="递归扫描 APK/压缩包内所有 ELF 的 svc 指令，并生成 SvcHook 目标表。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("input", help="要扫描的 APK（或其它压缩文件/ELF 文件）")
    parser.add_argument("--all-svc", action="store_true", help="扫描所有 svc 立即数（默认只扫描 svc #0）")
    parser.add_argument("--max-depth", type=int, default=DEFAULT_MAX_DEPTH, help="嵌套压缩容器最大层数")
    parser.add_argument("--max-entry-mb", type=int, default=DEFAULT_MAX_ENTRY_MB, help="单个嵌套条目最大读取大小（MB）")
    parser.add_argument("--no-unityfs", action="store_true", help="不解析 UnityFS 资产包")
    parser.add_argument("--c-out", help="生成的 hook/svc_targets_generated.c 路径")
    parser.add_argument("--info-out", help="生成的 hook/target_info.txt 路径")
    parser.add_argument("--json", dest="json_out", help="详细 JSON 报告输出路径")
    parser.add_argument("--text", dest="text_out", help="文本报告输出路径")
    parser.add_argument("--quiet", action="store_true", help="只输出最终摘要，不打印完整文本报告")
    return parser


def _print_summary(scanner: ApkScanner, args: argparse.Namespace) -> None:
    sites = scanner.arm64_target_sites()
    stats = scanner.stats
    print("")
    print(f"========== svc 扫描完成（svcscan {TOOL_VERSION}）==========")
    print(f"输入: {scanner.root_path}")
    print(f"包名: {scanner.package or '(未解析到包名)'}")
    print(f"ELF: {stats.get('elf_total', 0)} 个（arm64 {stats.get('elf_aarch64', 0)}，arm32 {stats.get('elf_arm', 0)}，"
          f"不支持 {stats.get('elf_unsupported', 0)}）")
    print(f"含 svc 的 ELF: {stats.get('elf_with_svc', 0)} 个，svc 站点: {stats.get('svc_total', 0)} 个")
    print(f"可用于 AArch64 hook 的 svc #0 站点: {len(sites)} 个")
    print(f"压缩容器: {stats.get('containers', 0)} 个，警告: {len(scanner.warnings)} 条")
    if args.c_out:
        print(f"已生成 C 目标表: {args.c_out}")
    if args.info_out:
        print(f"已生成目标信息: {args.info_out}")
    if args.json_out:
        print(f"已生成 JSON 报告: {args.json_out}")
    if args.text_out:
        print(f"已生成文本报告: {args.text_out}")
    if scanner.warnings:
        print(f"（警告共 {len(scanner.warnings)} 条，详见报告或加 --text 查看）")
    print("==================================")


def main(argv: list[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)
    if not os.path.isfile(args.input):
        print(f"错误：找不到输入文件：{args.input}", file=sys.stderr)
        return 2
    if args.max_depth < 0 or args.max_entry_mb <= 0:
        print("错误：参数不合法（max-depth 需 >=0，max-entry-mb 需 >0）", file=sys.stderr)
        return 2

    start = time.time()
    scanner = ApkScanner(
        all_svc=args.all_svc,
        max_depth=args.max_depth,
        max_entry_bytes=args.max_entry_mb * 1024 * 1024,
        scan_unityfs=not args.no_unityfs,
    )
    try:
        scanner.scan_input(args.input)
    except Exception as exc:
        print(f"扫描失败：{exc}", file=sys.stderr)
        return 1

    try:
        if args.json_out:
            write_json_report(scanner, args.json_out)
        if args.text_out:
            write_text_report(scanner, args.text_out)
        if args.c_out:
            write_targets_c(scanner, args.c_out)
        if args.info_out:
            write_target_info(scanner, args.info_out)
    except Exception as exc:
        print(f"写入输出文件失败：{exc}", file=sys.stderr)
        return 1

    if args.text_out and not args.quiet and not (args.json_out or args.c_out or args.info_out):
        print(scanner.build_text())
    elif not args.text_out and not (args.json_out or args.c_out or args.info_out):
        print(scanner.build_text())
    elif args.text_out and not args.quiet and (args.json_out or args.c_out or args.info_out):
        # 批处理调用时不要把完整报告刷屏，只打印摘要。
        pass

    _print_summary(scanner, args)
    print(f"耗时: {time.time() - start:.2f} 秒")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
