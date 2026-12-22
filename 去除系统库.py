#!/usr/bin/env python3
"""
删除 txt 日志文件中包含 'so=libc.so' 或 'so=linker64' 的行。
用法: python filter_log.py input.txt output.txt
"""

import sys


def filter_lines(src_path: str, dst_path: str) -> None:
    # 需要过滤掉的关键字
    keywords = ("so=libc.so", "so=linker64", "so=libclang_rt")

    kept = 0
    removed = 0

    with open(src_path, "r", encoding="utf-8", errors="ignore") as fin, \
         open(dst_path, "w", encoding="utf-8") as fout:
        for line in fin:
            if any(k in line for k in keywords):
                removed += 1
                continue
            fout.write(line)
            kept += 1

    print(f"完成：保留 {kept} 行，删除 {removed} 行")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("用法: python filter_log.py <输入文件> <输出文件>")
        sys.exit(1)
    filter_lines(sys.argv[1], sys.argv[2])