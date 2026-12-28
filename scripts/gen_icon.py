#!/usr/bin/env python3
"""生成堡坎安全软件图标（纯 Python 标准库，无第三方依赖）。

图形含义：盾形轮廓内嵌贵州山地「堡坎」石砌护墙，护墙之上是稳固的屋檐压顶。
"""
import math
import os
import struct
import zlib

SIZE = 512
OUT_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                       "apps", "baokan-desktop", "icons")


def shield(x, y):
    """归一化坐标下的盾形判断（x,y ∈ [0,1]）"""
    if not (0.10 <= x <= 0.90 and 0.06 <= y <= 0.94):
        return False
    if y <= 0.30:
        # 顶部略带弧度的平顶
        dy = (y - 0.06) / 0.24
        return abs(x - 0.5) <= 0.40 - 0.03 * (1 - dy)
    # 下半部收成盾尖
    t = (y - 0.30) / 0.64
    half_width = 0.40 * (1 - t ** 1.65)
    return abs(x - 0.5) <= half_width


def pixel(x, y):
    nx, ny = (x + 0.5) / SIZE, (y + 0.5) / SIZE
    if not shield(nx, ny):
        return (0, 0, 0, 0)
    # 外描边（深板岩）
    edge = not shield(nx + 0.014, ny) or not shield(nx - 0.014, ny) or \
           not shield(nx, ny + 0.014) or not shield(nx, ny - 0.014)
    if edge:
        return (36, 52, 71, 255)

    # 顶部压顶（暖金）
    if 0.14 <= ny <= 0.24 and abs(nx - 0.5) <= 0.34:
        if 0.215 <= ny <= 0.24:
            return (169, 108, 48, 255)
        return (224, 166, 84, 255)

    # 护墙石砖区
    if 0.27 <= ny <= 0.80 and abs(nx - 0.5) <= 0.33:
        row = int((ny - 0.27) / 0.075)
        local_y = ((ny - 0.27) % 0.075) / 0.075
        offset = 0.5 if row % 2 else 0.0
        col = ((nx - 0.17) + offset * 0.13) / 0.13
        local_x = col - math.floor(col)
        if local_y < 0.10 or local_x < 0.06:
            return (63, 75, 89, 255)  # 灰缝
        # 石块轻微明暗变化
        shade = ((int(math.floor(col)) * 7 + row * 13) % 5) - 2
        base = (203 + shade * 6, 176 + shade * 5, 140 + shade * 4)
        return (*base, 255)

    # 底部地基线
    if 0.80 <= ny <= 0.84 and abs(nx - 0.5) <= 0.20:
        return (198, 143, 70, 255)

    return (47, 62, 82, 255)


def png_chunk(tag, data):
    return (struct.pack(">I", len(data)) + tag + data +
            struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))


def make_png(size):
    raw = bytearray()
    for y in range(size):
        raw.append(0)
        for x in range(size):
            raw.extend(pixel(x * SIZE // size, y * SIZE // size))
    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", ihdr) +
            png_chunk(b"IDAT", zlib.compress(bytes(raw), 9)) + png_chunk(b"IEND", b""))


def make_ico(png256):
    # ICO 目录项可直接嵌入 PNG（Windows Vista+ 支持）
    header = struct.pack("<HHH", 0, 1, 1)
    entry = struct.pack("<BBBBHHII", 0, 0, 0, 0, 1, 32, len(png256), 22)
    return header + entry + png256


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    png512 = make_png(512)
    png256 = make_png(256)
    png32 = make_png(32)
    with open(os.path.join(OUT_DIR, "icon.png"), "wb") as f:
        f.write(png512)
    with open(os.path.join(OUT_DIR, "icon.ico"), "wb") as f:
        f.write(make_ico(png256))
    # Tauri 打包在部分平台会查找 32x32 图标
    with open(os.path.join(OUT_DIR, "32x32.png"), "wb") as f:
        f.write(png32)
    print("图标已生成:", OUT_DIR)


if __name__ == "__main__":
    main()
