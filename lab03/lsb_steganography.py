#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Лабораторна робота № 3: Невидимі дані у власних файлах (LSB-стеганографія)
Виконала: Пудла Марія Сергіївна (група 6.04.122.010.23.1)
Залежності: pip install pillow
"""

import os
from PIL import Image

END_MARKER = "<END>"


def text_to_bits(text: str) -> str:
    """Перетворює UTF-8 текст у рядок бітів."""
    data = text.encode("utf-8")
    return "".join(f"{byte:08b}" for byte in data)


def bits_to_text(bits: str) -> str:
    """Перетворює рядок бітів назад у UTF-8 текст."""
    byte_array = bytearray()
    for i in range(0, len(bits) - len(bits) % 8, 8):
        byte_array.append(int(bits[i:i + 8], 2))
    return byte_array.decode("utf-8", errors="ignore")


def hide_message(image_path: str, message: str, output_path: str) -> None:
    """Приховує текст у молодших бітах (LSB) RGB-пікселів зображення."""
    img = Image.open(image_path).convert("RGB")
    pixels = list(img.getdata())

    payload = message + END_MARKER
    bits = text_to_bits(payload)

    if len(bits) > len(pixels) * 3:
        raise ValueError("Повідомлення занадто велике для цього зображення.")

    new_pixels = []
    bit_idx = 0

    for r, g, b in pixels:
        channels = [r, g, b]
        for c in range(3):
            if bit_idx < len(bits):
                # Очищуємо молодший біт (& 0xFE) і записуємо біт повідомлення
                channels[c] = (channels[c] & ~1) | int(bits[bit_idx])
                bit_idx += 1
        new_pixels.append(tuple(channels))

    stego_img = Image.new("RGB", img.size)
    stego_img.putdata(new_pixels)
    stego_img.save(output_path, format="PNG")


def extract_message(stego_path: str) -> str:
    """Витягує прихований текст із молодших бітів (LSB) зображення."""
    img = Image.open(stego_path).convert("RGB")
    pixels = list(img.getdata())

    bits = []
    for r, g, b in pixels:
        bits.append(str(r & 1))
        bits.append(str(g & 1))
        bits.append(str(b & 1))

    full_text = bits_to_text("".join(bits))
    end_pos = full_text.find(END_MARKER)
    return full_text[:end_pos] if end_pos != -1 else ""


def analyze_changes(orig_path: str, stego_path: str) -> None:
    """Порівнює оригінал та стегоконтейнер за кількістю змінених пікселів і каналів."""
    orig = Image.open(orig_path).convert("RGB")
    stego = Image.open(stego_path).convert("RGB")

    p1 = list(orig.getdata())
    p2 = list(stego.getdata())

    changed_pixels = 0
    changed_rgb = [0, 0, 0]

    for c1, c2 in zip(p1, p2):
        if c1 != c2:
            changed_pixels += 1
        for i in range(3):
            if c1[i] != c2[i]:
                changed_rgb[i] += 1

    total_pixels = len(p1)
    pct = (changed_pixels / total_pixels) * 100

    print("\n--- Аналіз змін зображення ---")
    print(f"Розмір оригіналу:       {os.path.getsize(orig_path)} байт")
    print(f"Розмір стегоконтейнера: {os.path.getsize(stego_path)} байт")
    print(f"Усього пікселів:        {total_pixels}")
    print(f"Змінено пікселів:       {changed_pixels} ({pct:.4f}%)")
    print(f"Змінено по каналах RGB: R={changed_rgb[0]}, G={changed_rgb[1]}, B={changed_rgb[2]}")


def create_demo_image(path: str, size=(400, 300)) -> None:
    """Створює тестове зображення, якщо файл не знайдено."""
    img = Image.new("RGB", size)
    pixels = []
    for y in range(size[1]):
        for x in range(size[0]):
            pixels.append((x % 256, y % 256, (x + y) % 256))
    img.putdata(pixels)
    img.save(path, format="PNG")


def main() -> None:
    orig_path = "original.png"
    stego_path = "stego_output.png"
    secret_message = "Пудла Марія Сергіївна, 10.06.2004"

    if not os.path.exists(orig_path):
        create_demo_image(orig_path)

    print(f"Секретне повідомлення: {secret_message}")
    print(f"Довжина у бітах (з маркером): {len(text_to_bits(secret_message + END_MARKER))} біт")

    hide_message(orig_path, secret_message, stego_path)
    print(f"Повідомлення приховано у файл: {stego_path}")

    extracted = extract_message(stego_path)
    print(f"Витягнуте повідомлення: {extracted}")
    print(f"Цілісність даних: {'OK (збігається)' if extracted == secret_message else 'ПОМИЛКА'}")

    analyze_changes(orig_path, stego_path)


if __name__ == "__main__":
    main()