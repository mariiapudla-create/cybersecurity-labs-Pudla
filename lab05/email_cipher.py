#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Лабораторна робота № 5: Захищена електронна пошта
Дисципліна: «Захист інформації»
Виконала: Пудла Марія Сергіївна (група 6.04.122.010.23.1)
"""

import base64
import hashlib


def generate_key(full_name: str, birth_year: str, email: str) -> bytes:
    """Генерує 256-бітний ключ шифрування (SHA-256) з персональних даних."""
    seed = f"{full_name}{birth_year}{email}".encode("utf-8")
    return hashlib.sha256(seed).digest()


def _keystream_byte(key: bytes, index: int) -> int:
    """Повертає байт потокового ключа для позиції index."""
    block_idx = (index // 32).to_bytes(4, "big")
    block_key = hashlib.sha256(key + block_idx).digest()
    return block_key[index % 32]


def encrypt_message(plaintext: str, key: bytes) -> str:
    """Симетрично шифрує текст листа та кодує результат у Base64."""
    raw = plaintext.encode("utf-8")
    encrypted = bytes(b ^ _keystream_byte(key, i) for i, b in enumerate(raw))
    return base64.b64encode(encrypted).decode("ascii")


def decrypt_message(encrypted_b64: str, key: bytes) -> str:
    """Декодує Base64-шифротекст та розшифровує повідомлення."""
    raw = base64.b64decode(encrypted_b64.encode("ascii"))
    decrypted = bytes(b ^ _keystream_byte(key, i) for i, b in enumerate(raw))
    return decrypted.decode("utf-8", errors="replace")


def main() -> None:
    full_name = "Пудла Марія Сергіївна"
    birth_year = "2004"
    email = "mariia.pudla@hneu.net"
    message = "Зустрічаємося завтра о 15:00 для здачі ЛР5. Група 6.04.122.010.23.1."

    key = generate_key(full_name, birth_year, email)
    print("=== ГЕНЕРАЦІЯ КЛЮЧА ===")
    print(f"Електронна адреса: {email}")
    print(f"Ключ (SHA-256 hex): {key.hex()}")

    ciphertext = encrypt_message(message, key)
    print("\n=== ШИФРУВАННЯ ПОВІДОМЛЕННЯ ===")
    print(f"Вихідний текст:    {message}")
    print(f"Зашифровані дані:  {ciphertext}")

    decrypted = decrypt_message(ciphertext, key)
    print("\n=== РОЗШИФРУВАННЯ У ОТРИМУВАЧА ===")
    print(f"Розшифрований текст: {decrypted}")
    print(f"Цілісність даних:    {'ПІДТВЕРДЖЕНО' if decrypted == message else 'ПОМИЛКА'}")

    # Перевірка розшифрування чужим ключем
    wrong_key = generate_key("Інший Користувач", "2000", "other@example.com")
    wrong_res = decrypt_message(ciphertext, wrong_key)
    print(f"Спроба чужим ключем: {wrong_res[:24]!r}... (дані нечитабельні)")


if __name__ == "__main__":
    main()