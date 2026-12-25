import os
from PIL import Image

MARKER_END = "###END###"


def vigenere_encrypt(text: str, key: str) -> str:
    """Шифрує текст (ASCII/Unicode) за допомогою модифікованого шифру Віженера (байтового/символьного зсуву)."""
    key_bytes = key.encode("utf-8")
    data_bytes = text.encode("utf-8")
    encrypted = bytes((b + key_bytes[i % len(key_bytes)]) % 256 for i, b in enumerate(data_bytes))
    return encrypted.hex()


def vigenere_decrypt(hex_cipher: str, key: str) -> str:
    """Розшифровує шістнадцятковий шифротекст алгоритмом Віженера."""
    key_bytes = key.encode("utf-8")
    data_bytes = bytes.fromhex(hex_cipher)
    decrypted = bytes((b - key_bytes[i % len(key_bytes)]) % 256 for i, b in enumerate(data_bytes))
    return decrypted.decode("utf-8", errors="replace")


def text_to_bits(text: str) -> str:
    """Перетворює рядок у послідовність бітів (UTF-8)."""
    data = text.encode("utf-8")
    return "".join(f"{byte:08b}" for byte in data)


def bits_to_text(bits: str) -> str:
    """Перетворює послідовність бітів назад у рядок (UTF-8)."""
    chars = []
    for i in range(0, len(bits) - 7, 8):
        byte = int(bits[i:i + 8], 2)
        chars.append(byte)
    return bytes(chars).decode("utf-8", errors="ignore")


def hide_message_lsb(image_path: str, output_path: str, secret_text: str) -> None:
    """Приховує текст у молодших бітах (LSB) RGB-пікселів зображення."""
    img = Image.open(image_path).convert("RGB")
    pixels = list(img.getdata())

    payload = secret_text + MARKER_END
    bits = text_to_bits(payload)
    if len(bits) > len(pixels) * 3:
        raise ValueError("Зображення замале для приховування цього повідомлення!")

    new_pixels = []
    bit_idx = 0
    for r, g, b in pixels:
        channels = [r, g, b]
        for c in range(3):
            if bit_idx < len(bits):
                channels[c] = (channels[c] & ~1) | int(bits[bit_idx])
                bit_idx += 1
        new_pixels.append(tuple(channels))

    out_img = Image.new("RGB", img.size)
    out_img.putdata(new_pixels)
    out_img.save(output_path, "PNG")


def extract_message_lsb(stego_path: str) -> str:
    """Витягує прихований текст із молодших бітів (LSB) зображення."""
    img = Image.open(stego_path).convert("RGB")
    pixels = list(img.getdata())

    bits = []
    for r, g, b in pixels:
        bits.append(str(r & 1))
        bits.append(str(g & 1))
        bits.append(str(b & 1))

    full_text = bits_to_text("".join(bits))
    if MARKER_END in full_text:
        return full_text.split(MARKER_END)[0]
    return ""


def create_demo_cover(path: str = "cover.png", size: tuple[int, int] = (200, 120)) -> None:
    """Створює тестове зображення-контейнер, якщо власного фото немає."""
    img = Image.new("RGB", size, color=(45, 85, 130))
    img.save(path, "PNG")


def main() -> None:
    # Персональні дані та ключі
    personal_key = "PUDLA_10062004"
    wrong_key = "WRONG_KEY_0000"
    resume_file = "resume.txt"
    encrypted_file = "resume_encrypted.txt"
    cover_image = "cover.png"
    stego_image = "photo_with_data.png"
    restored_file = "resume_restored.txt"

    # 0. Підготовка тестового файлу резюме та зображення
    original_text = (
        "Резюме\n"
        "ПІБ: Пудла Марія Сергіївна\n"
        "Група: 6.04.122.010.23.1 (122 Комп'ютерні науки)\n"
        "Дата народження: 10.06.2004\n"
        "Email: mariia.pudla@hneu.net\n"
    )
    with open(resume_file, "w", encoding="utf-8") as f:
        f.write(original_text)
    if not os.path.exists(cover_image):
        create_demo_cover(cover_image)

    print("=== ЛР № 7: СИСТЕМА «ПОДВІЙНИЙ ЗАХИСТ» ===")

    # Етап 1: Шифрування Віженера
    cipher_hex = vigenere_encrypt(original_text, personal_key)
    with open(encrypted_file, "w", encoding="utf-8") as f:
        f.write(cipher_hex)
    print(f"\n[Етап 1] Файл '{resume_file}' зашифровано -> '{encrypted_file}'")
    print(f"Ключ: {personal_key}")
    print(f"Фрагмент шифротексту (hex): {cipher_hex[:60]}...")

    # Етап 2: Приховування у зображення (LSB-стеганографія)
    hide_message_lsb(cover_image, stego_image, cipher_hex)
    print(f"\n[Етап 2] Шифротекст приховано у '{cover_image}' -> '{stego_image}'")
    print(f"Розмір оригіналу: {os.path.getsize(cover_image)} байт | Стегоконтейнера: {os.path.getsize(stego_image)} байт")

    # Відновлення (правильний ключ)
    extracted_cipher = extract_message_lsb(stego_image)
    restored_text = vigenere_decrypt(extracted_cipher, personal_key)
    with open(restored_file, "w", encoding="utf-8") as f:
        f.write(restored_text)
    print("\n[Відновлення — правильний ключ]")
    print("Збіг з оригіналом:", restored_text == original_text)
    print(f"Відновлено у '{restored_file}' ({len(restored_text)} символів).")

    # Тест на стійкість (неправильний ключ)
    failed_text = vigenere_decrypt(extracted_cipher, wrong_key)
    print("\n[Тест атаки — неправильний ключ]")
    print("Збіг з оригіналом:", failed_text == original_text)
    print(f"Отриманий результат (нечитабельний): {repr(failed_text[:50])}")


if __name__ == "__main__":
    main()