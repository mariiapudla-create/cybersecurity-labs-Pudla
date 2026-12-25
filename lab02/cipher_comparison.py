
import re
from collections import Counter
from typing import Tuple

# Український та латинський алфавіти для коректної роботи з двомовними текстами
UA_LOWER = "абвгґдеєжзиіїйклмнопрстуфхцчшщьюя"
UA_UPPER = UA_LOWER.upper()
EN_LOWER = "abcdefghijklmnopqrstuvwxyz"
EN_UPPER = EN_LOWER.upper()


def generate_personal_keys(full_name: str, birth_date: str) -> Tuple[int, str]:
    """
    Генерує ключі шифрування на основі персональних даних:
    - зсув для шифру Цезаря = сума цифр дати народження (10.06.2004 -> 1+0+0+6+2+0+0+4 = 13);
    - ключове слово для шифру Віженера = прізвище користувача (Пудла).
    """
    digits = [int(ch) for ch in birth_date if ch.isdigit()]
    caesar_shift = sum(digits) if digits else 7
    surname = full_name.strip().split()[0]
    vigenere_key = re.sub(r"[^а-яА-ЯіїєґІЇЄҐa-zA-Z]", "", surname)
    return caesar_shift, vigenere_key


def _shift_char(ch: str, shift: int) -> str:
    """Зсуває один символ у межах українського або латинського алфавіту."""
    for alphabet in (UA_LOWER, UA_UPPER, EN_LOWER, EN_UPPER):
        if ch in alphabet:
            idx = (alphabet.index(ch) + shift) % len(alphabet)
            return alphabet[idx]
    return ch


def caesar_encrypt(text: str, shift: int) -> str:
    """Шифрує текст методом Цезаря із заданим числовим зсувом."""
    return "".join(_shift_char(ch, shift) for ch in text)


def caesar_decrypt(ciphertext: str, shift: int) -> str:
    """Розшифровує текст, зашифрований методом Цезаря."""
    return caesar_encrypt(ciphertext, -shift)


def _vigenere_transform(text: str, key: str, decrypt: bool = False) -> str:
    """Виконує поліалфавітне шифрування або розшифрування методом Віженера."""
    clean_key = [ch.lower() for ch in key if ch.lower() in UA_LOWER or ch.lower() in EN_LOWER]
    if not clean_key:
        raise ValueError("Ключ Віженера повинен містити літери алфавіту.")

    result = []
    key_idx = 0
    for ch in text:
        if ch in UA_LOWER or ch in UA_UPPER or ch in EN_LOWER or ch in EN_UPPER:
            k_ch = clean_key[key_idx % len(clean_key)]
            if ch in UA_LOWER or ch in UA_UPPER:
                shift = UA_LOWER.index(k_ch) if k_ch in UA_LOWER else EN_LOWER.index(k_ch)
            else:
                shift = EN_LOWER.index(k_ch) if k_ch in EN_LOWER else UA_LOWER.index(k_ch)

            if decrypt:
                shift = -shift
            result.append(_shift_char(ch, shift))
            key_idx += 1
        else:
            result.append(ch)
    return "".join(result)


def vigenere_encrypt(text: str, key: str) -> str:
    """Шифрує текст шифром Віженера за допомогою ключового слова."""
    return _vigenere_transform(text, key, decrypt=False)


def vigenere_decrypt(ciphertext: str, key: str) -> str:
    """Розшифровує текст шифру Віженера."""
    return _vigenere_transform(ciphertext, key, decrypt=True)


def index_of_coincidence(text: str) -> float:
    """Обчислює індекс збігів (IoC) для оцінки статистичної рівномірності шифротексту."""
    letters = [ch.lower() for ch in text if ch.isalpha()]
    n = len(letters)
    if n <= 1:
        return 0.0
    counts = Counter(letters)
    numerator = sum(freq * (freq - 1) for freq in counts.values())
    return round(numerator / (n * (n - 1)), 4)


def brute_force_caesar(ciphertext: str, alphabet_len: int = 33) -> None:
    """Демонструє атаку повного перебору (Brute Force) для злому шифру Цезаря."""
    print("\n--- Атака повного перебору (Brute Force) на шифр Цезаря ---")
    for shift in range(1, alphabet_len):
        candidate = caesar_decrypt(ciphertext, shift)
        print(f"Зсув {shift:2d}: {candidate}")


def compare_ciphers(plaintext: str, caesar_enc: str, vigenere_enc: str, shift: int, key: str) -> None:
    """Виводить порівняльний аналіз криптографічної стійкості двох алгоритмів."""
    ioc_plain = index_of_coincidence(plaintext)
    ioc_caesar = index_of_coincidence(caesar_enc)
    ioc_vigenere = index_of_coincidence(vigenere_enc)

    print("\n" + "=" * 78)
    print("ПОРІВНЯЛЬНИЙ АНАЛІЗ АЛГОРИТМІВ ШИФРУВАННЯ")
    print("=" * 78)
    print(f"{'Критерій':<32} | {'Шифр Цезаря':<20} | {'Шифр Віженера':<20}")
    print("-" * 78)
    print(f"{'Тип шифру':<32} | {'Моноалфавітний':<20} | {'Поліалфавітний':<20}")
    print(f"{'Персональний ключ':<32} | {'Зсув = ' + str(shift):<20} | {'Ключ = ' + key:<20}")
    print(f"{'Довжина тексту (симв.)':<32} | {len(caesar_enc):<20} | {len(vigenere_enc):<20}")
    print(f"{'Унікальних літер у шифротексті':<32} | {len(set(c.lower() for c in caesar_enc if c.isalpha())):<20} | {len(set(c.lower() for c in vigenere_enc if c.isalpha())):<20}")
    print(f"{'Індекс збігів (IoC, ориг.=' + str(ioc_plain) + ')':<32} | {ioc_caesar:<20} | {ioc_vigenere:<20}")
    print(f"{'Стійкість до Brute Force':<32} | {'Низька (32 варіанти)':<20} | {'Висока (33^L варіантів)':<20}")
    print("=" * 78)


def main() -> None:
    full_name = "Пудла Марія Сергіївна"
    birth_date = "10.06.2004"

    shift, key = generate_personal_keys(full_name, birth_date)
    plaintext = "Захист інформації та криптографія забезпечують конфіденційність особистих даних."

    print("СИСТЕМА ЗАХИЩЕНОГО ЛИСТУВАННЯ (КЛАСИЧНІ ШИФРИ)")
    print(f"Користувач: {full_name} | Дата народження: {birth_date}")
    print(f"Згенеровані ключі -> Цезар (сума цифр дати): {shift} | Віженер (прізвище): '{key}'")
    print(f"\nОригінальний текст:\n  {plaintext}")

    caesar_enc = caesar_encrypt(plaintext, shift)
    caesar_dec = caesar_decrypt(caesar_enc, shift)
    print(f"\n[1] Шифр Цезаря (зсув = {shift}):")
    print(f"  Зашифровано:  {caesar_enc}")
    print(f"  Розшифровано: {caesar_dec}")

    vigenere_enc = vigenere_encrypt(plaintext, key)
    vigenere_dec = vigenere_decrypt(vigenere_enc, key)
    print(f"\n[2] Шифр Віженера (ключ = '{key}'):")
    print(f"  Зашифровано:  {vigenere_enc}")
    print(f"  Розшифровано: {vigenere_dec}")

    compare_ciphers(plaintext, caesar_enc, vigenere_enc, shift, key)

    sample = caesar_encrypt("Привіт, це таємне повідомлення від Марії!", shift)
    brute_force_caesar(sample, len(UA_LOWER))


if __name__ == "__main__":
    main()