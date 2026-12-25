import hashlib

MOD = 1000007
FACTOR = 7


def generate_keys(surname: str, birthdate: str, secret_word: str) -> tuple[int, int, str]:
    """Генерує пару ключів (приватний та публічний) на основі персональних даних."""
    seed = f"{surname}{birthdate}{secret_word}".encode("utf-8")
    priv_hash_hex = hashlib.sha256(seed).hexdigest()
    private_key = int(priv_hash_hex, 16) % MOD or 1
    public_key = (private_key * FACTOR) % MOD
    return private_key, public_key, priv_hash_hex


def compute_sha256(content: str) -> str:
    """Обчислює SHA-256 хеш вмісту документа."""
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def sign_document(content: str, private_key: int) -> tuple[str, int]:
    """Створює цифровий підпис: SHA-256 хеш документа XOR приватний ключ."""
    doc_hash_hex = compute_sha256(content)
    signature = int(doc_hash_hex, 16) ^ private_key
    return doc_hash_hex, signature


def verify_signature(content: str, signature: int, public_key: int) -> bool:
    """Перевіряє підпис за допомогою публічного ключа та порівнює хеші."""
    inv_factor = pow(FACTOR, -1, MOD)
    recovered_priv = (public_key * inv_factor) % MOD
    decrypted_hash_int = signature ^ recovered_priv
    current_hash_int = int(compute_sha256(content), 16)
    return decrypted_hash_int == current_hash_int


def save_artifacts(private_key: int, public_key: int, signature: int) -> None:
    """Зберігає ключі та підпис у окремі файли."""
    with open("private_key.txt", "w", encoding="utf-8") as f:
        f.write(str(private_key))
    with open("public_key.txt", "w", encoding="utf-8") as f:
        f.write(str(public_key))
    with open("document.sig", "w", encoding="utf-8") as f:
        f.write(hex(signature))


def main() -> None:
    surname = "Пудла"
    birthdate = "10062004"
    secret_word = "khneu_cyber_2026"

    private_key, public_key, priv_hash = generate_keys(surname, birthdate, secret_word)
    print("=== ГЕНЕРАЦІЯ ПАРИ КЛЮЧІВ ===")
    print(f"SHA-256 (вхідний рядок): {priv_hash}")
    print(f"Приватний ключ:          {private_key}")
    print(f"Публічний ключ:          {public_key}")

    document_text = (
        "Резюме: Пудла Марія Сергіївна, 10.06.2004, "
        "група 6.04.122.010.23.1, ХНЕУ ім. С. Кузнеця."
    )
    doc_hash, signature = sign_document(document_text, private_key)
    save_artifacts(private_key, public_key, signature)

    print("\n=== ПІДПИСАННЯ ДОКУМЕНТА ===")
    print(f"SHA-256 документа:       {doc_hash}")
    print(f"Цифровий підпис (hex):   {hex(signature)[:32]}...")

    print("\n=== ПЕРЕВІРКА ПІДПИСУ ===")
    # 1. Оригінальний документ
    is_valid = verify_signature(document_text, signature, public_key)
    print("1. Оригінальний документ:", "Підпис ДІЙСНИЙ" if is_valid else "Підпис ПІДРОБЛЕНИЙ")

    # 2. Модифікований документ
    tampered_text = (
        "Резюме: Пудла Марія Сергіївна, 10.06.2004, "
        "група 6.04.122.010.23.1, ОЦІНКА 100!"
    )
    is_tampered_valid = verify_signature(tampered_text, signature, public_key)
    print("2. Модифікований документ:", "Підпис ДІЙСНИЙ" if is_tampered_valid else "Підпис ПІДРОБЛЕНИЙ")

    # 3. Підроблений підпис (змінено 1 біт)
    is_forged_valid = verify_signature(document_text, signature + 1, public_key)
    print("3. Підроблений підпис:", "Підпис ДІЙСНИЙ" if is_forged_valid else "Підпис ПІДРОБЛЕНИЙ")


if __name__ == "__main__":
    main()