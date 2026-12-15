import re
import math
from typing import Dict, List

COMMON_PASSWORDS = {
    "123456", "12345678", "123456789", "qwerty", "password", "admin",
    "letmein", "welcome", "monkey", "dragon", "iloveyou", "sunshine",
    "princess", "football", "qwerty123", "111111", "000000", "ukraine"
}


def transliterate_ua_to_lat(text: str) -> str:
    """Транслітерує український текст латиницею за стандартом КМУ."""
    mapping = {
        "а": "a", "б": "b", "в": "v", "г": "h", "ґ": "g", "д": "d",
        "е": "e", "є": "ye", "ж": "zh", "з": "z", "и": "y", "і": "i",
        "ї": "yi", "й": "y", "к": "k", "л": "l", "м": "m", "н": "n",
        "о": "o", "п": "p", "р": "r", "с": "s", "т": "t", "у": "u",
        "ф": "f", "х": "kh", "ц": "ts", "ч": "ch", "ш": "sh", "щ": "shch",
        "ь": "", "ю": "yu", "я": "ya"
    }
    return "".join(mapping.get(ch, ch) for ch in text.lower())


def extract_personal_tokens(full_name: str, birth_date: str) -> List[str]:
    """Виділяє ключові токени з ПІБ (кирилиця, транслітерація, скорочення) та дати народження."""
    tokens = set()

    parts = [p.strip() for p in re.split(r"\s+", full_name.strip()) if p.strip()]
    for part in parts:
        low = part.lower()
        trans = transliterate_ua_to_lat(low)
        if len(low) >= 3:
            tokens.add(low)
        if len(trans) >= 3:
            tokens.add(trans)
            if trans.endswith("iia"):
                tokens.add(trans[:-2] + "a")
            if len(trans) >= 4:
                tokens.add(trans[:4])

    digits = re.findall(r"\d+", birth_date)
    if len(digits) == 3:
        day, month, year = digits[0].zfill(2), digits[1].zfill(2), digits[2]
        tokens.update({
            year,
            year[-2:],
            day + month,
            month + day,
            day + month + year,
            day + month + year[-2:],
            f"{day}.{month}.{year}",
            f"{day}_{month}_{year}"
        })

    return sorted(tokens, key=len, reverse=True)


def calculate_entropy(password: str) -> float:
    """Розраховує інформаційну ентропію пароля у бітах."""
    if not password:
        return 0.0
    charset_size = 0
    if re.search(r"[a-zа-яіїєґ]", password):
        charset_size += 26
    if re.search(r"[A-ZА-ЯІЇЄҐ]", password):
        charset_size += 26
    if re.search(r"\d", password):
        charset_size += 10
    if re.search(r"[^a-zA-Zа-яА-ЯіїєґІЇЄҐ0-9]", password):
        charset_size += 32
    return round(len(password) * math.log2(max(charset_size, 1)), 1)


def analyze_password(password: str, full_name: str, birth_date: str) -> Dict:
    """Оцінює складність пароля за 10-бальною шкалою (довжина, алфавіт, словники, персональні дані)."""
    score = 0
    findings: List[str] = []
    recommendations: List[str] = []
    pwd_lower = password.lower()

    # 1. Оцінка довжини (до 3 балів)
    length = len(password)
    if length >= 14:
        score += 3
        findings.append(f"Довжина пароля ({length} симв.) — відмінна.")
    elif length >= 10:
        score += 2
        findings.append(f"Довжина пароля ({length} симв.) — достатня, але бажано від 14 символів.")
        recommendations.append("Збільште довжину пароля до 14–16 символів для захисту від перебору.")
    elif length >= 8:
        score += 1
        findings.append(f"Довжина пароля ({length} симв.) — мінімально допустима.")
        recommendations.append("Додайте щонайменше 4–6 символів (поточна довжина замала).")
    else:
        findings.append(f"КРИТИЧНО: пароль занадто короткий ({length} симв.).")
        recommendations.append("Використовуйте пароль довжиною не менше 12–14 символів.")

    # 2. Різноманітність класів символів (до 4 балів)
    has_lower = bool(re.search(r"[a-zа-яіїєґ]", password))
    has_upper = bool(re.search(r"[A-ZА-ЯІЇЄҐ]", password))
    has_digit = bool(re.search(r"\d", password))
    has_special = bool(re.search(r"[^a-zA-Zа-яА-ЯіїєґІЇЄҐ0-9]", password))

    score += sum([has_lower, has_upper, has_digit, has_special])

    if not has_upper:
        recommendations.append("Додайте великі літери (A-Z).")
    if not has_lower:
        recommendations.append("Додайте малі літери (a-z).")
    if not has_digit:
        recommendations.append("Додайте цифри (0-9), не пов'язані з датами.")
    if not has_special:
        recommendations.append("Додайте спеціальні символи (!, @, #, $, %, &, *).")

    # 3. Перевірка на словникові слова та клавіатурні шаблони (+1 бал)
    if pwd_lower in COMMON_PASSWORDS or any(w in pwd_lower for w in ("qwerty", "1234", "admin", "pass")):
        findings.append("ВИЯВЛЕНО словникове слово або типову клавіатурну послідовність!")
        recommendations.append("Приберіть словникові слова та шаблони типу '1234' або 'qwerty'.")
    else:
        score += 1

    # 4. Перевірка на наявність персональних даних (+2 бали)
    personal_tokens = extract_personal_tokens(full_name, birth_date)
    matched_tokens = [tok for tok in personal_tokens if tok in pwd_lower]

    if matched_tokens:
        findings.append(f"УРАЗЛИВІСТЬ: у паролі використано персональні дані: {', '.join(matched_tokens)}.")
        recommendations.append("Категорично уникайте імені, прізвища та дати народження у паролі.")
    else:
        score += 2
        findings.append("Персональних даних (ПІБ або дати народження) у паролі не виявлено.")

    if matched_tokens and length < 12:
        score = max(1, score - 1)

    score = max(1, min(10, score))

    if score <= 3:
        level = "ДУЖЕ СЛАБКИЙ"
    elif score <= 5:
        level = "СЛАБКИЙ"
    elif score <= 7:
        level = "СЕРЕДНІЙ"
    elif score <= 9:
        level = "НАДІЙНИЙ"
    else:
        level = "ДУЖЕ НАДІЙНИЙ"

    return {
        "password": password,
        "score": score,
        "level": level,
        "entropy_bits": calculate_entropy(password),
        "matched_personal": matched_tokens,
        "findings": findings,
        "recommendations": recommendations if recommendations else ["Пароль відповідає сучасним вимогам безпеки."]
    }


def print_report(result: Dict) -> None:
    """Виводить форматований звіт перевірки пароля у консоль."""
    print("=" * 72)
    print(f"Пароль: {result['password']}")
    print(f"Оцінка: {result['score']}/10 ({result['level']}) | Ентропія: {result['entropy_bits']} біт")
    print("Результати аналізу:")
    for item in result["findings"]:
        print(f"  - {item}")
    print("Рекомендації:")
    for rec in result["recommendations"]:
        print(f"  * {rec}")


def main() -> None:
    """Запускає тестування програми на персональних даних та інтерактивну перевірку."""
    full_name = "Пудла Марія Сергіївна"
    birth_date = "10.06.2004"

    print("АНАЛІЗАТОР БЕЗПЕКИ ПАРОЛІВ З УРАХУВАННЯМ ПЕРСОНАЛЬНИХ ДАНИХ")
    print(f"Користувач: {full_name} | Дата народження: {birth_date}\n")

    test_passwords = [
        "mariia2004",
        "Pudla1006",
        "Mariia_10.06.2004",
        "PudlaM2004!",
        "10062004maria",
        "K9#mV2$pL8@qR4!x"
    ]

    for pwd in test_passwords:
        print_report(analyze_password(pwd, full_name, birth_date))

    print("=" * 72)
    user_pwd = input("Введіть власний пароль для перевірки (або натисніть Enter для виходу): ").strip()
    if user_pwd:
        print_report(analyze_password(user_pwd, full_name, birth_date))


if __name__ == "__main__":
    main()