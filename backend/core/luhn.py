import re

def verify_luhn(card_number_str: str) -> bool:
    """
    Validates a credit or debit card number using the ISO/IEC 7812 Luhn algorithm.
    Runs in O(N) pure math, zero dependencies, <0.01ms execution time.
    """
    digits_only = re.sub(r'\D', '', card_number_str)
    if len(digits_only) < 13 or len(digits_only) > 19:
        return False

    checksum = 0
    reverse_digits = [int(d) for d in digits_only[::-1]]
    
    for i, digit in enumerate(reverse_digits):
        if i % 2 == 1:
            doubled = digit * 2
            checksum += doubled - 9 if doubled > 9 else doubled
        else:
            checksum += digit

    return checksum % 10 == 0

def mask_card_12_digits(card_number_str: str) -> str:
    """
    Masks the first 12 digits of a 16-digit card number and preserves the last 4 digits.
    Example: 4111-2222-3333-4444 -> ************4444
    """
    digits = re.sub(r'\D', '', card_number_str)
    if len(digits) == 16:
        return "*" * 12 + digits[12:]
    return card_number_str

def validate_bd_nid(nid_str: str) -> bool:
    """
    Validates Bangladeshi National ID format:
    - 10 digits: Smart NID (starts with 1-9)
    - 13 digits: Legacy NID
    - 17 digits: Legacy NID prepended with 4-digit birth year (19XX or 20XX)
    """
    digits = re.sub(r'\D', '', nid_str)
    if len(digits) == 10:
        return digits[0] != '0'
    elif len(digits) == 13:
        return True
    elif len(digits) == 17:
        birth_year = int(digits[:4])
        return 1900 <= birth_year <= 2030
    return False

def validate_bd_phone(phone_str: str) -> bool:
    """
    Validates Bangladeshi mobile number (+8801 or 01 followed by 3-9 and 8 digits).
    Operators: 013/017 (Grameenphone), 014/019 (Banglalink), 015 (Teletalk), 016/018 (Robi/Airtel).
    """
    digits = re.sub(r'\D', '', phone_str)
    if digits.startswith("880"):
        digits = digits[2:]
    if len(digits) == 11 and digits.startswith("01"):
        operator_code = digits[2]
        return operator_code in ('3', '4', '5', '6', '7', '8', '9')
    return False


def verify_iban(iban_str: str) -> bool:
    """
    Validates an International Bank Account Number (IBAN) using ISO 7064 mod-97-10.
    """
    cleaned = re.sub(r"\s+", "", iban_str).upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", cleaned):
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    numeric_str = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    return int(numeric_str) % 97 == 1
