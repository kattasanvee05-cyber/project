from __future__ import annotations

import secrets
import string


UPPERCASE_CHARS = string.ascii_uppercase
LOWERCASE_CHARS = string.ascii_lowercase
DIGIT_CHARS = string.digits
SPECIAL_CHARS = "!@#$%^&*()_+-=[]{}?"


def generate_password(
    *,
    length: int = 16,
    use_upper: bool = True,
    use_lower: bool = True,
    use_digits: bool = True,
    use_special: bool = True,
) -> str:
    if (
        not isinstance(length, int)
        or isinstance(length, bool)
        or not 8 <= length <= 64
    ):
        raise ValueError("Password length must be between 8 and 64 characters.")

    selected = [
        chars
        for enabled, chars in (
            (use_upper, UPPERCASE_CHARS),
            (use_lower, LOWERCASE_CHARS),
            (use_digits, DIGIT_CHARS),
            (use_special, SPECIAL_CHARS),
        )
        if enabled
    ]
    if not selected:
        raise ValueError("Select at least one character type.")
    if length < len(selected):
        raise ValueError(
            "Password length is too short for the selected character types."
        )

    characters = [secrets.choice(charset) for charset in selected]
    all_characters = "".join(selected)
    characters.extend(
        secrets.choice(all_characters) for _ in range(length - len(characters))
    )
    secrets.SystemRandom().shuffle(characters)
    return "".join(characters)
