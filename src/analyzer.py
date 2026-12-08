import hashlib
import math
import secrets
import string
import urllib.request
from dataclasses import dataclass


@dataclass
class PasswordAudit:
    length: int
    entropy_bits: float
    strength_label: str
    breach_count: int | None
    warnings: list[str]


def calculate_shannon_entropy(password: str) -> float:
    """Calculates password entropy in bits based on character pool size."""
    if not password:
        return 0.0

    pool_size = 0
    if any(c in string.ascii_lowercase for c in password):
        pool_size += 26
    if any(c in string.ascii_uppercase for c in password):
        pool_size += 26
    if any(c in string.digits for c in password):
        pool_size += 10
    if any(c in string.punctuation for c in password):
        pool_size += 32

    if pool_size == 0:
        pool_size = 256

    return round(len(password) * math.log2(pool_size), 2)


def check_hibp_k_anonymity(password: str, timeout: float = 3.0) -> int | None:
    """
    Checks Have I Been Pwned API using k-anonymity.
    Only the first 5 chars of the SHA-1 hash leave the machine.
    """
    sha1_hash = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1_hash[:5], sha1_hash[5:]
    url = f"https://pwnedpasswords.com{prefix}"

    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Aegis-Credential-Vault"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8")
            for line in body.splitlines():
                h_suffix, count = line.split(":")
                if h_suffix == suffix:
                    return int(count)
            return 0
    except Exception:
        return None


def audit_password(password: str, check_breaches: bool = True) -> PasswordAudit:
    """Performs a complete cryptographic and leak audit on a password."""
    entropy = calculate_shannon_entropy(password)
    warnings = []

    if len(password) < 12:
        warnings.append("Password is shorter than 12 characters.")
    if len(set(password)) < len(password) * 0.6:
        warnings.append("High character repetition detected.")

    if entropy < 40:
        label = "CRITICAL (Crackable in seconds)"
    elif entropy < 60:
        label = "WEAK"
    elif entropy < 80:
        label = "MODERATE"
    else:
        label = "STRONG"

    breach_count = check_hibp_k_anonymity(password) if check_breaches else None
    if breach_count and breach_count > 0:
        label = "COMPROMISED"
        warnings.append(f"Found in {breach_count:,} known data breaches!")

    return PasswordAudit(
        length=len(password),
        entropy_bits=entropy,
        strength_label=label,
        breach_count=breach_count,
        warnings=warnings,
    )


def generate_secure_password(length: int = 20, use_symbols: bool = True) -> str:
    """Generates a CSPRNG password guaranteeing all selected character classes."""
    if length < 8:
        raise ValueError("Password length must be at least 8 characters.")

    alphabet = string.ascii_lowercase + string.ascii_uppercase + string.digits
    guaranteed = [
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.digits),
    ]

    if use_symbols:
        alphabet += "!@#$%^&*()-_=+[]{}|;:,.<>?"
        guaranteed.append(secrets.choice("!@#$%^&*()-_=+[]{}|;:,.<>?"))

    remaining = [secrets.choice(alphabet) for _ in range(length - len(guaranteed))]
    chars = guaranteed + remaining
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)