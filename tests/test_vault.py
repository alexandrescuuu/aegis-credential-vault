import pytest
from src.analyzer import audit_password, calculate_shannon_entropy, generate_secure_password
from src.vault import PasswordVault, VaultError


def test_vault_lifecycle(tmp_path):
    vault_file = tmp_path / "test_vault.enc"
    vault = PasswordVault(str(vault_file))
    vault.initialize("SuperSecretMaster123!")
    vault.add_entry("GitHub", "alexandrescuuu", "ghp_secretToken99")

    reloaded = PasswordVault(str(vault_file))
    reloaded.unlock("SuperSecretMaster123!")
    entry = reloaded.get_entry("github")
    assert entry is not None
    assert entry["password"] == "ghp_secretToken99"

    bad_vault = PasswordVault(str(vault_file))
    with pytest.raises(VaultError):
        bad_vault.unlock("WrongPassword")


def test_entropy_and_generator():
    weak = calculate_shannon_entropy("123456")
    strong = calculate_shannon_entropy(generate_secure_password(24))
    assert weak < 25
    assert strong > 140

    audit = audit_password("password123", check_breaches=False)
    assert "WEAK" in audit.strength_label or "CRITICAL" in audit.strength_label