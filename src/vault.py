from datetime import datetime, timezone
from pathlib import Path
from cryptography.exceptions import InvalidTag
from src.crypto import decrypt_vault, encrypt_vault


class VaultError(Exception):
    pass


class PasswordVault:
    def __init__(self, vault_path: str = "vault.enc"):
        self.path = Path(vault_path)
        self._entries: dict[str, dict] = {}
        self._master_password: str | None = None

    def initialize(self, master_password: str) -> None:
        if self.path.exists():
            raise VaultError("Vault already exists on disk.")
        self._master_password = master_password
        self._entries = {}
        self.save()

    def unlock(self, master_password: str) -> None:
        if not self.path.exists():
            raise VaultError("Vault file not found. Initialize it first.")
        try:
            raw = self.path.read_text(encoding="utf-8")
            data = decrypt_vault(raw, master_password)
            self._entries = data.get("entries", {})
            self._master_password = master_password
        except InvalidTag as exc:
            raise VaultError("Invalid master password or tampered vault file.") from exc

    def save(self) -> None:
        if not self._master_password:
            raise VaultError("Vault is locked.")
        payload = {
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "entries": self._entries,
        }
        encrypted = encrypt_vault(payload, self._master_password)
        self.path.write_text(encrypted, encoding="utf-8")

    def add_entry(self, service: str, username: str, password: str, notes: str = "") -> None:
        self._entries[service.lower()] = {
            "service": service,
            "username": username,
            "password": password,
            "notes": notes,
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }
        self.save()

    def get_entry(self, service: str) -> dict | None:
        return self._entries.get(service.lower())

    def delete_entry(self, service: str) -> bool:
        if service.lower() in self._entries:
            del self._entries[service.lower()]
            self.save()
            return True
        return False

    def list_services(self) -> list[dict]:
        return list(self._entries.values())