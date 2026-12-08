import getpass
from rich.console import Console
from rich.table import Table
from src.analyzer import audit_password, generate_secure_password
from src.vault import PasswordVault, VaultError

console = Console()


def main():
    console.print("[bold cyan]Aegis Encrypted Credential Vault (Argon2id + AES-256-GCM)[/bold cyan]\n")
    vault = PasswordVault()

    try:
        if not vault.path.exists():
            console.print("[yellow]No vault found. Creating a new encrypted vault.[/yellow]")
            pw = getpass.getpass("Create Master Password: ")
            confirm = getpass.getpass("Confirm Master Password: ")
            if pw != confirm or len(pw) < 8:
                console.print("[red]Passwords do not match or are shorter than 8 characters.[/red]")
                return
            vault.initialize(pw)
            console.print("[green]Vault initialized successfully![/green]\n")
        else:
            pw = getpass.getpass("Enter Master Password to unlock: ")
            vault.unlock(pw)
            console.print("[green]Vault unlocked![/green]\n")
    except VaultError as e:
        console.print(f"[bold red]Error:[/bold red] {e}")
        return

    while True:
        console.print("\n[bold]Commands:[/bold] [1] Add  [2] Get  [3] List  [4] Audit Password  [5] Generate  [6] Delete  [0] Exit")
        choice = input("> ").strip()

        if choice == "1":
            service = input("Service (e.g. GitHub): ").strip()
            username = input("Username/Email: ").strip()
            password = getpass.getpass("Password (leave empty to auto-generate): ")
            if not password:
                password = generate_secure_password()
                console.print(f"[cyan]Generated:[/cyan] {password}")
            vault.add_entry(service, username, password)
            console.print(f"[green]Saved encrypted entry for {service}.[/green]")

        elif choice == "2":
            service = input("Service name: ").strip()
            entry = vault.get_entry(service)
            if entry:
                console.print(f"[bold]{entry['service']}[/bold] | User: {entry['username']} | Pass: [yellow]{entry['password']}[/yellow]")
            else:
                console.print("[red]Entry not found.[/red]")

        elif choice == "3":
            entries = vault.list_services()
            table = Table(title="Stored Credentials")
            table.add_column("Service", style="cyan")
            table.add_column("Username", style="green")
            table.add_column("Last Updated", style="dim")
            for e in entries:
                table.add_row(e["service"], e["username"], e["updated_at"][:19])
            console.print(table)

        elif choice == "4":
            pw_to_check = getpass.getpass("Password to audit: ")
            res = audit_password(pw_to_check, check_breaches=True)
            console.print(f"Entropy: [bold]{res.entropy_bits} bits[/bold] | Rating: [bold]{res.strength_label}[/bold]")
            for w in res.warnings:
                console.print(f"  [yellow]![/yellow] {w}")

        elif choice == "5":
            length = int(input("Length (default 20): ").strip() or "20")
            console.print(f"[bold green]{generate_secure_password(length)}[/bold green]")

        elif choice == "6":
            service = input("Service to delete: ").strip()
            if vault.delete_entry(service):
                console.print("[green]Deleted.[/green]")
            else:
                console.print("[red]Not found.[/red]")

        elif choice == "0":
            console.print("[dim]Vault locked. Goodbye.[/dim]")
            break


if __name__ == "__main__":
    main()