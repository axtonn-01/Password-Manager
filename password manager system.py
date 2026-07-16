import os
import json
import csv
import base64
import random
import string
import hashlib
import shutil
from getpass import getpass
from datetime import datetime

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

# ---------------------------------------------------------------------------
# Paths / constants
# ---------------------------------------------------------------------------
DATA_DIR = "data"
VAULT_FILE = os.path.join(DATA_DIR, "vault.json")        # encrypted entries
MASTER_FILE = os.path.join(DATA_DIR, "master.json")      # master pw hash + salts
BACKUP_DIR = os.path.join(DATA_DIR, "backups")

MAX_LOGIN_ATTEMPTS = 3
PBKDF2_ITERATIONS = 200_000


# ---------------------------------------------------------------------------
# V2 — Master password hashing / verification
# ---------------------------------------------------------------------------
def hash_password(password: str, salt: bytes) -> str:
    """PBKDF2-HMAC-SHA256 hash of the master password, hex encoded."""
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERATIONS)
    return dk.hex()


def derive_fernet_key(password: str, salt: bytes) -> bytes:
    """Derive a Fernet-compatible key from the master password (V4 encryption)."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    key = kdf.derive(password.encode())
    return base64.urlsafe_b64encode(key)


def setup_master_password() -> dict:
    """First-run setup: create a master password and store its hash + salts."""
    print("\nNo master password found. Let's create one.")
    while True:
        pw1 = getpass("Create master password: ")
        pw2 = getpass("Confirm master password: ")
        if pw1 != pw2:
            print("Passwords don't match, try again.\n")
            continue
        if len(pw1) < 6:
            print("Use at least 6 characters.\n")
            continue
        break

    auth_salt = os.urandom(16)
    enc_salt = os.urandom(16)
    record = {
        "password_hash": hash_password(pw1, auth_salt),
        "auth_salt": base64.b64encode(auth_salt).decode(),
        "enc_salt": base64.b64encode(enc_salt).decode(),
    }
    os.makedirs(DATA_DIR, exist_ok=True)
    with open(MASTER_FILE, "w") as f:
        json.dump(record, f, indent=4)

    print("Master password created.\n")
    return record


def login() -> bytes:
    """Verify master password (with attempt limit) and return the Fernet key."""
    if not os.path.exists(MASTER_FILE):
        record = setup_master_password()
    else:
        with open(MASTER_FILE, "r") as f:
            record = json.load(f)

    auth_salt = base64.b64decode(record["auth_salt"])
    enc_salt = base64.b64decode(record["enc_salt"])

    for attempt in range(1, MAX_LOGIN_ATTEMPTS + 1):
        pw = getpass("Master password: ")
        if hash_password(pw, auth_salt) == record["password_hash"]:
            print("Login successful.\n")
            return derive_fernet_key(pw, enc_salt)
        remaining = MAX_LOGIN_ATTEMPTS - attempt
        if remaining:
            print(f"Wrong password. {remaining} attempt(s) left.\n")

    print("Too many failed attempts. Exiting.")
    raise SystemExit(1)


# ---------------------------------------------------------------------------
# V1 / V4 — Vault storage (encrypted at rest)
# ---------------------------------------------------------------------------
def load_vault() -> list:
    if not os.path.exists(VAULT_FILE):
        return []
    with open(VAULT_FILE, "r") as f:
        try:
            return json.load(f)
        except json.JSONDecodeError:
            return []


def save_vault(entries: list) -> None:
    os.makedirs(DATA_DIR, exist_ok=True)
    with open(VAULT_FILE, "w") as f:
        json.dump(entries, f, indent=4)


def encrypt_value(fernet: Fernet, value: str) -> str:
    return fernet.encrypt(value.encode()).decode()


def decrypt_value(fernet: Fernet, token: str) -> str:
    try:
        return fernet.decrypt(token.encode()).decode()
    except InvalidToken:
        return "<decryption failed>"


# ---------------------------------------------------------------------------
# V3 — Password generator + strength checker
# ---------------------------------------------------------------------------
def generate_password(length: int = 16) -> str:
    """Generate a strong password guaranteed to include every character class."""
    if length < 4:
        length = 4
    lower, upper = string.ascii_lowercase, string.ascii_uppercase
    digits, symbols = string.digits, "!@#$%^&*()-_=+"

    # guarantee at least one of each category, then fill the rest randomly
    password_chars = [
        random.choice(lower),
        random.choice(upper),
        random.choice(digits),
        random.choice(symbols),
    ]
    all_chars = lower + upper + digits + symbols
    password_chars += [random.choice(all_chars) for _ in range(length - 4)]
    random.shuffle(password_chars)
    return "".join(password_chars)


def check_strength(password: str) -> str:
    score = 0
    if len(password) >= 8:
        score += 1
    if len(password) >= 12:
        score += 1
    if any(c.islower() for c in password):
        score += 1
    if any(c.isupper() for c in password):
        score += 1
    if any(c.isdigit() for c in password):
        score += 1
    if any(c in string.punctuation for c in password):
        score += 1

    if score <= 2:
        return "Weak"
    elif score <= 4:
        return "Medium"
    elif score <= 5:
        return "Strong"
    else:
        return "Very Strong"


# ---------------------------------------------------------------------------
# V1 — CRUD operations (now working through encryption)
# ---------------------------------------------------------------------------
def add_password(fernet: Fernet) -> None:
    website = input("Website: ").strip()
    username = input("Username: ").strip()

    choice = input("Generate a strong password automatically? (y/n): ").strip().lower()
    if choice == "y":
        length_in = input("Length (default 16): ").strip()
        length = int(length_in) if length_in.isdigit() else 16
        plain_password = generate_password(length)
        print(f"Generated Password: {plain_password}")
    else:
        plain_password = getpass("Password: ")

    print(f"Strength: {check_strength(plain_password)}")

    entries = load_vault()
    entries.append({
        "website": website,
        "username": username,
        "password": encrypt_value(fernet, plain_password),
        "created": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    })
    save_vault(entries)
    print("Saved.\n")


def view_passwords(fernet: Fernet) -> None:
    entries = load_vault()
    if not entries:
        print("No saved passwords yet.\n")
        return
    _print_entries(entries, fernet)


def search_password(fernet: Fernet) -> None:
    term = input("Search website: ").strip().lower()
    entries = load_vault()
    matches = [e for e in entries if term in e["website"].lower()]
    if not matches:
        print("No matches found.\n")
        return
    _print_entries(matches, fernet)


def delete_password() -> None:
    entries = load_vault()
    if not entries:
        print("No saved passwords yet.\n")
        return
    _print_entries(entries, fernet=None, show_password=False)
    idx_in = input("Enter the number of the entry to delete: ").strip()
    if not idx_in.isdigit() or not (1 <= int(idx_in) <= len(entries)):
        print("Invalid selection.\n")
        return
    removed = entries.pop(int(idx_in) - 1)
    save_vault(entries)
    print(f"Deleted entry for {removed['website']}.\n")


def _print_entries(entries: list, fernet, show_password: bool = True) -> None:
    for i, e in enumerate(entries, start=1):
        print(f"\n[{i}] Website : {e['website']}")
        print(f"    Username: {e['username']}")
        if show_password and fernet is not None:
            print(f"    Password: {decrypt_value(fernet, e['password'])}")
    print()


# ---------------------------------------------------------------------------
# V3 — CSV export
# ---------------------------------------------------------------------------
def export_csv(fernet: Fernet) -> None:
    entries = load_vault()
    if not entries:
        print("Nothing to export.\n")
        return
    print("WARNING: the export file will contain PLAINTEXT passwords.")
    if input("Continue? (y/n): ").strip().lower() != "y":
        return

    filename = f"passwords_export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["Website", "Username", "Password", "Created"])
        for e in entries:
            writer.writerow([
                e["website"], e["username"],
                decrypt_value(fernet, e["password"]), e.get("created", ""),
            ])
    print(f"Exported to {filename}\n")


# ---------------------------------------------------------------------------
# V4 — Backup system
# ---------------------------------------------------------------------------
def backup_vault() -> None:
    if not os.path.exists(VAULT_FILE):
        print("No vault file to back up yet.\n")
        return
    os.makedirs(BACKUP_DIR, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    dest = os.path.join(BACKUP_DIR, f"vault_backup_{stamp}.json")
    shutil.copy2(VAULT_FILE, dest)
    print(f"Backup created: {dest}\n")
    # vault.json is already encrypted, so the backup file is safe at rest


def restore_backup() -> None:
    if not os.path.exists(BACKUP_DIR) or not os.listdir(BACKUP_DIR):
        print("No backups found.\n")
        return
    backups = sorted(os.listdir(BACKUP_DIR))
    for i, name in enumerate(backups, start=1):
        print(f"[{i}] {name}")
    idx_in = input("Restore which backup number? ").strip()
    if not idx_in.isdigit() or not (1 <= int(idx_in) <= len(backups)):
        print("Invalid selection.\n")
        return
    chosen = os.path.join(BACKUP_DIR, backups[int(idx_in) - 1])
    shutil.copy2(chosen, VAULT_FILE)
    print(f"Vault restored from {backups[int(idx_in) - 1]}\n")


# ---------------------------------------------------------------------------
# Menu / main loop
# ---------------------------------------------------------------------------
MENU = """
========== PASSWORD MANAGER ==========
1. Add password
2. View all passwords
3. Search by website
4. Delete password
5. Generate a strong password (no save)
6. Export to CSV
7. Backup vault
8. Restore from backup
9. Exit
=======================================
"""


def main():
    fernet = Fernet(login())

    while True:
        print(MENU)
        choice = input("Choose an option: ").strip()

        if choice == "1":
            add_password(fernet)
        elif choice == "2":
            view_passwords(fernet)
        elif choice == "3":
            search_password(fernet)
        elif choice == "4":
            delete_password()
        elif choice == "5":
            length_in = input("Length (default 16): ").strip()
            length = int(length_in) if length_in.isdigit() else 16
            pw = generate_password(length)
            print(f"\nGenerated Password: {pw}")
            print(f"Strength: {check_strength(pw)}\n")
        elif choice == "6":
            export_csv(fernet)
        elif choice == "7":
            backup_vault()
        elif choice == "8":
            restore_backup()
        elif choice == "9":
            print("Goodbye.")
            break
        else:
            print("Invalid option.\n")


if __name__ == "__main__":
    main()