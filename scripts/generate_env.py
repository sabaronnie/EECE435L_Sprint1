"""Create .env from .env.example with new random secrets. An existing .env is never replaced."""

from pathlib import Path
import secrets
import sys

from cryptography.fernet import Fernet

ROOT = Path(__file__).resolve().parent.parent


def main():
    values = {
        "MFA_ENCRYPTION_KEYS": Fernet.generate_key().decode("ascii"),
        "THREAT_FEED_API_KEY": secrets.token_urlsafe(32),
        "NOTIFICATION_PROVIDER_TOKEN": secrets.token_urlsafe(32),
    }
    lines = []
    for line in (ROOT / ".env.example").read_text(encoding="utf-8").splitlines():
        name = line.partition("=")[0]
        lines.append(f"{name}={values[name]}" if name in values else line)
    try:
        # Mode "x" fails if the file exists, because replacing the MFA key would lock out enrolled users.
        with open(ROOT / ".env", "x", encoding="utf-8", newline="\n") as file:
            file.write("\n".join(lines) + "\n")
    except FileExistsError:
        sys.exit(".env already exists and was not changed")
    # The values are never printed, so they cannot appear in a screenshot.
    print(f"Created .env with new values for: {', '.join(values)}")


if __name__ == "__main__":
    main()
