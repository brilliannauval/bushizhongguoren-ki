import os
import secrets
from pathlib import Path

import uvicorn
from alembic import command
from alembic.config import Config
from dotenv import load_dotenv


def main() -> None:
    os.chdir(Path(__file__).resolve().parents[1])
    os.environ["APP_ENV"] = "development"

    config_path = Path("var/windows.env")
    config_path.parent.mkdir(exist_ok=True)
    try:
        fd = os.open(config_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        pass
    else:
        with os.fdopen(fd, "w", encoding="utf-8") as config:
            for name in ("KEK_V1", "KEY_KEK_V1", "RATE_LIMIT_PEPPER_V1"):
                value = os.environ.get(name) or secrets.token_urlsafe(32)
                config.write(f"{name}={value}\n")
    load_dotenv(config_path)
    if not os.environ.get("KEY_KEK_V1"):
        key_kek = secrets.token_urlsafe(32)
        with config_path.open("a", encoding="utf-8") as config:
            config.write(f"KEY_KEK_V1={key_kek}\n")
        os.environ["KEY_KEK_V1"] = key_kek

    command.upgrade(Config("alembic.ini"), "head")
    uvicorn.run("securebox.main:app", host="127.0.0.1", port=8000)


if __name__ == "__main__":
    main()
