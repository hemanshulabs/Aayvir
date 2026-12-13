"""Non-overwriting SQLite backup utility for the local simulation database."""

from __future__ import annotations

import argparse
from pathlib import Path
import sqlite3

from aayvir.core.config import load_settings


def sqlite_path_from_url(database_url: str) -> Path:
    prefix = "sqlite:///"
    if not database_url.startswith(prefix) or database_url == "sqlite://":
        raise ValueError("Backup currently supports file-backed SQLite URLs only")
    raw_path = database_url[len(prefix) :]
    if not raw_path:
        raise ValueError("SQLite database path is empty")
    return Path(raw_path).resolve()


def backup_sqlite_database(source: Path, destination: Path) -> Path:
    source = source.resolve()
    destination = destination.resolve()
    if not source.is_file():
        raise FileNotFoundError(f"SQLite source database does not exist: {source}")
    if destination.exists():
        raise FileExistsError(f"Backup destination already exists: {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(source) as source_connection:
        with sqlite3.connect(destination) as destination_connection:
            source_connection.backup(destination_connection)
    return destination


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--destination", required=True)
    args = parser.parse_args()
    settings = load_settings()
    result = backup_sqlite_database(
        sqlite_path_from_url(settings.storage.database_url), Path(args.destination)
    )
    print(f"Backup created: {result}")


if __name__ == "__main__":
    main()
