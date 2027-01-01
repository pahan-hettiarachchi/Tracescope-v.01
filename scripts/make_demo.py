"""Generate fictional, local-only Chromium History test data."""
import argparse
import sqlite3
from datetime import datetime, timezone
from pathlib import Path


def chrome_us(iso):
    dt = datetime.fromisoformat(iso).astimezone(timezone.utc)
    return int((dt - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds() * 1_000_000)


def create(path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        raise FileExistsError(f"Refusing to overwrite: {path}")
    with sqlite3.connect(path) as db:
        db.executescript("""CREATE TABLE urls(id INTEGER PRIMARY KEY,url TEXT,title TEXT);
        CREATE TABLE visits(id INTEGER PRIMARY KEY,url INTEGER,visit_time INTEGER);
        CREATE TABLE downloads(id INTEGER PRIMARY KEY,start_time INTEGER,target_path TEXT,tab_url TEXT);
        CREATE TABLE downloads_url_chains(id INTEGER,chain_index INTEGER,url TEXT);""")
        db.executemany("INSERT INTO urls VALUES(?,?,?)", [
            (1, "https://example.org/", "Example"),
            (2, "http://demo.invalid/get", "Fictional download")])
        db.executemany("INSERT INTO visits VALUES(?,?,?)", [
            (1, 1, chrome_us("2026-10-01T10:00:00+00:00")),
            (2, 2, chrome_us("2026-10-01T23:15:00+00:00"))])
        db.execute("INSERT INTO downloads VALUES(?,?,?,?)", (
            1, chrome_us("2026-10-01T23:17:00+00:00"), "C:/Downloads/demo.exe", "http://demo.invalid/get"))
        db.execute("INSERT INTO downloads_url_chains VALUES(?,?,?)", (1, 0, "http://demo.invalid/demo.exe"))
    print(f"Created synthetic evidence: {path}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default="samples/demo/History")
    args = parser.parse_args()
    create(args.output)
