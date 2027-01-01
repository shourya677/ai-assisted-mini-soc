import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from backend.database.connection import connection_scope


def initialize_database(database):
    with connection_scope(database) as conn:
        conn.execute("""
            CREATE TABLE workload (
                id INTEGER PRIMARY KEY,
                value INTEGER NOT NULL
            )
        """)


def count_records(database):
    with connection_scope(database) as conn:
        return conn.execute(
            "SELECT COUNT(*) FROM workload"
        ).fetchone()[0]


def test_concurrent_writes(tmp_path):
    database = tmp_path / "concurrent.db"
    initialize_database(database)

    def worker(worker_id):
        with connection_scope(database) as conn:
            conn.executemany(
                "INSERT INTO workload VALUES (?, ?)",
                [
                    (worker_id * 100 + i, i)
                    for i in range(100)
                ],
            )

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(worker, range(8)))

    assert count_records(database) == 800

    with connection_scope(database) as conn:
        assert conn.execute(
            "SELECT COUNT(DISTINCT id) FROM workload"
        ).fetchone()[0] == 800


def test_concurrent_reads_and_writes(tmp_path):
    database = tmp_path / "mixed.db"
    initialize_database(database)

    def writer(index):
        with connection_scope(database) as conn:
            conn.execute(
                "INSERT INTO workload VALUES (?, ?)",
                (index, index),
            )

    def reader():
        return count_records(database)

    with ThreadPoolExecutor(max_workers=8) as pool:
        writes = [
            pool.submit(writer, i)
            for i in range(100)
        ]

        reads = [
            pool.submit(reader)
            for _ in range(100)
        ]

        for future in writes:
            future.result(timeout=30)

        for future in reads:
            assert 0 <= future.result(timeout=30) <= 100

    assert count_records(database) == 100


def test_concurrent_rollback_isolation(tmp_path):
    database = tmp_path / "rollback.db"
    initialize_database(database)

    def worker(index):
        try:
            with connection_scope(database) as conn:
                conn.execute(
                    "INSERT INTO workload VALUES (?, ?)",
                    (index, index),
                )

                if index % 2:
                    raise ValueError("synthetic rollback")

        except ValueError:
            if index % 2 == 0:
                raise

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(worker, range(100)))

    with connection_scope(database) as conn:
        rows = conn.execute(
            "SELECT id FROM workload ORDER BY id"
        ).fetchall()

    assert [row[0] for row in rows] == list(range(0, 100, 2))


def test_database_lock_recovery(tmp_path):
    database = tmp_path / "locking.db"
    initialize_database(database)

    with ThreadPoolExecutor(max_workers=1) as pool:

        def writer():
            with connection_scope(database) as conn:
                conn.execute(
                    "INSERT INTO workload VALUES (2, 2)"
                )

        with connection_scope(database) as conn:
            conn.execute(
                "INSERT INTO workload VALUES (1, 1)"
            )

            future = pool.submit(writer)
            time.sleep(0.1)

        future.result(timeout=15)

    assert count_records(database) == 2


def test_repeated_connection_lifecycle(tmp_path):
    database = tmp_path / "lifecycle.db"
    initialize_database(database)

    for index in range(200):
        with connection_scope(database) as conn:
            conn.execute(
                "INSERT INTO workload VALUES (?, ?)",
                (index, index),
            )

    assert count_records(database) == 200

    database.unlink()
    assert not database.exists()


def test_foreign_key_enforcement(tmp_path):
    database = tmp_path / "foreign_keys.db"

    with connection_scope(database) as conn:
        conn.execute(
            "CREATE TABLE parent (id INTEGER PRIMARY KEY)"
        )

        conn.execute("""
            CREATE TABLE child (
                id INTEGER PRIMARY KEY,
                parent_id INTEGER REFERENCES parent(id)
            )
        """)

    with pytest.raises(sqlite3.IntegrityError):
        with connection_scope(database) as conn:
            conn.execute(
                "INSERT INTO child VALUES (1, 999)"
            )

    with connection_scope(database) as conn:
        assert conn.execute(
            "SELECT COUNT(*) FROM child"
        ).fetchone()[0] == 0


def test_database_integrity_after_workload(tmp_path):
    database = tmp_path / "integrity.db"
    initialize_database(database)

    with connection_scope(database) as conn:
        conn.executemany(
            "INSERT INTO workload VALUES (?, ?)",
            [(i, i) for i in range(1000)],
        )

    with connection_scope(database) as conn:
        assert conn.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0] == "ok"

        assert conn.execute(
            "PRAGMA foreign_key_check"
        ).fetchall() == []

        assert conn.execute(
            "SELECT COUNT(*) FROM workload"
        ).fetchone()[0] == 1000
