from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from secrets import randbelow

import pytest

from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.db.session import SessionLocal


def lock_key():
    return randbelow(2**62) + 1


def acquire_lock(db, key):
    db.execute(
        text("SELECT pg_advisory_xact_lock(:key)"),
        {"key": key},
    )


def sqlstate(error):
    return getattr(error.orig, "sqlstate", None)


def test_lock_timeout_and_transaction_recovery():

    key = lock_key()

    with SessionLocal() as owner:
        with SessionLocal() as contender:

            try:
                acquire_lock(owner, key)

                contender.execute(
                    text("SET LOCAL lock_timeout = '500ms'")
                )

                with pytest.raises(DBAPIError) as failure:
                    acquire_lock(contender, key)

                assert sqlstate(failure.value) == "55P03"

                print("[PASS] Lock timeout detected")

                with pytest.raises(DBAPIError) as aborted:
                    contender.execute(text("SELECT 1"))

                assert sqlstate(aborted.value) == "25P02"

                contender.rollback()

                assert contender.scalar(
                    text("SELECT 1")
                ) == 1

                contender.rollback()

                owner.rollback()

                acquire_lock(contender, key)

                contender.commit()

                print("[PASS] Lock released after rollback")
                print("[PASS] Transaction successfully recovered")

            finally:
                contender.rollback()
                owner.rollback()


def test_deadlock_detection_and_recovery():

    first_key = lock_key()
    second_key = lock_key()

    while second_key == first_key:
        second_key = lock_key()

    barrier = Barrier(2)

    def transaction(own_key, other_key):

        with SessionLocal() as db:

            try:
                db.execute(
                    text("SET LOCAL statement_timeout = '15s'")
                )

                acquire_lock(db, own_key)

                barrier.wait(timeout=10)

                acquire_lock(db, other_key)

                db.commit()

                return "committed"

            except DBAPIError as exc:

                code = sqlstate(exc)

                db.rollback()

                assert code == "40P01", code

                assert db.scalar(
                    text("SELECT 1")
                ) == 1

                db.rollback()

                return "deadlock"

            finally:
                db.rollback()

    with ThreadPoolExecutor(max_workers=2) as executor:

        first = executor.submit(
            transaction,
            first_key,
            second_key,
        )

        second = executor.submit(
            transaction,
            second_key,
            first_key,
        )

        results = [
            first.result(timeout=30),
            second.result(timeout=30),
        ]

    assert sorted(results) == [
        "committed",
        "deadlock",
    ]

    print("[PASS] PostgreSQL detected deadlock")
    print("[PASS] One transaction committed")
    print("[PASS] Deadlock victim recovered")

    with SessionLocal() as db:

        acquire_lock(db, first_key)
        acquire_lock(db, second_key)

        db.commit()

    print("[PASS] Both locks released")


def test_transaction_rollback_releases_lock():

    key = lock_key()

    with SessionLocal() as db:

        acquire_lock(db, key)

        db.rollback()

    with SessionLocal() as db:

        acquired = db.scalar(
            text(
                "SELECT pg_try_advisory_xact_lock(:key)"
            ),
            {"key": key},
        )

        assert acquired is True

        db.commit()

    print("[PASS] Rollback released transaction lock")


def test_commit_releases_lock():

    key = lock_key()

    with SessionLocal() as db:

        acquire_lock(db, key)

        db.commit()

    with SessionLocal() as db:

        acquired = db.scalar(
            text(
                "SELECT pg_try_advisory_xact_lock(:key)"
            ),
            {"key": key},
        )

        assert acquired is True

        db.commit()

    print("[PASS] Commit released transaction lock")


def test_session_close_releases_lock():

    key = lock_key()

    with SessionLocal() as db:

        acquire_lock(db, key)

    with SessionLocal() as db:

        acquired = db.scalar(
            text(
                "SELECT pg_try_advisory_xact_lock(:key)"
            ),
            {"key": key},
        )

        assert acquired is True

        db.commit()

    print("[PASS] Session close released transaction lock")
