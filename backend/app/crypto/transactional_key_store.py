from contextlib import contextmanager

from sqlalchemy.orm import Session


class TransactionalKeySessionFactory:

    def __init__(self, db: Session):
        self.db = db

    @contextmanager
    def __call__(self):
        yield self.db

    @contextmanager
    def begin(self):
        with self.db.begin_nested():
            yield self.db
            self.db.flush()
