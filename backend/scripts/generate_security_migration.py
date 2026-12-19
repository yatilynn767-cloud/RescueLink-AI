from pathlib import Path

from sqlalchemy.dialects import postgresql
from sqlalchemy.schema import CreateTable, CreateIndex

from app.db.base import Base

import app.models.administration
import app.models.authentication

from backend.app.models.device_security import (
    RescueDevice,
    DeviceEnrollmentChallenge,
    DeviceEnrollment,
)
from backend.app.models.credentials import (
    IssuerKey,
    DeviceCredential,
)
from backend.app.models.offline_security import (
    Revocation,
    SignedSnapshot,
)

REVISION = "b7d91e2a640c"
DOWN_REVISION = "19b02ac58207"

MODELS = (
    RescueDevice,
    DeviceEnrollmentChallenge,
    DeviceEnrollment,
    IssuerKey,
    DeviceCredential,
    Revocation,
    SignedSnapshot,
)


def main():
    dialect = postgresql.dialect()

    statements = []

    for model in MODELS:
        table = model.__table__

        create_sql = str(CreateTable(table).compile(dialect=dialect)).strip()

        statements.append(create_sql)

        for index in sorted(
            table.indexes,
            key=lambda item: item.name,
        ):
            index_sql = str(CreateIndex(index).compile(dialect=dialect)).strip()

            statements.append(index_sql)

    lines = [
        '"""Create device security tables."""',
        "",
        "from alembic import op",
        "",
        f"revision = {REVISION!r}",
        f"down_revision = {DOWN_REVISION!r}",
        "branch_labels = None",
        "depends_on = None",
        "",
        "",
        "def upgrade():",
    ]

    for statement in statements:
        lines.append(f"    op.execute({statement!r})")

    lines.extend(
        [
            "",
            "",
            "def downgrade():",
        ]
    )

    for model in reversed(MODELS):
        lines.append(f"    op.drop_table({model.__tablename__!r})")

    migration_dir = Path(__file__).resolve().parents[1] / "migrations" / "versions"

    migration_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    destination = migration_dir / f"{REVISION}_create_device_security_tables.py"

    if destination.exists():
        raise FileExistsError(f"Migration already exists: {destination}")

    destination.write_text(
        "\n".join(lines) + "\n",
        encoding="utf-8",
    )

    print("MIGRATION GENERATED")
    print(destination)
    print(f"Tables: {len(MODELS)}")
    print(f"Parent revision: {DOWN_REVISION}")


if __name__ == "__main__":
    main()
