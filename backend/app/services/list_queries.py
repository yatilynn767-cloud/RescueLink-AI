from sqlalchemy import select, func
from app.core.errors import APIError
from app.models.administration import AdminUser, AdminTownshipScope


def scoped_statement(statement, admin, relation, foreign_key, parent_key):
    # All coverage must be authorized, including inactive team coverage.
    account = select(AdminUser.admin_id).where(
        AdminUser.admin_id == admin.admin_id, AdminUser.is_active.is_(True)
    )
    super_admin = account.where(AdminUser.role == "super_admin").exists()
    regional = account.where(AdminUser.role == "regional_admin").exists()
    allowed = select(AdminTownshipScope.township_id).where(
        AdminTownshipScope.admin_id == admin.admin_id
    )
    related = select(1).select_from(relation).where(foreign_key == parent_key)
    return statement.where(super_admin | (regional & related.exists() & ~related.where(~relation.township_id.in_(allowed)).exists()))


def page(db, statement, order, limit, offset):
    if (limit is not None and not 1 <= limit <= 100) or offset < 0:
        raise APIError("INVALID_REQUEST", "Invalid pagination", 400)
    total = db.scalar(select(func.count()).select_from(statement.subquery()))
    statement = statement.order_by(*order).offset(offset)
    if limit is not None:
        statement = statement.limit(limit)
    return list(db.scalars(statement).all()), total


def load_scoped_coverage(db, admin, rows, model, relation, parent_key, foreign_key, *, active_only=False):
    """Reload page records and coverage in a single authorized SQL snapshot per batch."""
    result = {}
    ids = [getattr(row, parent_key.key) for row in rows]
    for start in range(0, len(ids), 500):
        batch = ids[start:start + 500]
        # Use an alias for the output join so authorization subqueries retain
        # their own independent coverage table (including inactive coverage).
        from sqlalchemy.orm import aliased
        coverage = aliased(relation)
        join_condition = getattr(coverage, foreign_key.key) == parent_key
        if active_only:
            join_condition = join_condition & coverage.is_active.is_(True)
        statement = select(model, coverage.township_id).outerjoin(coverage, join_condition)
        statement = scoped_statement(statement, admin, relation, foreign_key, parent_key)
        statement = statement.where(parent_key.in_(batch)).order_by(coverage.township_id)
        statement = statement.execution_options(populate_existing=True)
        for row, township_id in db.execute(statement):
            key = getattr(row, parent_key.key)
            if key not in result:
                result[key] = (row, [])
            if township_id is not None:
                result[key][1].append(township_id)
        if any(key not in result for key in batch):
            raise APIError("FORBIDDEN", "Page access changed; retry the request", 403)
    return [result[key] for key in ids]
