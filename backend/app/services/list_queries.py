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
