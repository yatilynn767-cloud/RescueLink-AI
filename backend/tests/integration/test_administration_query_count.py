from sqlalchemy import event
from app.api.dependencies import AdminPrincipal
from app.db.session import SessionLocal
from app.services.applications import get_admin_applications
from app.services.teams import get_admin_teams
from test_administration_workflow import workflow, admin_headers, submit_application, approve_application


def test_list_queries_are_batched(workflow):
    headers = admin_headers(workflow)
    for _ in range(3):
        response = approve_application(workflow, submit_application(workflow), headers)
        assert response.status_code == 200
    admin = AdminPrincipal(admin_id=workflow["admin_id"], role="super_admin")
    with SessionLocal() as db:
        connection = db.connection()
        statements = []
        def count(conn, cursor, statement, parameters, context, executemany):
            statements.append(statement)
        event.listen(connection, "before_cursor_execute", count)
        try:
            for service in (get_admin_applications, get_admin_teams):
                for limit in (1, 3):
                    statements.clear()
                    result = service(db, admin, search=workflow["organization"], limit=limit)
                    assert result.total == 3
                    assert len(result.items) == limit
                    assert len(statements) == 3
        finally:
            event.remove(connection, "before_cursor_execute", count)
