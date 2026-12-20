import pytest
from test_administration_workflow import workflow, admin_headers, submit_application, approve_application, BASE, TEST_PASSWORD
from app.db.session import SessionLocal
from app.models.administration import AdminTownshipScope, TeamMember
from sqlalchemy import update

@pytest.mark.parametrize("path", ["team-applications", "teams"])
@pytest.mark.parametrize("params", [{"limit": 0}, {"limit": 101}, {"offset": -1}])
def test_invalid_page(workflow, path, params):
    response = workflow["client"].get(f"{BASE}/admin/{path}", headers=admin_headers(workflow), params=params)
    assert response.status_code == 422


def test_application_pages_and_scope(workflow):
    first = submit_application(workflow)
    second = submit_application(workflow)
    client = workflow["client"]
    url = f"{BASE}/admin/team-applications"
    headers = admin_headers(workflow)
    params = {"search": workflow["organization"].upper(), "township_id": workflow["township_id"], "status": "pending", "limit": 1}
    pages = [client.get(url, headers=headers, params={**params, "offset": n}) for n in range(3)]
    assert all(r.status_code == 200 for r in pages)
    assert all(r.json()["total"] == 2 for r in pages)
    assert {r.json()["items"][0]["application_id"] for r in pages[:2]} == {first, second}
    assert pages[2].json()["items"] == []
    regional = admin_headers(workflow, regional=True)
    assert client.get(url, headers=regional, params=params).json() == {"items": [], "total": 0}
    with SessionLocal() as db:
        db.add(AdminTownshipScope(admin_id=workflow["regional_id"], township_id=workflow["township_id"], granted_by=workflow["admin_id"]))
        db.commit()
    assert client.get(url, headers=regional, params=params).json()["total"] == 2
    assert client.get(url, headers=headers, params={"search": "%"}).json()["total"] == 0


def test_team_and_member_filters(workflow):
    client = workflow["client"]
    headers = admin_headers(workflow)
    approval = approve_application(workflow, submit_application(workflow), headers)
    assert approval.status_code == 200
    team_id = approval.json()["team_id"]
    url = f"{BASE}/admin/teams"
    params = {"search": workflow["organization"], "township_id": workflow["township_id"], "access_status": "active", "limit": 1}
    result = client.get(url, headers=headers, params=params)
    assert result.status_code == 200
    assert result.json()["total"] == 1
    assert result.json()["items"][0]["team_id"] == team_id
    regional = admin_headers(workflow, regional=True)
    assert client.get(url, headers=regional, params=params).json()["total"] == 0
    url += f"/{team_id}/members"
    result = client.post(url, headers=headers, json={"email": workflow["member_email"], "display_name": "Test Member", "password": TEST_PASSWORD})
    assert result.status_code == 201
    assert client.get(url, headers=headers, params={"is_active": True, "search": "TEST MEMBER", "limit": 1}).json()["total"] == 1
    assert client.get(url, headers=headers, params={"is_active": False}).json()["total"] == 0
    assert client.get(url, headers=headers, params={"offset": 1}).json() == {"items": [], "total": 1}
    assert client.get(url, headers=regional).status_code == 403
