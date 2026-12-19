from types import SimpleNamespace

import pytest
from app.core import workflow_guard
from app.core.errors import APIError


@pytest.mark.parametrize("environment", ["development", "testing"])
def test_development_workflow_allowed(monkeypatch, environment):
    monkeypatch.setattr(workflow_guard, "get_settings", lambda: SimpleNamespace(app_env=environment))
    workflow_guard.require_development_workflow()


def test_production_workflow_blocked(monkeypatch):
    monkeypatch.setattr(workflow_guard, "get_settings", lambda: SimpleNamespace(app_env="production"))
    with pytest.raises(APIError) as error:
        workflow_guard.require_development_workflow()
    assert error.value.status_code == 503
