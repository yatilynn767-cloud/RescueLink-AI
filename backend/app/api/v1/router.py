from fastapi import APIRouter

from app.api.v1.health import (
    router as health_router,
)

from app.api.v1.auth import (
    router as auth_router,
)

from app.api.v1.applications import (
    router as applications_router,
)

from app.api.v1.admin import (
    router as admin_router,
)

from app.api.v1.members import (
    router as members_router,
)

from app.api.v1.audit import (
    router as audit_router,
)

from app.api.v1.device_security_router import (
    router as device_security_router,
)

from app.api.v1.sos import (
    router as sos_router,
)


api_router = APIRouter(
    prefix="/api/v1"
)

api_router.include_router(health_router)
api_router.include_router(auth_router)
api_router.include_router(applications_router)
api_router.include_router(admin_router)
api_router.include_router(members_router)
api_router.include_router(audit_router)
api_router.include_router(device_security_router)
api_router.include_router(sos_router)
