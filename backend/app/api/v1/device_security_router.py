from fastapi import APIRouter

from backend.app.api.v1 import (
    device_enrollments,
    admin_device_enrollments,
    device_credentials,
    admin_revocations,
    offline_security,
)

router = APIRouter()


router.include_router(device_enrollments.router)

router.include_router(admin_device_enrollments.router)

router.include_router(device_credentials.router)

router.include_router(admin_revocations.router)

router.include_router(offline_security.router)
