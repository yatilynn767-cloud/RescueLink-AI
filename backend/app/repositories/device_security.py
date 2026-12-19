from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.models.device_security import (
    RescueDevice,
    DeviceEnrollmentChallenge,
    DeviceEnrollment,
)
from backend.app.models.credentials import (
    DeviceCredential,
    IssuerKey,
)


class DeviceSecurityRepository:

    def __init__(self, db: Session):
        self.db = db

    def add_challenge(
        self,
        challenge: DeviceEnrollmentChallenge,
    ) -> DeviceEnrollmentChallenge:
        self.db.add(challenge)
        self.db.flush()
        return challenge

    def get_challenge(
        self,
        challenge_id: UUID,
        *,
        for_update: bool = False,
    ) -> DeviceEnrollmentChallenge | None:

        statement = select(DeviceEnrollmentChallenge).where(
            DeviceEnrollmentChallenge.challenge_id == challenge_id
        )

        if for_update:
            statement = statement.with_for_update()

        return self.db.scalar(statement)

    def add_enrollment(
        self,
        enrollment: DeviceEnrollment,
    ) -> DeviceEnrollment:

        self.db.add(enrollment)
        self.db.flush()

        return enrollment

    def get_enrollment(
        self,
        enrollment_id: UUID,
        *,
        for_update: bool = False,
    ) -> DeviceEnrollment | None:

        statement = select(DeviceEnrollment).where(
            DeviceEnrollment.enrollment_id == enrollment_id
        )

        if for_update:
            statement = statement.with_for_update()

        return self.db.scalar(statement)

    def get_enrollment_by_challenge(
        self,
        challenge_id: UUID,
    ) -> DeviceEnrollment | None:

        statement = select(DeviceEnrollment).where(
            DeviceEnrollment.challenge_id == challenge_id
        )

        return self.db.scalar(statement)

    def get_device(
        self,
        device_id: str,
        *,
        for_update: bool = False,
    ) -> RescueDevice | None:

        statement = select(RescueDevice).where(RescueDevice.device_id == device_id)

        if for_update:
            statement = statement.with_for_update()

        return self.db.scalar(statement)

    def add_device(
        self,
        device: RescueDevice,
    ) -> RescueDevice:

        self.db.add(device)
        self.db.flush()

        return device

    def add_credential(
        self,
        credential: DeviceCredential,
    ) -> DeviceCredential:

        self.db.add(credential)
        self.db.flush()

        return credential

    def get_credential_by_enrollment(
        self,
        enrollment_id: UUID,
    ) -> DeviceCredential | None:

        statement = select(DeviceCredential).where(
            DeviceCredential.enrollment_id == enrollment_id
        )

        return self.db.scalar(statement)

    def get_latest_credential(
        self,
        device_id: str,
    ) -> DeviceCredential | None:

        statement = (
            select(DeviceCredential)
            .where(DeviceCredential.device_id == device_id)
            .order_by(
                DeviceCredential.issued_at.desc(),
                DeviceCredential.credential_id.desc(),
            )
            .limit(1)
        )

        return self.db.scalar(statement)

    def get_issuer_key(
        self,
        kid: str,
        *,
        for_update: bool = False,
    ) -> IssuerKey | None:

        statement = select(IssuerKey).where(IssuerKey.kid == kid)

        if for_update:
            statement = statement.with_for_update()

        return self.db.scalar(statement)

    def add_issuer_key(
        self,
        issuer_key: IssuerKey,
    ) -> IssuerKey:

        self.db.add(issuer_key)
        self.db.flush()

        return issuer_key

    def flush(self) -> None:
        self.db.flush()
