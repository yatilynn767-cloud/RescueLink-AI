from datetime import datetime, timedelta, timezone
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.errors import APIError
from app.models.administration import RescueTeam, TeamMember

from app.crypto.provider_binding import (
    bind_key_provider,
    is_transactional_provider,
)

from app.crypto.encoding import (
    b64url_encode,
    b64url_decode,
)
from app.crypto.key_provider import (
    InMemoryEphemeralKeyProvider,
    KeyNotFoundError,
)
from app.models.device_security import (
    DeviceEnrollmentChallenge,
    DeviceEnrollment,
)
from app.repositories.device_security import (
    DeviceSecurityRepository,
)
from app.schemas.enrollment_request import (
    validate_enrollment_request,
)
from app.services.enrollment_challenge import (
    EnrollmentChallenge,
    create_enrollment_challenge,
)
from app.services.enrollment_verification import (
    verify_enrollment_proofs,
    ChallengeBindingError,
    ChallengeExpiredError,
)
from app.services.enrollment_replay import (
    calculate_proof_hash,
    validate_consumed_retry,
)
from app.services.credential_retrieval import (
    CredentialRetrievalService,
)


class EnrollmentNotFoundError(ValueError):
    pass


class DeviceEligibilityError(ValueError):
    pass


class EnrollmentStateError(ValueError):
    pass


class EnrollmentDatabaseService:

    def __init__(
        self,
        db: Session,
        key_provider: InMemoryEphemeralKeyProvider,
    ):
        self.db = db
        self.repository = DeviceSecurityRepository(db)
        self.key_provider = bind_key_provider(
            key_provider, db
        )
        self.transactional_keys = (
            is_transactional_provider(self.key_provider)
        )

    @staticmethod
    def _now() -> datetime:
        return datetime.now(timezone.utc)

    @staticmethod
    def _from_ms(value: int) -> datetime:
        return datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(milliseconds=value)

    @staticmethod
    def _to_ms(value: datetime) -> int:
        epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)

        return (value - epoch) // timedelta(milliseconds=1)

    def _lock_enrollment_authorization(
        self,
        *,
        member_id: UUID,
        team_id: UUID,
    ) -> None:

        team = self.db.scalar(
            select(RescueTeam)
            .where(RescueTeam.team_id == team_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )

        if team is None or team.access_status != "active":
            raise APIError(
                "FORBIDDEN",
                "Team is not active",
                403,
            )

        member = self.db.scalar(
            select(TeamMember)
            .where(TeamMember.member_id == member_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )

        if (
            member is None
            or not member.is_active
            or member.team_id != team_id
        ):
            raise APIError(
                "FORBIDDEN",
                "Invalid team membership",
                403,
            )

    def _check_device_eligibility(
        self,
        *,
        device_id: str,
        member_id: UUID,
        team_id: UUID,
        purpose: str,
    ) -> None:

        device = self.repository.get_device(device_id)

        if device is None:

            if purpose == "renew":
                raise DeviceEligibilityError("Unknown device cannot renew")

            return

        if device.device_status != "active":
            raise DeviceEligibilityError("Device is not active")

        if device.team_id != team_id or device.member_id != member_id:
            raise DeviceEligibilityError("Device ownership mismatch")

        if purpose == "enroll":
            raise DeviceEligibilityError("Device already enrolled; use renewal")

    def create_challenge(
        self,
        *,
        authenticated_member_id: UUID,
        authorized_team_id: UUID,
        payload: object,
    ) -> dict:

        request = validate_enrollment_request(payload)

        if request.team_id != str(authorized_team_id):
            raise ChallengeBindingError("Team authorization mismatch")

        reference = None

        try:
            self._lock_enrollment_authorization(
                member_id=authenticated_member_id,
                team_id=authorized_team_id,
            )

            self._check_device_eligibility(
                device_id=request.device_id,
                member_id=authenticated_member_id,
                team_id=authorized_team_id,
                purpose=request.purpose,
            )

            challenge = create_enrollment_challenge(
                **request.to_challenge_arguments(
                    authenticated_member_id=str(
                        authenticated_member_id
                    )
                )
            )

            reference = self.key_provider.store(
                challenge.server_private_key,
                challenge.expires_at_ms,
            )
            row = DeviceEnrollmentChallenge(
                challenge_id=UUID(challenge.challenge_id),
                member_id=authenticated_member_id,
                team_id=authorized_team_id,
                device_id=challenge.device_id,
                signing_public_key=b64url_decode(
                    challenge.signing_public_key,
                    expected_length=32,
                ),
                exchange_public_key=b64url_decode(
                    challenge.exchange_public_key,
                    expected_length=32,
                ),
                purpose=challenge.purpose,
                nonce=b64url_decode(
                    challenge.nonce,
                    expected_length=32,
                ),
                server_x25519_public_key=b64url_decode(
                    challenge.server_x25519_public_key,
                    expected_length=32,
                ),
                ephemeral_key_reference=reference,
                created_at=self._from_ms(challenge.created_at_ms),
                expires_at=self._from_ms(challenge.expires_at_ms),
            )

            self.repository.add_challenge(row)

            self.db.commit()

        except Exception:
            self.db.rollback()

            if reference and not self.transactional_keys:
                self.key_provider.delete(reference)

            raise

        return challenge.to_public_response()

    def _enrollment_response(
        self,
        enrollment: DeviceEnrollment,
    ) -> dict:

        credential_jws = None

        if enrollment.status == "approved":

            credential = (
                self.repository
                .get_credential_by_enrollment(
                    enrollment.enrollment_id
                )
            )

            if credential is None:
                raise EnrollmentStateError(
                    "Approved enrollment has no credential"
                )

            retrieval = CredentialRetrievalService(
                self.db
            )

            result = retrieval.get_current_credential(
                authenticated_member_id=(
                    enrollment.member_id
                ),
                authorized_team_id=(
                    enrollment.team_id
                ),
                device_id=enrollment.device_id,
            )

            if (
                result.get("credential_jws")
                == credential.credential_jws
            ):
                credential_jws = (
                    credential.credential_jws
                )

        return {
            "enrollment_id": str(
                enrollment.enrollment_id
            ),
            "status": enrollment.status,
            "credential_jws": credential_jws,
        }

    def complete_challenge(
        self,
        *,
        challenge_id: UUID,
        authenticated_member_id: UUID,
        authorized_team_id: UUID,
        payload: object,
    ) -> dict:

        reference_to_delete = None

        try:
            self._lock_enrollment_authorization(
                member_id=authenticated_member_id,
                team_id=authorized_team_id,
            )

            row = self.repository.get_challenge(
                challenge_id,
                for_update=True,
            )

            if row is None:
                raise EnrollmentNotFoundError("Challenge not found")

            if (
                row.member_id != authenticated_member_id
                or row.team_id != authorized_team_id
            ):
                raise ChallengeBindingError("Challenge authorization mismatch")

            if row.consumed_at is not None:

                validate_consumed_retry(
                    original_member_id=str(row.member_id),
                    original_team_id=str(row.team_id),
                    authenticated_member_id=str(authenticated_member_id),
                    authorized_team_id=str(authorized_team_id),
                    stored_proof_hash=row.proof_hash,
                    payload=payload,
                )

                enrollment = self.repository.get_enrollment_by_challenge(challenge_id)

                if enrollment is None:
                    raise EnrollmentStateError("Enrollment result missing")

                response = self._enrollment_response(enrollment)

                self.db.commit()

                return response

            if row.expires_at <= self._now():
                if (
                    row.ephemeral_key_reference
                    and not self.transactional_keys
                ):
                    self.key_provider.delete(
                        row.ephemeral_key_reference
                    )

                raise ChallengeExpiredError("Challenge has expired")

            self._check_device_eligibility(
                device_id=row.device_id,
                member_id=authenticated_member_id,
                team_id=authorized_team_id,
                purpose=row.purpose,
            )

            reference = row.ephemeral_key_reference

            if not reference:
                raise ChallengeExpiredError("Challenge key unavailable")

            try:
                private_key = self.key_provider.get(reference)
            except KeyNotFoundError as exc:
                raise ChallengeExpiredError("Challenge key unavailable") from exc

            challenge = EnrollmentChallenge(
                challenge_id=str(row.challenge_id),
                member_id=str(row.member_id),
                team_id=str(row.team_id),
                device_id=row.device_id,
                signing_public_key=b64url_encode(row.signing_public_key),
                exchange_public_key=b64url_encode(row.exchange_public_key),
                purpose=row.purpose,
                nonce=b64url_encode(row.nonce),
                server_x25519_public_key=b64url_encode(row.server_x25519_public_key),
                created_at_ms=self._to_ms(row.created_at),
                expires_at_ms=self._to_ms(row.expires_at),
                server_private_key=private_key,
            )

            verify_enrollment_proofs(
                challenge=challenge,
                authenticated_member_id=str(authenticated_member_id),
                authorized_team_id=str(authorized_team_id),
                payload=payload,
            )

            proof_hash = calculate_proof_hash(payload)

            now = self._now()

            if now >= row.expires_at:
                raise ChallengeExpiredError("Challenge has expired")

            enrollment = DeviceEnrollment(
                challenge_id=row.challenge_id,
                team_id=row.team_id,
                member_id=row.member_id,
                device_id=row.device_id,
                signing_public_key=row.signing_public_key,
                exchange_public_key=row.exchange_public_key,
                purpose=row.purpose,
                status="pending",
                requested_at=now,
            )

            self.repository.add_enrollment(enrollment)

            row.consumed_at = now
            row.proof_hash = proof_hash
            row.ephemeral_key_reference = None

            self.repository.flush()

            response = self._enrollment_response(enrollment)

            reference_to_delete = reference

            if self.transactional_keys:
                self.key_provider.delete(reference)
                reference_to_delete = None

            self.db.commit()

        except Exception:
            self.db.rollback()
            raise

        if reference_to_delete:
            self.key_provider.delete(reference_to_delete)

        return response

    def get_enrollment_status(
        self,
        *,
        enrollment_id: UUID,
        authenticated_member_id: UUID,
        authorized_team_id: UUID,
    ) -> dict:

        enrollment = self.repository.get_enrollment(enrollment_id)

        if enrollment is None:
            raise EnrollmentNotFoundError("Enrollment not found")

        if (
            enrollment.member_id != authenticated_member_id
            or enrollment.team_id != authorized_team_id
        ):
            raise EnrollmentNotFoundError("Enrollment not found")

        return self._enrollment_response(enrollment)
