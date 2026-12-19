from datetime import datetime, timezone
from backend.app.crypto.root_configuration import load_trusted_root, RootConfigurationError
from backend.app.services.trusted_signing_key import TrustedSigningKeyService, TrustedSigningKeyError
from backend.app.services.snapshot_version import SnapshotVersionService
from backend.app.repositories.publication_jobs import PublicationJobRepository
from uuid import UUID

from sqlalchemy import select, or_
from sqlalchemy.orm import Session

from app.api.dependencies import AdminPrincipal
from app.core.errors import APIError
from app.models.administration import RescueTeam

from app.services.authorization import (
    require_team_membership,
    require_admin_scope,
    get_approved_township_ids,
)
from app.services.audit import record_audit
from app.services.idempotency import (
    calculate_request_hash,
    check_idempotency,
    save_idempotency_result,
)

from backend.app.crypto.signing_key_provider import (
    InMemorySigningKeyProvider,
    SigningKeyUnavailableError,
)
from backend.app.models.device_security import (
    RescueDevice,
)
from backend.app.models.credentials import (
    DeviceCredential,
    IssuerKey,
)
from backend.app.models.offline_security import (
    Revocation,
)
from backend.app.repositories.device_security import (
    DeviceSecurityRepository,
)
from backend.app.services.enrollment_status import (
    validate_enrollment_transition,
    validate_decision_reason,
)
from backend.app.services.credential_signing import (
    create_signed_credential,
    CredentialSigningError,
)


class EnrollmentDecisionService:

    def __init__(
        self,
        db: Session,
        key_provider: InMemorySigningKeyProvider,
    ):
        self.db = db
        self.repository = DeviceSecurityRepository(db)
        self.key_provider = key_provider

    def _check_revocation(
        self,
        *,
        team_id: UUID,
        device_id: str,
        issuer_kid: str | None = None,
    ) -> None:

        conditions = [
            Revocation.team_id == team_id,
            Revocation.device_id == device_id,
        ]

        if issuer_kid is not None:
            conditions.append(Revocation.issuer_kid == issuer_kid)

        revoked = self.db.scalar(
            select(Revocation.revocation_id)
            .where(
                or_(*conditions),
                Revocation.effective_at <= datetime.now(timezone.utc),
            )
            .limit(1)
        )

        if revoked is not None:
            raise APIError(
                "DEVICE_REVOKED",
                "Credential issuance is blocked",
                403,
            )

    def _select_issuer_key(self) -> tuple[IssuerKey, int]:

        trusted = TrustedSigningKeyService(
            self.db, load_trusted_root(), self.key_provider
        ).select_key(purpose="credential")
        issuer = self.repository.get_issuer_key(trusted.kid, for_update=True)
        if issuer is None:
            raise TrustedSigningKeyError("Issuer disappeared")
        return issuer, trusted.valid_until_ms

    def _verify_enrollment_record(
        self,
        enrollment,
    ) -> None:

        challenge = self.repository.get_challenge(enrollment.challenge_id)

        if (
            challenge is None
            or challenge.consumed_at is None
            or challenge.proof_hash is None
            or challenge.device_id != enrollment.device_id
            or challenge.team_id != enrollment.team_id
            or challenge.member_id != enrollment.member_id
            or challenge.purpose != enrollment.purpose
            or challenge.signing_public_key != enrollment.signing_public_key
            or challenge.exchange_public_key != enrollment.exchange_public_key
        ):
            raise APIError(
                "INVALID_TRANSITION",
                "Verified enrollment required",
                409,
            )

    def _register_device(
        self,
        enrollment,
    ) -> RescueDevice:

        device = self.repository.get_device(
            enrollment.device_id,
            for_update=True,
        )

        if device is None:

            if enrollment.purpose != "enroll":
                raise APIError(
                    "INVALID_TRANSITION",
                    "Unknown device cannot renew",
                    409,
                )

            device = RescueDevice(
                device_id=enrollment.device_id,
                team_id=enrollment.team_id,
                member_id=enrollment.member_id,
                signing_public_key=(enrollment.signing_public_key),
                exchange_public_key=(enrollment.exchange_public_key),
                device_status="active",
            )

            return self.repository.add_device(device)

        if device.device_status != "active":
            raise APIError(
                "DEVICE_REVOKED",
                "Device is not active",
                403,
            )

        if (
            device.team_id != enrollment.team_id
            or device.member_id != enrollment.member_id
            or device.signing_public_key != enrollment.signing_public_key
            or device.exchange_public_key != enrollment.exchange_public_key
        ):
            raise APIError(
                "FORBIDDEN",
                "Device identity mismatch",
                403,
            )

        if enrollment.purpose != "renew":
            raise APIError(
                "INVALID_TRANSITION",
                "Device already registered",
                409,
            )

        return device

    def decide(
        self,
        *,
        admin: AdminPrincipal,
        enrollment_id: UUID,
        idempotency_key: UUID,
        payload: dict,
    ) -> dict:

        try:

            if not isinstance(payload, dict) or set(payload) != {"decision", "reason"}:
                raise APIError(
                    "INVALID_REQUEST",
                    "Invalid decision fields",
                    400,
                )

            decision = payload["decision"]

            if decision not in (
                "approved",
                "rejected",
            ):
                raise APIError(
                    "INVALID_REQUEST",
                    "Invalid decision",
                    400,
                )

            try:
                reason = validate_decision_reason(payload["reason"])
            except ValueError:
                raise APIError(
                    "INVALID_REQUEST",
                    "Invalid decision reason",
                    400,
                ) from None

            locks = SnapshotVersionService(self.db)
            for kind in ("trust", "revocation", "directory"):
                locks.acquire_lock(kind)

            enrollment = self.repository.get_enrollment(
                enrollment_id,
                for_update=True,
            )

            if enrollment is None:
                raise APIError(
                    "NOT_FOUND",
                    "Enrollment not found",
                    404,
                )

            team = self.db.scalar(
                select(RescueTeam)
                .where(RescueTeam.team_id == enrollment.team_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )

            if team is None:
                raise APIError(
                    "NOT_FOUND",
                    "Team not found",
                    404,
                )

            coverage = get_approved_township_ids(
                self.db,
                enrollment.team_id,
            )

            require_admin_scope(
                self.db,
                admin,
                coverage,
            )

            require_team_membership(
                self.db,
                enrollment.member_id,
                enrollment.team_id,
            )

            operation = "device_enrollment_decision"

            request_hash = calculate_request_hash(
                {
                    "enrollment_id": str(enrollment_id),
                    "decision": decision,
                    "reason": payload["reason"],
                }
            )

            identity = {
                "actor_type": "admin",
                "actor_id": admin.admin_id,
                "operation": operation,
                "idempotency_key": idempotency_key,
                "request_hash": request_hash,
            }

            previous = check_idempotency(
                self.db,
                **identity,
            )

            if previous is not None:

                if enrollment.status == "approved":
                    credential = self.repository.get_credential_by_enrollment(
                        enrollment_id
                    )

                    if credential is None:
                        raise APIError(
                            "INTERNAL_ERROR",
                            "Credential unavailable",
                            500,
                        )

                    self._check_revocation(
                        team_id=enrollment.team_id,
                        device_id=enrollment.device_id,
                        issuer_kid=credential.issuer_kid,
                    )

                    revoked_credential = self.db.scalar(
                        select(Revocation.revocation_id).where(
                            Revocation.credential_id == credential.credential_id,
                            Revocation.effective_at <= datetime.now(timezone.utc),
                        )
                    )

                    if revoked_credential is not None:
                        raise APIError(
                            "DEVICE_REVOKED",
                            "Credential revoked",
                            403,
                        )

                response = {
                    "enrollment_id": str(enrollment_id),
                    "status": enrollment.status,
                    "credential_id": str(credential.credential_id) if enrollment.status == "approved" else None,
                }

                self.db.commit()

                return response

            try:
                validate_enrollment_transition(
                    enrollment.status,
                    decision,
                )
            except ValueError:
                raise APIError(
                    "INVALID_TRANSITION",
                    "Enrollment already decided",
                    409,
                ) from None

            self._verify_enrollment_record(enrollment)

            credential_jws = None
            credential_id = None

            if decision == "approved":

                if not coverage:
                    raise APIError(
                        "FORBIDDEN",
                        "Approved coverage required",
                        403,
                    )

                self._check_revocation(
                    team_id=enrollment.team_id,
                    device_id=enrollment.device_id,
                )

                device = self._register_device(enrollment)

                issuer_key, trusted_until_ms = self._select_issuer_key()

                self._check_revocation(
                    team_id=enrollment.team_id,
                    device_id=enrollment.device_id,
                    issuer_kid=issuer_key.kid,
                )

                signed = create_signed_credential(
                    team_id=team.team_id,
                    organization_name=(team.organization_name),
                    device_id=device.device_id,
                    signing_public_key=(device.signing_public_key),
                    exchange_public_key=(device.exchange_public_key),
                    coverage_township_ids=coverage,
                    issuer_key=issuer_key,
                    key_provider=self.key_provider,
                )

                # Never issue a credential extending beyond root-authorized validity.
                if signed.claims["expires_at_ms"] > trusted_until_ms:
                    raise TrustedSigningKeyError("Credential exceeds trusted validity")

                credential = DeviceCredential(
                    credential_id=signed.credential_id,
                    device_id=device.device_id,
                    enrollment_id=enrollment_id,
                    issuer_kid=signed.issuer_kid,
                    credential_jws=(signed.credential_jws),
                    claims=signed.claims,
                    issued_at=signed.issued_at,
                    not_before=signed.not_before,
                    expires_at=signed.expires_at,
                )

                self.repository.add_credential(credential)
                PublicationJobRepository(self.db).enqueue(snapshot_type="directory")

                credential_id = str(signed.credential_id)

                credential_jws = signed.credential_jws

                record_audit(
                    self.db,
                    actor_type="admin",
                    actor_id=admin.admin_id,
                    action=(
                        "credential.renewed"
                        if enrollment.purpose == "renew"
                        else "credential.issued"
                    ),
                    target_type="credential",
                    target_id=credential_id,
                    reason=reason,
                    metadata={
                        "team_id": str(team.team_id),
                        "device_id": device.device_id,
                        "issuer_kid": signed.issuer_kid,
                    },
                )

            enrollment.status = decision

            enrollment.decided_at = datetime.now(timezone.utc)

            enrollment.decided_by = admin.admin_id
            enrollment.decision_reason = reason

            self.repository.flush()

            record_audit(
                self.db,
                actor_type="admin",
                actor_id=admin.admin_id,
                action=f"device_enrollment.{decision}",
                target_type="device_enrollment",
                target_id=str(enrollment_id),
                reason=reason,
                metadata={
                    "team_id": str(enrollment.team_id),
                    "device_id": enrollment.device_id,
                    "credential_id": credential_id,
                },
            )

            response = {
                "enrollment_id": str(enrollment_id),
                "status": decision,
                "credential_id": credential_id,
            }

            save_idempotency_result(
                self.db,
                **identity,
                response_status=200,
                response_body=response,
            )

            self.db.commit()

            return response

        except (
            CredentialSigningError,
            SigningKeyUnavailableError,
            TrustedSigningKeyError,
            RootConfigurationError,
        ):
            self.db.rollback()

            raise APIError(
                "ISSUER_UNAVAILABLE",
                "Credential signing unavailable",
                503,
            ) from None

        except Exception:
            self.db.rollback()
            raise
