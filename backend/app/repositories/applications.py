
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.administration import (
    TeamApplication,
    ApplicationTownship,
    TeamVerificationReview,
    RescueTeam,
)


def create_application(
    db: Session,
    *,
    organization_name: str,
    contact_person: str,
    contact_email: str,
    contact_phone: str,
    township_ids: tuple[str, ...],
) -> TeamApplication:

    application = TeamApplication(
        organization_name=organization_name,
        contact_person=contact_person,
        contact_email=contact_email,
        contact_phone=contact_phone,
        status="pending",
    )

    db.add(application)
    db.flush()

    for township_id in township_ids:

        db.add(
            ApplicationTownship(
                application_id=application.application_id,
                township_id=township_id,
            )
        )

    db.flush()

    return application


def get_application(
    db: Session,
    application_id: UUID,
    *,
    for_update: bool = False,
) -> TeamApplication | None:

    statement = select(TeamApplication).where(
        TeamApplication.application_id
        == application_id
    )

    if for_update:
        statement = statement.with_for_update()

    statement = statement.execution_options(
        populate_existing=True
    )

    return db.scalar(statement)


def get_requested_township_ids(
    db: Session,
    application_id: UUID,
) -> tuple[str, ...]:

    statement = (
        select(ApplicationTownship.township_id)
        .where(
            ApplicationTownship.application_id
            == application_id
        )
        .order_by(
            ApplicationTownship.township_id
        )
    )

    return tuple(
        db.scalars(statement).all()
    )


def list_applications(
    db: Session,
    *,
    status: str | None = None,
) -> list[TeamApplication]:

    statement = select(TeamApplication)

    if status is not None:

        statement = statement.where(
            TeamApplication.status == status
        )

    statement = statement.order_by(
        TeamApplication.submitted_at.desc(),
        TeamApplication.application_id,
    )

    return list(
        db.scalars(statement).all()
    )


def get_application_reviews(
    db: Session,
    application_id: UUID,
) -> list[TeamVerificationReview]:

    statement = (
        select(TeamVerificationReview)
        .where(
            TeamVerificationReview.application_id
            == application_id
        )
        .order_by(
            TeamVerificationReview.reviewed_at
        )
    )

    return list(
        db.scalars(statement).all()
    )


def get_team_by_application(
    db: Session,
    application_id: UUID,
) -> RescueTeam | None:

    return db.scalar(
        select(RescueTeam).where(
            RescueTeam.application_id
            == application_id
        )
    )
