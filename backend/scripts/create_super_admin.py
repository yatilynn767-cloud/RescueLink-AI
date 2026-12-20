
from getpass import getpass

from email_validator import (
    validate_email,
    EmailNotValidError,
)
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.core.security import hash_password
from app.db.session import SessionLocal
from app.models.administration import AdminUser


def main():

    print("RescueLink-AI Super Admin Setup")
    print("-" * 40)

    email = input("Admin email: ").strip().lower()
    display_name = input("Display name: ").strip()

    try:
        email = validate_email(
            email,
            check_deliverability=False,
        ).normalized.lower()

    except EmailNotValidError:
        print("Invalid email address.")
        return

    if not display_name or len(display_name) > 200:
        print("Invalid display name.")
        return

    password = getpass("Password: ")
    confirm = getpass("Confirm password: ")

    if password != confirm:
        print("Passwords do not match.")
        return

    if not 12 <= len(password) <= 1024:
        print("Password must contain 12-1024 characters.")
        return

    with SessionLocal() as db:

        existing = db.scalar(
            select(AdminUser).where(
                AdminUser.email == email
            )
        )

        if existing is not None:
            print("Account already exists.")
            return

        admin = AdminUser(
            email=email,
            display_name=display_name,
            password_hash=hash_password(password),
            role="super_admin",
            is_active=True,
        )

        try:
            db.add(admin)
            db.commit()

        except IntegrityError:
            db.rollback()
            print("Account could not be created.")
            return

        print("-" * 40)
        print("Super admin created successfully.")
        print(f"Admin ID: {admin.admin_id}")
        print(f"Email: {admin.email}")
        print(f"Role: {admin.role}")


if __name__ == "__main__":
    main()
