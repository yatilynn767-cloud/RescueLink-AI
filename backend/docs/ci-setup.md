# RescueLink-AI Backend Continuous Integration

## Purpose

Backend CI automatically verifies backend changes using
GitHub Actions and the Docker development environment.

## Workflow

.github/workflows/backend-ci.yml

## Triggers

- Push containing backend changes
- Pull requests containing backend changes
- Manual workflow execution
- Changes to the backend CI workflow or root .gitignore

## Environment

- Ubuntu 24.04 GitHub-hosted runner
- Python 3.13 Docker image
- PostgreSQL 17
- PostGIS 3.5
- Temporary Docker network and database volume

## Automated Checks

1. Docker environment verification
2. Docker Compose configuration validation
3. Backend image build
4. Database and backend startup
5. Python dependency verification
6. Non-root backend user verification
7. Alembic migration verification
8. API health verification
9. Isolated test database creation
10. Test database migration
11. Test database safety guard verification
12. Automated backend regression tests
13. Temporary environment cleanup

## Security

The workflow uses read-only repository permissions.

Database passwords and authentication secrets are generated
independently for each CI execution.

No production credentials are required.

The test suite uses rescuelink_test rather than the
development database.

The workflow does not deploy the application.

## View CI Results

1. Open the GitHub repository.
2. Select the Actions tab.
3. Select Backend CI.
4. Open the relevant workflow run.
5. Review the Backend Docker Tests job.

## Manual Execution

Use the Run workflow option when the workflow is available
on the repository default branch and Actions permissions
allow manual execution.

## Failure Handling

Review the failed step and its logs.

Fix the underlying issue before merging backend changes.

Do not disable failing security checks to make CI pass.

## Cleanup

The workflow removes its temporary containers, network,
database volume and generated environment file.

This cleanup is intended only for the temporary CI runner.

## Limitations

This workflow validates development builds and tests.

Production deployment, dependency locking, vulnerability
scanning and required branch protection checks require
additional configuration.

The existing mobile iOS workflow remains unchanged.
