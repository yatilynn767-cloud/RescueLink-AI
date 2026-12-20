# RescueLink-AI Backend Docker Setup

## Purpose

This Docker environment provides an isolated development
environment for the RescueLink-AI backend.

It does not modify the existing Windows PostgreSQL database.

## Requirements

- Docker Desktop
- Docker Compose
- WSL 2 on Windows
- Internet access for the initial image build

## Services

| Service | Technology |
| --- | --- |
| Backend | Python 3.13 and FastAPI |
| Database | PostgreSQL 17 and PostGIS 3.5 |
| Migration | Alembic |

The backend runs as a non-root user.
The database is not exposed to the host network.
Database records are stored in a persistent Docker volume.

## Environment Configuration

Run all commands from the backend directory.

Copy the environment template:

```powershell
Copy-Item .env.docker.example .env.docker
```

Do not overwrite an existing .env.docker file.

Set DATABASE_PASSWORD and AUTH_SECRET_KEY in .env.docker.
Use independently generated secure random values.
The authentication secret must contain at least 32 bytes.

Never commit .env or .env.docker.

## Start the Environment

```powershell
docker compose --env-file .env.docker up -d --build --wait
```

Database migrations run automatically before backend startup.

## API Endpoints

- Backend: http://127.0.0.1:8001/
- Swagger: http://127.0.0.1:8001/docs
- Health: http://127.0.0.1:8001/api/v1/health
- Database health: http://127.0.0.1:8001/api/v1/health/db

## Create a Test Database

Run the following database creation command only once:

```powershell
docker compose --env-file .env.docker exec db psql -U rescuelink_app -d postgres -v ON_ERROR_STOP=1 -c "CREATE DATABASE rescuelink_test OWNER rescuelink_app;"
```

Enable PostGIS:

```powershell
docker compose --env-file .env.docker exec db psql -U rescuelink_app -d rescuelink_test -v ON_ERROR_STOP=1 -c "CREATE EXTENSION IF NOT EXISTS postgis;"
```

Apply migrations:

```powershell
docker compose --env-file .env.docker exec -e APP_ENV=testing -e DATABASE_NAME=rescuelink_test backend python -m alembic upgrade head
```

## Run Automated Tests

```powershell
docker compose --env-file .env.docker exec -e APP_ENV=testing -e DATABASE_NAME=rescuelink_test -e RESCUELINK_DOCKER_TEST=1 backend python -m pytest -q -p no:cacheprovider
```

The test safety guard requires:

- APP_ENV=testing
- DATABASE_NAME=rescuelink_test
- An approved database host
- Explicit Docker opt-in for the Docker database host

## Create a Development Administrator

```powershell
docker compose --env-file .env.docker exec backend python scripts/create_super_admin.py
```

## View Logs

```powershell
docker compose --env-file .env.docker logs --tail 100 backend
```

## Verify Migrations

```powershell
docker compose --env-file .env.docker exec backend python -m alembic current
docker compose --env-file .env.docker exec backend python -m alembic check
```

## Stop the Environment

```powershell
docker compose --env-file .env.docker down
```

This preserves the database volume.

Do not use down -v unless permanent deletion of the
Docker database is explicitly intended.

## Restart the Environment

```powershell
docker compose --env-file .env.docker up -d --wait
```

## Validation Results

- Windows local automated tests: 114 passed
- Docker Linux automated tests: 114 passed
- Backend and database container startup: successful

## Production Limitations

This configuration is intended for development only.

Production deployment requires additional work:

- Least-privilege database accounts
- Production secret management
- HTTPS and reverse proxy configuration
- Dependency and image version locking
- Database backup and recovery procedures
- Distributed rate limiting
- Monitoring and deployment security
- Controlled migration execution

Do not expose this development configuration publicly.
