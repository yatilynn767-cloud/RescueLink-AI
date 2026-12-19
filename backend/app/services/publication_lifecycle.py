import logging

from collections.abc import Callable
from contextlib import asynccontextmanager

from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from backend.app.crypto.root_configuration import (
    load_trusted_root,
)

from backend.app.crypto.signing_context import (
    signing_key_provider,
)

from backend.app.services.publication_worker import (
    PublicationWorker,
    PublicationWorkerError,
)

logger = logging.getLogger(__name__)


def create_publication_worker(
    *,
    session_factory: Callable[[], Session],
) -> PublicationWorker:

    trusted_root = load_trusted_root()

    return PublicationWorker(
        session_factory=session_factory,
        trusted_root=trusted_root,
        key_provider=signing_key_provider,
        poll_interval_seconds=30,
        batch_limit=100,
    )


@asynccontextmanager
async def publication_worker_lifecycle(
    *,
    session_factory: Callable[[], Session],
):

    worker = create_publication_worker(
        session_factory=session_factory,
    )

    started = worker.start()

    if not started:

        raise PublicationWorkerError("Publication worker already running")

    logger.info("Publication worker lifecycle initialized")

    try:

        yield worker

    finally:

        stopped = await run_in_threadpool(
            worker.stop,
            timeout_seconds=30,
        )

        if not stopped:

            raise PublicationWorkerError("Publication worker failed to stop")

        logger.info("Publication worker lifecycle closed")
