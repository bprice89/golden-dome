"""Poller (connector -> store -> cases) and worker (job queue -> agents). `python -m gd.orchestrator`."""
import logging
import signal
import threading
from datetime import datetime, timedelta, timezone
from typing import Callable

import psycopg

from gd import queue
from gd.config import Settings, load_settings
from gd.connectors.base import AlertConnector
from gd.connectors.wazuh import WazuhConnector
from gd.pipeline.ingest import ingest_findings
from gd.store.db import connect

log = logging.getLogger("gd")
Handler = Callable[[psycopg.Connection, queue.Job], None]


def _with_reconnect(settings: Settings, stop: threading.Event, what: str,
                    body: Callable[[psycopg.Connection], None], retry_s: float = 2) -> None:
    """Run body(conn) until stop; on any error (e.g. Postgres restarted) log, reconnect and carry on."""
    while not stop.is_set():
        try:
            with connect(settings, app=f"gd-{what}") as conn:
                body(conn)
        except Exception:
            log.exception("%s: lost its database connection or crashed; reconnecting", what)
            stop.wait(retry_s)


def run_poller(settings: Settings, stop: threading.Event, connector: AlertConnector | None = None,
               interval_s: float = 15) -> None:
    connector = connector or WazuhConnector(settings.indexer_url, settings.indexer_user, settings.indexer_password)

    def loop(conn: psycopg.Connection) -> None:
        while not stop.is_set():
            try:
                row = conn.execute("SELECT cursor_ts FROM connector_state WHERE name = %s",
                                   (connector.name,)).fetchone()
                since = row["cursor_ts"] if row else datetime.now(timezone.utc) - timedelta(
                    seconds=settings.initial_lookback_s)
                conn.commit()
                new = ingest_findings(conn, connector.poll_alerts(since), settings, source=connector.name)
                if new:
                    log.info("ingested %d alerts", len(new))
            except Exception:
                if conn.broken:
                    raise  # connection gone: reconnect
                conn.rollback()
                log.exception("poll failed")
            stop.wait(interval_s)
    _with_reconnect(settings, stop, "poller", loop)


def run_worker(settings: Settings, handlers: dict[str, Handler], stop: threading.Event,
               idle_s: float = 2) -> None:
    def loop(conn: psycopg.Connection) -> None:
        while not stop.is_set():
            job = queue.claim(conn, list(handlers)) if handlers else None
            conn.commit()  # the claim (and its lease) is durable before work starts
            if not job:
                stop.wait(idle_s)
                continue
            try:
                handlers[job.kind](conn, job)
                queue.complete(conn, job.id)
                conn.commit()
            except Exception as e:
                if conn.broken:
                    raise  # connection gone: the lease expires and the job is reclaimed
                conn.rollback()
                log.exception("job %s failed", job.id)
                queue.fail(conn, job.id, repr(e))
                conn.commit()
    _with_reconnect(settings, stop, "worker", loop)


def default_handlers(settings: Settings) -> dict[str, Handler]:
    from gd.agents.triage import make_handler
    from gd.agents.investigate import make_handler as make_investigate
    from gd.agents.respond import make_handler as make_respond
    from gd.memory import make_embed_handler
    return {"triage": make_handler(settings), "investigate": make_investigate(settings),
            "respond": make_respond(settings), "memory_embed": make_embed_handler(settings)}


def main(handlers: dict[str, Handler] | None = None) -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(threadName)s %(message)s")
    settings, stop = load_settings(), threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    threads = [threading.Thread(target=run_poller, args=(settings, stop), name="poller"),
               threading.Thread(target=run_worker, args=(settings, handlers or default_handlers(settings), stop),
                                name="worker")]
    for t in threads:
        t.start()
    for t in threads:
        t.join()


if __name__ == "__main__":
    main()
