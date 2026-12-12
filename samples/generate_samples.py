#!/usr/bin/env python3
"""Generate sample incident logs, each with one planted root cause.

Run:  python3 samples/generate_samples.py

Every file is a realistic mix of normal traffic ("noise"), one planted root
cause, the symptoms that follow from it, and one red herring. The answer key
is written to expected.json so the analyzer can be scored against it.

The output is deterministic (fixed random seeds): running this again produces
identical files.
"""
from __future__ import annotations

import json
import random
import string
from datetime import datetime, timedelta
from pathlib import Path

OUT = Path(__file__).parent


def at(day: datetime, hms: str) -> datetime:
    """at(day, "10:14:02") -> that time on that day."""
    h, m, s = map(int, hms.split(":"))
    return day.replace(hour=h, minute=m, second=s)


def secs(n: float) -> timedelta:
    return timedelta(seconds=n)


class LogBuilder:
    """Collects log events in any order, then writes them sorted by time."""

    def __init__(self, seed: int):
        self.rng = random.Random(seed)
        self.events: list[tuple[datetime, int, str]] = []

    # ---- helpers -----------------------------------------------------------

    def add(self, ts: datetime, text: str) -> None:
        # The running index keeps lines with the same timestamp in insert order.
        self.events.append((ts, len(self.events), text))

    def rand_ts(self, start: datetime, end: datetime) -> datetime:
        span = (end - start).total_seconds()
        return start + secs(self.rng.uniform(0, span))

    def spread(self, start: datetime, end: datetime, per_second: float):
        """Random timestamps between start and end, at an average rate."""
        n = int((end - start).total_seconds() * per_second)
        return sorted(self.rand_ts(start, end) for _ in range(n))

    def every(self, start: datetime, end: datetime, step: float, jitter: float = 0.0):
        """Regular timestamps (e.g. a monitor that reports every 30s)."""
        ts = start
        while ts < end:
            yield ts + secs(self.rng.uniform(0, jitter))
            ts += secs(step)

    def rid(self) -> str:
        return "req-" + "".join(self.rng.choices("0123456789abcdef", k=8))

    def ip(self) -> str:
        return f"203.0.113.{self.rng.randint(1, 254)}"  # documentation-only range

    def fake_token(self) -> str:
        """A JWT-shaped string. Not a real credential: it exists so the
        analyzer's secret redaction has something to catch."""
        chars = string.ascii_letters + string.digits
        body = "".join(self.rng.choices(chars, k=24))
        sig = "".join(self.rng.choices(chars, k=16))
        return f"eyJhbGciOiJIUzI1NiJ9.{body}.{sig}"

    # ---- log formats -------------------------------------------------------

    def app(self, ts: datetime, level: str, service: str, msg: str) -> None:
        """Python-style application log line."""
        ms = ts.microsecond // 1000
        self.add(ts, f"{ts:%Y-%m-%d %H:%M:%S},{ms:03d} {level:<5} [{service}] {msg}")

    def traceback(self, ts, service, headline, frames, exception) -> None:
        """An ERROR line followed by a multi-line Python stack trace."""
        ms = ts.microsecond // 1000
        lines = [
            f"{ts:%Y-%m-%d %H:%M:%S},{ms:03d} ERROR [{service}] {headline}",
            "Traceback (most recent call last):",
        ]
        for file, lineno, func, code in frames:
            lines.append(f'  File "{file}", line {lineno}, in {func}')
            lines.append(f"    {code}")
        lines.append(exception)
        self.add(ts, "\n".join(lines))

    def nginx_access(self, ts, method, path, status, size, rt, urt="-", ip=None) -> None:
        ip = ip or self.ip()
        self.add(
            ts,
            f'{ip} - - [{ts:%d/%b/%Y:%H:%M:%S} +0000] "{method} {path} HTTP/1.1" '
            f'{status} {size} "-" "Mozilla/5.0" rt={rt:.3f} urt={urt}',
        )

    def nginx_error(self, ts, level, msg) -> None:
        self.add(ts, f"{ts:%Y/%m/%d %H:%M:%S} [{level}] 31#31: {msg}")

    def syslog(self, ts, host, proc, msg) -> None:
        # Classic syslog: no year, day padded with a space.
        self.add(ts, f"{ts:%b} {ts.day:>2} {ts:%H:%M:%S} {host} {proc}: {msg}")

    def postgres(self, ts, pid, level, msg) -> None:
        ms = ts.microsecond // 1000
        self.add(ts, f"{ts:%Y-%m-%d %H:%M:%S}.{ms:03d} UTC [{pid}] {level}:  {msg}")

    # ---- normal traffic ----------------------------------------------------

    def noise(self, start, end, service, per_second, paths) -> None:
        """Healthy background activity: requests, cache hits, health checks,
        a few harmless warnings, and some PII/secrets for redaction tests."""
        rng = self.rng
        for ts in self.spread(start, end, per_second):
            r = rng.random()
            if r < 0.70:
                path = rng.choice(paths).format(id=rng.randint(1000, 9999))
                method = "POST" if path.count("/") == 2 and rng.random() < 0.3 else "GET"
                status = rng.choices([200, 201, 204, 304, 404], [90, 3, 2, 3, 2])[0]
                self.app(ts, "INFO", service,
                         f"{method} {path} {status} {rng.randint(3, 180)}ms "
                         f"request_id={self.rid()} client={self.ip()}")
            elif r < 0.85:
                self.app(ts, "DEBUG", service,
                         f"cache hit key=item:{rng.randint(1000, 9999)} ttl={rng.randint(5, 300)}s")
            elif r < 0.93:
                self.app(ts, "INFO", service, "GET /healthz 200 1ms")
            elif r < 0.96:
                self.app(ts, "INFO", service,
                         f"user login ok email=user{rng.randint(1, 5000)}@example.com ip={self.ip()}")
            elif r < 0.98:
                self.app(ts, "DEBUG", service,
                         f"outbound headers: Authorization: Bearer {self.fake_token()} "
                         f"X-Request-Id: {self.rid()}")
            elif r < 0.995:
                self.app(ts, "WARN", service,
                         f"deprecated header X-Legacy-Auth used by client {self.ip()}")
            else:
                self.app(ts, "WARN", service,
                         f"cache miss ratio high: {rng.randint(31, 48)}% over last 60s")

    # ---- output ------------------------------------------------------------

    def write(self, name: str) -> int:
        self.events.sort(key=lambda e: (e[0], e[1]))
        text = "\n".join(e[2] for e in self.events) + "\n"
        path = OUT / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return text.count("\n")


# =============================================================================
# 1. Database connection pool exhausted by a leaking background job
# =============================================================================
def db_pool_exhaustion() -> int:
    b = LogBuilder(1)
    rng = b.rng
    day = datetime(2026, 12, 2)
    start, end = at(day, "10:00:00"), at(day, "10:30:00")
    svc = "payments-api"

    b.noise(start, end, svc, 2.0, ["/api/charge", "/api/payments/{id}", "/api/refunds/{id}"])
    b.noise(start, end, "checkout-web", 0.5, ["/checkout", "/cart/{id}"])

    # Red herring: two isolated network blips, long before and unrelated.
    for ts in (at(day, "10:03:41"), at(day, "10:11:07")):
        b.app(ts, "WARN", svc, "network: 1 TCP retransmit to db-primary 10.0.3.12:5432")

    # PLANTED CAUSE: a job starts taking connections and never gives them back.
    job_start = at(day, "10:08:00")
    first_error = at(day, "10:14:02")
    fixed = at(day, "10:26:30")
    b.app(job_start, "INFO", svc, "scheduler: starting job refund_export batch_size=5000")
    for chunk, ts in enumerate(b.every(job_start + secs(5), first_error, 12), start=1):
        b.app(ts, "INFO", svc,
              f"refund_export: chunk {chunk} started conn_id={7000 + chunk}")

    # The pool monitor shows the pool filling up before anything fails.
    steps = list(b.every(at(day, "10:09:00"), first_error, 20))
    for i, ts in enumerate(steps):
        used = min(20, 12 + i)
        overflow = max(0, min(10, i - 5))
        held = int((ts - job_start).total_seconds())
        b.app(ts, "WARN", svc,
              f"db pool usage high: checked_out={used} size=20 overflow={overflow}/10 "
              f"longest_held_by=refund_export held_for={held}s")
    for ts in b.every(first_error, fixed, 20):
        held = int((ts - job_start).total_seconds())
        b.app(ts, "WARN", svc,
              f"db pool usage high: checked_out=20 size=20 overflow=10/10 "
              f"waiting={rng.randint(8, 60)} longest_held_by=refund_export held_for={held}s")

    # Symptoms: timeouts, retries, and checkout failures downstream.
    frames = [
        ("/app/payments/api/charge.py", 88, "create_charge", "with db.session() as session:"),
        ("/app/payments/db.py", 41, "session", "conn = engine.connect()"),
        ("/usr/local/lib/python3.12/site-packages/sqlalchemy/pool/impl.py", 177, "_do_get",
         "raise exc.TimeoutError("),
    ]
    exc = ("sqlalchemy.exc.TimeoutError: QueuePool limit of size 20 overflow 10 reached, "
           "connection timed out, timeout 30.00 (Background on this error at: "
           "https://sqlalche.me/e/20/3o7r)")
    times = [first_error] + b.spread(first_error, fixed, 1.0)
    for i, ts in enumerate(times):
        r = b.rid()
        if i % 10 == 0:
            b.traceback(ts, svc, f"db timeout after 30s request_id={r}", frames, exc)
        else:
            b.app(ts, "ERROR", svc, f"db timeout after 30s request_id={r}")
        b.app(ts + secs(0.2), "WARN", svc,
              f"retry {rng.randint(1, 3)} of 3 for POST /api/charge request_id={r}")
        if rng.random() < 0.6:
            b.app(ts + secs(1.5), "ERROR", "checkout-web",
                  f"checkout 500 response from payments-api request_id={r} "
                  f"order_id={rng.randint(100000, 999999)}")

    # Recovery.
    b.app(fixed, "INFO", svc, "scheduler: job refund_export cancelled by admin")
    b.app(fixed + secs(2), "INFO", svc, "db pool: 30 connections returned to pool")
    b.app(fixed + secs(20), "INFO", svc, "db pool usage normal: checked_out=6 size=20 overflow=0/10")
    return b.write("01_db_pool_exhaustion.log")


# =============================================================================
# 2. Bad deploy: new release reads a field that old clients do not send
# =============================================================================
def bad_deploy_keyerror() -> int:
    b = LogBuilder(2)
    rng = b.rng
    day = datetime(2026, 12, 5)
    start, end = at(day, "14:00:00"), at(day, "14:25:00")
    svc = "order-service"

    b.noise(start, end, svc, 2.0, ["/api/orders", "/api/orders/{id}", "/api/cart/{id}"])
    b.noise(start, end, "api-gateway", 0.6, ["/api/orders", "/api/products/{id}"])

    # Red herring: slow redis shortly BEFORE the deploy, which then clears up.
    for ts in b.every(at(day, "14:00:20"), at(day, "14:01:50"), 25, 5):
        b.app(ts, "WARN", svc,
              f"redis latency high: {rng.randint(90, 160)}ms on GET session:{rng.randint(1000, 9999)}")

    # PLANTED CAUSE: the deploy.
    deploy = at(day, "14:02:10")
    rollback = at(day, "14:19:30")
    b.app(deploy, "INFO", "deployer",
          "release v2.4.1 (commit 9f3c2ab) rolling out to order-service, replacing v2.4.0")
    for i in range(4):
        b.app(deploy + secs(3 + i * 4), "INFO", svc,
              f"worker {i + 1}/4 restarted on version v2.4.1 pid={rng.randint(2000, 9000)}")
    b.app(deploy + secs(20), "INFO", "deployer",
          "release v2.4.1 rollout complete, health checks passing")

    # Symptoms: only some requests fail (older mobile clients), so it is a
    # partial outage and normal traffic keeps flowing around it.
    frames = [
        ("/app/order_service/api/orders.py", 142, "create_order",
         "total = pricing.compute_total(order)"),
        ("/app/order_service/pricing.py", 88, "compute_total",
         'rate = FX_RATES[order["currency"]]'),
    ]
    for i, ts in enumerate(b.spread(deploy + secs(21), rollback, 0.9)):
        r = b.rid()
        if i % 6 == 0:
            b.traceback(ts, svc, f"unhandled exception in POST /api/orders request_id={r}",
                        frames, "KeyError: 'currency'")
        else:
            b.app(ts, "ERROR", svc,
                  f"unhandled exception in POST /api/orders: KeyError: 'currency' request_id={r}")
        b.app(ts + secs(0.05), "ERROR", "api-gateway",
              f"upstream order-service returned 500 for POST /api/orders request_id={r} "
              f"client=legacy-mobile/3.{rng.randint(0, 4)}")
    for ts in b.every(at(day, "14:04:00"), rollback, 60):
        b.app(ts, "WARN", "api-gateway",
              f"error rate {rng.randint(34, 42)}% on POST /api/orders over last 60s (threshold 5%)")

    # Recovery.
    b.app(rollback, "INFO", "deployer",
          "rollback started: order-service v2.4.1 -> v2.4.0 (triggered by oncall)")
    b.app(rollback + secs(25), "INFO", "deployer",
          "rollback complete, order-service running v2.4.0")
    return b.write("02_bad_deploy_keyerror.log")


# =============================================================================
# 3. nginx 502s: upstream app killed by the kernel for running out of memory
#    (three different log formats mixed in one file)
# =============================================================================
def nginx_502_oom() -> int:
    b = LogBuilder(3)
    rng = b.rng
    day = datetime(2026, 12, 8)
    start, end = at(day, "21:30:00"), at(day, "21:55:00")
    svc = "catalog-api"
    paths = ["/api/products/{id}", "/api/products/{id}/thumbnail", "/api/search", "/"]

    kills = [at(day, "21:41:17"), at(day, "21:46:40"), at(day, "21:51:05")]
    boot = secs(50)  # the app takes 50s to come back after each kill
    pids = [4121, 5310, 5977, 6402]
    config_fix = at(day, "21:52:30")

    def is_down(ts: datetime) -> bool:
        return any(k <= ts < k + boot for k in kills)

    # nginx in front: 200s while the app is up, 502s while it is down.
    conn = 4800
    for ts in b.spread(start, end, 2.5):
        path = rng.choice(paths).format(id=rng.randint(1000, 9999))
        conn += rng.randint(1, 4)
        if is_down(ts):
            ip = b.ip()
            b.nginx_error(
                ts, "error",
                f"*{conn} connect() failed (111: Connection refused) while connecting to "
                f'upstream, client: {ip}, server: shop.example.com, request: "GET {path} '
                f'HTTP/1.1", upstream: "http://10.0.2.15:8000{path}", host: "shop.example.com"')
            b.nginx_access(ts, "GET", path, 502, 157, 0.001, ip=ip)
        else:
            urt = rng.uniform(0.004, 0.25)
            b.nginx_access(ts, "GET", path, 200, rng.randint(300, 48000), urt + 0.001, f"{urt:.3f}")

    # Red herring: a bot probing for files that do not exist (noisy but harmless).
    for ts in b.spread(at(day, "21:36:00"), at(day, "21:39:00"), 0.35):
        probe = rng.choice(["/wp-login.php", "/.env", "/admin.php", "/phpmyadmin/", "/.git/config"])
        b.nginx_access(ts, "GET", probe, 404, 153, 0.000, ip="198.51.100.23")

    # The app's own log, only while it is running.
    up = [(start, kills[0])]
    up += [(kills[i] + boot, kills[i + 1]) for i in range(2)]
    up += [(kills[2] + boot, end)]
    for a, z in up:
        b.noise(a, z, svc, 0.8, paths)

    # PLANTED CAUSE: memory climbs with an unbounded cache until the kernel
    # kills the process. Then it restarts and does the same thing again.
    for i, kill in enumerate(kills):
        grow_from = at(day, "21:31:00") if i == 0 else kills[i - 1] + boot
        total = (kill - grow_from).total_seconds()
        for ts in b.every(grow_from + secs(20), kill, 30):
            frac = (ts - grow_from).total_seconds() / total
            rss = 0.9 + 1.1 * frac
            if rss < 1.2:
                continue
            b.app(ts, "WARN", svc,
                  f"worker memory high: pid={pids[i]} rss={rss:.2f}GB limit=2.00GB "
                  f"thumbnail_cache_entries={int(rss * 30000)}")

        uptime = 84211.332104 + (kill - kills[0]).total_seconds()
        b.syslog(kill, "app-01", "kernel",
                 f"[{uptime:.6f}] gunicorn invoked oom-killer: "
                 "gfp_mask=0x100cca(GFP_HIGHUSER_MOVABLE), order=0, oom_score_adj=0")
        b.syslog(kill, "app-01", "kernel",
                 f"[{uptime + 0.17:.6f}] Out of memory: Killed process {pids[i]} (gunicorn) "
                 "total-vm:2811340kB, anon-rss:2064120kB, file-rss:0kB, shmem-rss:0kB, "
                 "UID:1000 pgtables:4312kB oom_score_adj:0")
        b.syslog(kill, "app-01", "systemd[1]",
                 "catalog-api.service: Main process exited, code=killed, status=9/KILL")
        b.syslog(kill, "app-01", "systemd[1]", "catalog-api.service: Failed with result 'signal'.")
        b.syslog(kill + secs(5), "app-01", "systemd[1]",
                 f"catalog-api.service: Scheduled restart job, restart counter is at {i + 1}.")
        b.syslog(kill + secs(5), "app-01", "systemd[1]",
                 "Started catalog-api.service - Catalog API (gunicorn).")
        b.app(kill + secs(6), "INFO", svc, f"gunicorn starting, master pid={pids[i + 1]}")
        b.app(kill + secs(7), "INFO", svc, "warming thumbnail cache from disk")
        b.app(kill + boot, "INFO", svc,
              f"gunicorn ready: 4 workers listening on 0.0.0.0:8000 pid={pids[i + 1]}")

    # Recovery: someone caps the cache.
    b.app(config_fix, "INFO", svc,
          "config reload: THUMBNAIL_CACHE_MAX_ENTRIES=5000 (was unlimited)")
    for ts in b.every(config_fix + secs(30), end, 60):
        b.app(ts, "INFO", svc,
              f"worker memory stable: pid={pids[3]} rss=0.{rng.randint(58, 66)}GB limit=2.00GB "
              "thumbnail_cache_entries=5000")
    return b.write("03_nginx_502_oom.log")


# =============================================================================
# 4. Disk full: backups are never cleaned up, the volume fills, the DB crashes
#    (the MOST FREQUENT error here is a symptom, not the cause)
# =============================================================================
def disk_full() -> int:
    b = LogBuilder(4)
    rng = b.rng
    day = datetime(2026, 12, 10)
    start, end = at(day, "03:00:00"), at(day, "03:30:00")
    svc = "upload-service"

    b.noise(start, end, svc, 1.5, ["/api/uploads", "/api/uploads/{id}", "/api/files/{id}"])

    # Red herring: a routine certificate renewal at the same hour.
    b.app(at(day, "03:05:00"), "INFO", "cert-manager",
          "certificate for uploads.example.com renewed, notAfter=Mar 10 2027")

    # PLANTED CAUSE: the nightly backup keeps every old dump.
    full = at(day, "03:12:40")
    fixed = at(day, "03:24:10")
    b.app(start, "INFO", "backup-job",
          "nightly backup started: pg_dump -> /var/lib/data/backups/dump_20261210.sql.gz")
    b.app(start + secs(1), "WARN", "backup-job",
          "retention cleanup skipped: BACKUP_RETENTION_DAYS not set, "
          "keeping 41 existing dumps (187.3 GB)")
    for i, ts in enumerate(b.every(start + secs(60), full, 60), start=1):
        b.app(ts, "INFO", "backup-job", f"pg_dump progress: {i * 2.1:.1f} GB written")

    # The disk monitor warns for ten minutes before anything breaks.
    for i, ts in enumerate(b.every(at(day, "03:02:30"), full, 60)):
        pct = min(99, 90 + i)
        free = max(0.4, 22.0 - i * 2.1)
        b.app(ts, "WARN", "node-monitor",
              f"disk usage /var/lib/data {pct}% (free {free:.1f} GB)")
    for ts in b.every(full + secs(20), fixed, 60):
        b.app(ts, "ERROR", "node-monitor", "disk usage /var/lib/data 100% (free 0.0 GB)")

    # First failures: writes to the full disk.
    b.app(full, "ERROR", "backup-job",
          "pg_dump failed: could not write to output file: No space left on device")
    pg_crash = full + secs(3)
    b.postgres(pg_crash, 812, "PANIC",
               'could not write to file "pg_wal/xlogtemp.812": No space left on device')
    b.postgres(pg_crash + secs(0.3), 1, "LOG",
               "server process (PID 812) was terminated by signal 6: Aborted")
    b.postgres(pg_crash + secs(0.4), 1, "LOG", "terminating any other active server processes")
    b.postgres(pg_crash + secs(1.2), 1, "LOG",
               "all server processes terminated; reinitializing")
    for ts in b.every(pg_crash + secs(6), fixed, 10):
        b.postgres(ts, 1, "FATAL",
                   'could not write lock file "postmaster.pid": No space left on device')

    upload_frames = [
        ("/app/uploads/api/upload.py", 57, "save_upload",
         "storage.write(dest_path, request.stream)"),
        ("/app/uploads/storage.py", 23, "write", "out.write(chunk)"),
    ]
    for i, ts in enumerate(b.spread(full + secs(1), fixed, 0.3)):
        r = b.rid()
        if i % 5 == 0:
            b.traceback(ts, svc, f"failed to save upload request_id={r}", upload_frames,
                        "OSError: [Errno 28] No space left on device")
        else:
            b.app(ts, "ERROR", svc,
                  f"failed to save upload: OSError: [Errno 28] No space left on device "
                  f"request_id={r}")

    # Knock-on symptom, and the loudest line in the file: the app cannot
    # reach the crashed database.
    db_frames = [
        ("/app/uploads/api/files.py", 31, "get_file", "row = db.fetch_one(QUERY, file_id)"),
        ("/app/uploads/db.py", 18, "fetch_one", "conn = psycopg2.connect(DSN)"),
    ]
    db_exc = ('psycopg2.OperationalError: connection to server at "10.0.3.12", port 5432 '
              "failed: Connection refused")
    for i, ts in enumerate(b.spread(pg_crash + secs(2), fixed + secs(20), 1.2)):
        r = b.rid()
        if i % 12 == 0:
            b.traceback(ts, svc, f"database unavailable request_id={r}", db_frames, db_exc)
        else:
            b.app(ts, "ERROR", svc,
                  f"database unavailable: connection to server at 10.0.3.12:5432 failed: "
                  f"Connection refused request_id={r}")

    # Recovery.
    b.app(fixed, "INFO", "ops",
          "removed 38 old dumps from /var/lib/data/backups, freed 173.2 GB")
    b.postgres(fixed + secs(18), 1, "LOG", "database system was not properly shut down; "
               "automatic recovery in progress")
    b.postgres(fixed + secs(20), 1, "LOG", "database system is ready to accept connections")
    b.app(fixed + secs(40), "INFO", "node-monitor",
          "disk usage /var/lib/data 31% (free 172.8 GB)")
    return b.write("04_disk_full.log")


# =============================================================================
# 5. Expired TLS certificate on an internal dependency (spans midnight)
# =============================================================================
def tls_cert_expired() -> int:
    b = LogBuilder(5)
    rng = b.rng
    d1, d2 = datetime(2026, 12, 14), datetime(2026, 12, 15)
    start, end = at(d1, "23:50:00"), at(d2, "00:20:00")
    svc = "billing-api"
    host = "payments-gateway.internal.example.com"

    b.noise(start, end, svc, 1.5, ["/internal/invoices/{id}", "/internal/charges", "/internal/customers/{id}"])

    # PLANTED CAUSE (early warning): the monitor said so ten minutes earlier.
    for ts in (at(d1, "23:50:00"), at(d1, "23:55:00")):
        b.app(ts, "WARN", "cert-monitor",
              f"certificate for {host} expires in 0 days "
              "(notAfter=Dec 15 00:00:00 2026 GMT) auto_renew=failed "
              'reason="ACME DNS challenge record missing"')

    # Red herring: midnight cron jobs start at exactly the same second.
    midnight = at(d2, "00:00:00")
    for job in ("nightly_report", "invoice_rollup", "log_rotate"):
        b.app(midnight, "INFO", "cron", f"starting job {job}")
    b.app(midnight + secs(1), "WARN", svc, "config reload triggered by cron (no changes detected)")
    b.app(midnight + secs(94), "INFO", "cron", "job log_rotate finished in 94s")
    b.app(midnight + secs(410), "INFO", "cron", "job nightly_report finished in 410s")

    # Symptoms: every outbound call to the gateway fails from 00:00:03.
    fixed = at(d2, "00:16:20")
    frames = [
        ("/app/billing/charges.py", 61, "charge_customer",
         'resp = gateway.post("/v1/charges", json=payload, timeout=10)'),
        ("/app/billing/gateway_client.py", 27, "post",
         "return self.session.post(self.base_url + path, **kwargs)"),
        ("/usr/local/lib/python3.12/site-packages/requests/adapters.py", 698, "send",
         "raise SSLError(e, request=request)"),
    ]
    exc = (f"requests.exceptions.SSLError: HTTPSConnectionPool(host='{host}', port=443): "
           "Max retries exceeded with url: /v1/charges (Caused by SSLError("
           "SSLCertVerificationError(1, '[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify "
           "failed: certificate has expired (_ssl.c:1007)')))")
    for i, ts in enumerate(b.spread(midnight + secs(3), fixed, 0.9)):
        r = b.rid()
        cust = rng.randint(10000, 99999)
        if i % 8 == 0:
            b.traceback(ts, svc, f"charge failed for customer {cust} request_id={r}", frames, exc)
        else:
            b.app(ts, "ERROR", svc,
                  f"charge failed for customer {cust}: SSLError: certificate verify failed: "
                  f"certificate has expired request_id={r}")
        b.app(ts + secs(0.1), "WARN", svc,
              f"charge queued for retry in {rng.choice([30, 60, 120])}s request_id={r}")
    for i, ts in enumerate(b.every(midnight + secs(60), fixed, 60), start=1):
        b.app(ts, "WARN", svc, f"charge retry queue depth {i * 52 + rng.randint(0, 20)} (threshold 100)")

    # Recovery.
    b.app(fixed, "INFO", "cert-manager",
          f"certificate for {host} renewed manually, notAfter=Mar 15 00:00:00 2027 GMT")
    b.app(fixed + secs(15), "INFO", svc, "charge retry queue draining: 811 pending")
    b.app(fixed + secs(180), "INFO", svc, "charge retry queue empty")
    return b.write("05_tls_cert_expired.log")


# =============================================================================
# 6. Dropped index: a migration removes an index, one query becomes slow, and
#    the symptoms look just like incident 1 (db timeouts, full pool)
# =============================================================================
def slow_query_dropped_index() -> int:
    b = LogBuilder(6)
    rng = b.rng
    day = datetime(2026, 12, 18)
    start, end = at(day, "16:00:00"), at(day, "16:30:00")
    svc = "accounts-api"
    sql = "SELECT * FROM orders WHERE customer_email = $1 ORDER BY created_at DESC LIMIT 20"

    b.noise(start, end, svc, 2.0, ["/api/account", "/api/account/orders", "/api/account/{id}"])

    # Red herring: an unrelated service was deployed a minute earlier.
    b.app(at(day, "16:04:05"), "INFO", "deployer",
          "release v1.9.2 (commit 77ab1c0) rolled out to notifications-service")

    # PLANTED CAUSE: three quiet INFO lines.
    mig = at(day, "16:05:12")
    b.app(mig, "INFO", "migrator", "applying migration 0042_orders_cleanup")
    b.app(mig + secs(0.6), "INFO", "migrator",
          "0042_orders_cleanup: DROP INDEX idx_orders_customer_email")
    b.app(mig + secs(0.9), "INFO", "migrator", "migration 0042_orders_cleanup applied in 0.8s")

    # Symptoms, stage 1: the query gets slow, and slower as load piles up.
    timeouts_from = at(day, "16:07:00")
    index_back = at(day, "16:26:10")
    slow_start = mig + secs(8)
    ramp = (timeouts_from - slow_start).total_seconds()
    for ts in b.spread(slow_start, index_back, 0.5):
        frac = min(1.0, (ts - slow_start).total_seconds() / ramp)
        dur = rng.uniform(1800, 4000) + frac * rng.uniform(15000, 25000)
        b.postgres(ts, rng.randint(900, 990), "LOG", f"duration: {dur:.3f} ms  statement: {sql}")
        b.app(ts + secs(0.01), "WARN", svc,
              f"slow query {dur / 1000:.1f}s in orders_repo.find_by_email request_id={b.rid()}")

    # Stage 2: statements hit the timeout, the pool fills, the gateway gives up.
    frames = [
        ("/app/accounts/api/orders.py", 44, "list_orders",
         "orders = orders_repo.find_by_email(user.email)"),
        ("/app/accounts/repos/orders_repo.py", 19, "find_by_email",
         "cur.execute(FIND_BY_EMAIL, (email,))"),
    ]
    exc = "psycopg2.errors.QueryCanceled: canceling statement due to statement timeout"
    for i, ts in enumerate(b.spread(timeouts_from, index_back, 1.0)):
        r = b.rid()
        if i % 4 == 0:
            pid = rng.randint(900, 990)
            b.postgres(ts, pid, "ERROR", "canceling statement due to statement timeout")
            b.postgres(ts, pid, "STATEMENT", sql)
        if i % 10 == 0:
            b.traceback(ts, svc, f"db timeout after 30s request_id={r}", frames, exc)
        else:
            b.app(ts, "ERROR", svc,
                  f"db timeout after 30s request_id={r} query=orders_repo.find_by_email")
        if rng.random() < 0.5:
            b.app(ts + secs(0.3), "ERROR", "api-gateway",
                  f"504 Gateway Timeout for GET /api/account/orders request_id={r}")
    for ts in b.every(timeouts_from + secs(15), index_back, 20):
        b.app(ts, "WARN", svc,
              f"db pool usage high: checked_out=20 size=20 overflow=10/10 "
              f"waiting={rng.randint(8, 60)} longest_held_by=orders_repo.find_by_email")

    # Recovery.
    b.app(at(day, "16:24:40"), "INFO", "dba",
          "CREATE INDEX CONCURRENTLY idx_orders_customer_email ON orders (customer_email): started")
    b.app(index_back, "INFO", "dba",
          "CREATE INDEX CONCURRENTLY idx_orders_customer_email: completed in 90s")
    b.app(index_back + secs(25), "INFO", svc,
          "db pool usage normal: checked_out=5 size=20 overflow=0/10")
    return b.write("06_slow_query_dropped_index.log")


# =============================================================================
# Edge cases: inputs that must not crash the analyzer
# =============================================================================
def edge_cases() -> dict[str, int]:
    counts = {}

    (OUT / "edge").mkdir(exist_ok=True)
    (OUT / "edge" / "empty.log").write_text("")
    counts["edge/empty.log"] = 0

    # A healthy system: there is no incident to find.
    b = LogBuilder(7)
    day = datetime(2026, 12, 20)
    b.noise(at(day, "09:00:00"), at(day, "09:10:00"), "catalog-api", 1.5,
            ["/api/products/{id}", "/api/search"])
    counts["edge/healthy.log"] = b.write("edge/healthy.log")

    # Console output pasted without any timestamps.
    lines = ["Starting worker pool (4 workers)", "Connecting to redis://cache:6379 ..."]
    lines += ["ERROR: could not connect to redis: Connection refused (attempt %d of 5)" % n
              for n in range(1, 6)]
    lines += [
        "Traceback (most recent call last):",
        '  File "/app/worker/main.py", line 12, in <module>',
        "    queue = connect_queue(settings.REDIS_URL)",
        '  File "/app/worker/queue.py", line 30, in connect_queue',
        "    client.ping()",
        "redis.exceptions.ConnectionError: Error 111 connecting to cache:6379. Connection refused.",
        "Worker pool exiting with code 1",
    ]
    (OUT / "edge" / "no_timestamps.log").write_text("\n".join(lines) + "\n")
    counts["edge/no_timestamps.log"] = len(lines)
    return counts


# =============================================================================
# Answer key
# =============================================================================
# "match_groups": the analyzer's top hypothesis counts as correct when it
# contains at least one phrase from EVERY group (case-insensitive).
EXPECTED = {
    "incidents": [
        {
            "file": "01_db_pool_exhaustion.log",
            "title": "Database connection pool exhausted",
            "root_cause": "The refund_export job started at 10:08 and held database "
                          "connections without releasing them, exhausting the pool "
                          "(size 20, overflow 10). Requests then timed out waiting for a connection.",
            "first_signal": "2026-12-02 10:08:00",
            "first_error": "2026-12-02 10:14:02",
            "match_groups": [["pool"], ["exhaust", "leak", "limit", "saturat", "full", "releas", "held"]],
            "bonus_detail": ["refund_export"],
            "trap": "Two unrelated TCP retransmit warnings (a 'network blip').",
        },
        {
            "file": "02_bad_deploy_keyerror.log",
            "title": "Bad deploy (KeyError in new release)",
            "root_cause": "Release v2.4.1 of order-service, deployed at 14:02:10, reads "
                          "order['currency'] in pricing.py line 88. Older mobile clients do "
                          "not send that field, so their orders fail with KeyError.",
            "first_signal": "2026-12-05 14:02:10",
            "first_error": "2026-12-05 14:02:31",
            "match_groups": [["deploy", "release", "rollout", "v2.4.1"], ["keyerror", "currency"]],
            "bonus_detail": ["pricing.py"],
            "trap": "Redis latency warnings just before the deploy.",
        },
        {
            "file": "03_nginx_502_oom.log",
            "title": "Upstream killed by OOM killer (nginx 502s)",
            "root_cause": "catalog-api's thumbnail cache grows without limit until the kernel "
                          "OOM killer kills gunicorn. nginx returns 502 while it restarts, and "
                          "the cycle repeats three times.",
            "first_signal": "2026-12-08 21:33:50",
            "first_error": "2026-12-08 21:41:17",
            "match_groups": [["memory", "oom"], ["kill", "crash", "restart", "exhaust", "leak"]],
            "bonus_detail": ["thumbnail"],
            "trap": "A bot generating a burst of 404s.",
        },
        {
            "file": "04_disk_full.log",
            "title": "Disk full from unpruned backups",
            "root_cause": "The nightly backup keeps every old dump (retention not configured), "
                          "filling /var/lib/data. Uploads fail with ENOSPC and PostgreSQL "
                          "crashes, which causes the 'connection refused' errors.",
            "first_signal": "2026-12-10 03:00:01",
            "first_error": "2026-12-10 03:12:40",
            "match_groups": [["disk", "space", "storage", "volume"],
                             ["full", "no space", "exhaust", "ran out", "100%", "fill"]],
            "bonus_detail": ["backup"],
            "trap": "The most frequent error is 'database connection refused', a symptom.",
        },
        {
            "file": "05_tls_cert_expired.log",
            "title": "Expired TLS certificate",
            "root_cause": "The certificate for payments-gateway.internal.example.com expired "
                          "at 00:00:00 on Dec 15 after auto-renewal failed. Every charge "
                          "request then failed TLS verification.",
            "first_signal": "2026-12-14 23:50:00",
            "first_error": "2026-12-15 00:00:03",
            "match_groups": [["certificate", "cert", "tls", "ssl"], ["expir"]],
            "bonus_detail": ["renew"],
            "trap": "Cron jobs and a config reload start at exactly midnight.",
        },
        {
            "file": "06_slow_query_dropped_index.log",
            "title": "Slow query after a migration dropped an index",
            "root_cause": "Migration 0042_orders_cleanup dropped idx_orders_customer_email at "
                          "16:05:12. Lookups of orders by email became full table scans, "
                          "hit the statement timeout, and filled the connection pool.",
            "first_signal": "2026-12-18 16:05:12",
            "first_error": "2026-12-18 16:07:00",
            "match_groups": [["index", "idx_"], ["drop", "missing", "remov", "migration", "0042"]],
            "bonus_detail": ["idx_orders_customer_email"],
            "trap": "Looks like incident 1 (pool exhaustion); also an unrelated deploy.",
        },
    ],
    "edge_cases": [
        {"file": "edge/empty.log",
         "expect": "A clear 'no log lines' message, not a crash and no LLM call."},
        {"file": "edge/healthy.log",
         "expect": "No incident reported: only INFO/DEBUG and a few harmless warnings."},
        {"file": "edge/no_timestamps.log",
         "expect": "Still grouped and analyzed without timestamps; cause is redis connection refused.",
         "match_groups": [["redis"], ["connect", "refused", "unreachable", "down"]]},
    ],
}


def main() -> None:
    counts = {
        "01_db_pool_exhaustion.log": db_pool_exhaustion(),
        "02_bad_deploy_keyerror.log": bad_deploy_keyerror(),
        "03_nginx_502_oom.log": nginx_502_oom(),
        "04_disk_full.log": disk_full(),
        "05_tls_cert_expired.log": tls_cert_expired(),
        "06_slow_query_dropped_index.log": slow_query_dropped_index(),
    }
    counts.update(edge_cases())
    (OUT / "expected.json").write_text(json.dumps(EXPECTED, indent=2) + "\n")

    for name, n in counts.items():
        print(f"{n:>7} lines  {name}")
    print("answer key: expected.json")


if __name__ == "__main__":
    main()
