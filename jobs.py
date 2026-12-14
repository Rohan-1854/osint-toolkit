"""Background scan jobs.

A scan request only creates a ScanHistory row and hands the work to a thread
pool, so HTTP workers are never tied up for the length of a scan. Each module's
result is written to the database as soon as it finishes; the SSE endpoint just
streams progress from the database, which means:

* a scan keeps running if the browser tab closes, and can be reopened later;
* any gunicorn worker can serve the progress stream, not only the one that started it.

Upgrade path for heavy load: swap the ThreadPoolExecutor for RQ/Celery workers;
the database contract (status / current_module / result_json) stays the same.
"""
import json
import logging
from concurrent.futures import ThreadPoolExecutor

from models import ScanHistory, db, utcnow
from modules import (dns_enum, email_harvest, headers_analyzer, js_scanner, port_scanner,
                     shodan_scan, ssl_analyzer, subdomain_enum, whois_lookup)

log = logging.getLogger(__name__)

# name -> callable(domain, keys) -> result dict
MODULES = {
    "whois":      lambda d, k: whois_lookup.run(d),
    "dns":        lambda d, k: dns_enum.run(d),
    "subdomains": lambda d, k: subdomain_enum.run(d),
    "emails":     lambda d, k: email_harvest.run(d),
    "ssl":        lambda d, k: ssl_analyzer.run(d),
    "headers":    lambda d, k: headers_analyzer.run(d),
    "js":         lambda d, k: js_scanner.run(d),
    "ports":      lambda d, k: port_scanner.run(d),
    "shodan":     lambda d, k: shodan_scan.run(d, k.get("shodan")),
}
ALL_MODULES = list(MODULES)

_executor: ThreadPoolExecutor | None = None


def init_executor(max_workers: int):
    global _executor
    if _executor is None:
        _executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="scan")


def count_findings(results: dict) -> int:
    def data(name):
        r = results.get(name) or {}
        return r.get("data") or {} if r.get("status") == "success" else {}
    return sum([
        len(data("subdomains").get("brute_force", [])),
        len(data("headers").get("missing", [])),
        data("ports").get("total_open", 0),
        len(data("js").get("findings", [])),
        sum(len(v.get("vulns", [])) for v in data("shodan").values() if isinstance(v, dict)),
    ])


def submit(app, scan_id: int, domain: str, modules: list, keys: dict, sync: bool = False):
    if sync or _executor is None:
        _run(app, scan_id, domain, modules, keys)
    else:
        _executor.submit(_run, app, scan_id, domain, modules, keys)


def _run(app, scan_id, domain, modules, keys):
    with app.app_context():
        scan = db.session.get(ScanHistory, scan_id)
        if scan is None:
            return
        scan.status = "running"
        db.session.commit()
        results = {}
        try:
            for name in modules:
                scan.current_module = name
                db.session.commit()
                try:
                    res = MODULES[name](domain, keys)
                except Exception as ex:  # a module failing must not kill the scan
                    log.exception("Module %s failed for %s", name, domain)
                    res = {"module": name, "status": "error", "error": str(ex), "data": {}}
                results[name] = res
                scan.result_json = json.dumps(results, default=str)
                db.session.commit()
            scan.findings = count_findings(results)
            scan.status = "done"
        except Exception as ex:
            log.exception("Scan %s crashed", scan_id)
            db.session.rollback()
            scan = db.session.get(ScanHistory, scan_id)
            scan.status, scan.error = "error", str(ex)
        finally:
            scan.current_module = None
            scan.finished_at = utcnow()
            db.session.commit()
            db.session.remove()
