"""Pull-mode collection: run the POSIX collector on targets.

* ``ssh``    -- ``ssh <target> sh -s < collect.sh`` (agentless; works for hosts
               reachable only over SSH, jump hosts via ``jump`` / ssh_config)
* ``local``  -- run on the fleetvuln server itself
* ``docker`` -- run inside a container image (``docker run --rm -i --entrypoint sh``)

Push mode needs nothing here: hosts run ``collect.sh | curl --data-binary @-``
with an ``inventory``-scoped token.  Hosts that can do neither (appliances,
air-gapped islands) are fed with JSON manifests.

A failing host is recorded as a coverage gap; it never fails the cycle
(R-NFR-3).
"""
from __future__ import annotations

import concurrent.futures
import os
import shlex
import subprocess
from typing import Optional

from .db import Actor, Database, SYSTEM, loads, now

COLLECTOR = os.path.join(os.path.dirname(__file__), "collectors", "collect.sh")


def collector_script() -> str:
    with open(COLLECTOR, encoding="utf-8") as f:
        return f.read()


def _run(cmd: list[str], timeout: int, stdin: Optional[str] = None) -> str:
    p = subprocess.run(cmd, input=(stdin if stdin is not None else collector_script()).encode(),
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    out = p.stdout.decode("utf-8", "replace")
    if p.returncode != 0 and "#fleetvuln-inventory" not in out:
        raise RuntimeError(f"exit {p.returncode}: {p.stderr.decode('utf-8', 'replace').strip()[-400:]}")
    return out


def ssh_collect(host, cfg: dict) -> str:
    r = loads(host["reachability"], {}) or {}
    target = r.get("target") or host["id"]
    cmd = ["ssh", *cfg.get("ssh_options", [])]
    if r.get("port"):
        cmd += ["-p", str(r["port"])]
    if r.get("jump"):
        cmd += ["-J", r["jump"]]
    if r.get("identity"):
        cmd += ["-i", r["identity"]]
    remote = "sh -s"
    if r.get("sudo"):
        remote = "sudo -n sh -s"  # optional: probes /opt binaries owned by root; collector works unprivileged too
    cmd += [target, remote]
    return _run(cmd, int(cfg.get("timeout", 600)))


def local_collect(host, cfg: dict) -> str:
    return _run(["sh", "-s"], int(cfg.get("timeout", 600)))


def docker_collect(host, cfg: dict) -> str:
    r = loads(host["reachability"], {}) or {}
    image = r.get("image") or host["id"]
    runtime = r.get("runtime", "docker")
    return _run([runtime, "run", "--rm", "-i", "--network", "none", "--entrypoint", "/bin/sh", image, "-s"],
                int(cfg.get("timeout", 600)))


def collect_hosts(db: Database, cfg: dict, host_ids: Optional[list] = None, actor: Actor = SYSTEM,
                  log=print) -> dict:
    from . import plugins
    from .inventory import ingest_text
    methods = plugins.collectors(cfg)
    hosts = db.q("SELECT * FROM hosts ORDER BY id")
    todo = []
    for h in hosts:
        if host_ids and h["id"] not in host_ids:
            continue
        m = (loads(h["reachability"], {}) or {}).get("method")
        if m in methods:
            todo.append((h, m))
    results: dict = {"ok": [], "failed": {}}
    ccfg = cfg.get("collect", cfg)

    def one(item):
        h, m = item
        return h, methods[m](h, ccfg)

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, int(ccfg.get("parallel", 4)))) as ex:
        futs = {ex.submit(one, it): it[0]["id"] for it in todo}
        for fut in concurrent.futures.as_completed(futs):
            hid = futs[fut]
            try:
                h, text = fut.result()
                ingest_text(db, text, actor, host_id=hid, origin="collector")
                results["ok"].append(hid)
                log(f"collect: {hid}: ok")
            except Exception as e:
                msg = str(e)[:500]
                results["failed"][hid] = msg
                with db.tx() as c:
                    c.execute("UPDATE hosts SET last_collect_error=?, updated_at=? WHERE id=?", (f"{now()} {msg}", now(), hid))
                log(f"collect: {hid}: FAILED {msg}")
    return results
