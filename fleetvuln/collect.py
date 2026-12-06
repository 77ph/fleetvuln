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
import re
import shlex
import subprocess
from typing import Optional

from .db import Actor, Database, SYSTEM, loads, now

COLLECTOR = os.path.join(os.path.dirname(__file__), "collectors", "collect.sh")


def collector_script(with_apps: bool = True) -> str:
    """The collector as hosts receive it: collect.sh with the application-profile catalog (FV_APPS) set after
    its first line. collect.sh itself is unchanged; the catalog is data (fleetvuln/data/apps, docs/app-profiles.md)."""
    with open(COLLECTOR, encoding="utf-8") as f:
        script = f.read()
    if not with_apps:
        return script
    from .apps import collector_preamble
    head, sep, rest = script.partition("\n")
    if head.startswith("#!"):
        return head + sep + collector_preamble() + rest
    return collector_preamble() + script


def _run(cmd: list[str], timeout: int, stdin: Optional[str] = None) -> str:
    p = subprocess.run(cmd, input=(stdin if stdin is not None else collector_script()).encode(),
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    out = p.stdout.decode("utf-8", "replace")
    if p.returncode != 0 and "#fleetvuln-inventory" not in out:
        raise RuntimeError(f"exit {p.returncode}: {p.stderr.decode('utf-8', 'replace').strip()[-400:]}")
    return out


# Reachability values become command-line arguments of ssh/docker.  They must never be able to act as
# options (a value starting with '-', e.g. "-oProxyCommand=...") or carry shell/ssh metacharacters.
_SSH_DEST = re.compile(r"^(?:[A-Za-z0-9_][A-Za-z0-9._-]{0,63}@)?(?:[A-Za-z0-9_][A-Za-z0-9._-]{0,252}|\[[0-9A-Fa-f:.]{2,45}\])$")
_SSH_JUMP_ELEM = re.compile(r"^(?:[A-Za-z0-9_][A-Za-z0-9._-]{0,63}@)?(?:[A-Za-z0-9_][A-Za-z0-9._-]{0,252}|\[[0-9A-Fa-f:.]{2,45}\])(?::[0-9]{1,5})?$")
_IDENTITY = re.compile(r"^/[A-Za-z0-9._/+~-]{1,1024}$")
_IMAGE = re.compile(r"^[a-z0-9][a-z0-9._/:@-]{0,254}$")
RUNTIMES = ("docker", "podman")
METHODS = ("ssh", "local", "docker", "manifest", "push", "none", "")


class ReachabilityError(ValueError):
    pass


def validate_reachability(r: dict, host_id: str = "") -> dict:
    """Reject reachability values that could be interpreted as options or contain metacharacters."""
    if not isinstance(r, dict):
        raise ReachabilityError("reachability must be an object")
    method = r.get("method") or ""
    if not isinstance(method, str):
        raise ReachabilityError("reachability.method must be a string")
    if method not in METHODS and not re.fullmatch(r"[a-z][a-z0-9_-]{0,40}", method):
        raise ReachabilityError(f"unknown reachability.method {method!r}")
    if method == "ssh":
        target = r.get("target") or host_id
        if not isinstance(target, str) or not _SSH_DEST.fullmatch(target):
            raise ReachabilityError("reachability.target must be [user@]host (letters, digits, '.', '_', '-')")
        if r.get("port") not in (None, ""):
            if not str(r["port"]).isdigit() or not 1 <= int(r["port"]) <= 65535:
                raise ReachabilityError("reachability.port must be 1-65535")
        if r.get("jump"):
            if not isinstance(r["jump"], str) or not all(_SSH_JUMP_ELEM.fullmatch(j) for j in r["jump"].split(",")):
                raise ReachabilityError("reachability.jump must be [user@]host[:port][,...]")
        if r.get("identity") and (not isinstance(r["identity"], str) or not _IDENTITY.fullmatch(r["identity"])):
            raise ReachabilityError("reachability.identity must be an absolute path")
    if method == "docker":
        image = r.get("image") or host_id
        if not isinstance(image, str) or not _IMAGE.fullmatch(image):
            raise ReachabilityError("reachability.image must be a plain image reference")
        if r.get("runtime", "docker") not in RUNTIMES:
            raise ReachabilityError(f"reachability.runtime must be one of {RUNTIMES}")
    return r


def ssh_collect(host, cfg: dict) -> str:
    r = validate_reachability(loads(host["reachability"], {}) or {}, host["id"])
    target = r.get("target") or host["id"]
    cmd = ["ssh", *cfg.get("ssh_options", [])]
    if r.get("port"):
        cmd += ["-p", str(int(r["port"]))]
    if r.get("jump"):
        cmd += ["-J", r["jump"]]
    if r.get("identity"):
        cmd += ["-i", r["identity"]]
    remote = "sh -s"
    if r.get("sudo"):
        remote = "sudo -n sh -s"  # optional: probes /opt binaries owned by root; collector works unprivileged too
    cmd += ["--", target, remote]  # '--': the destination can never be parsed as an option
    return _run(cmd, int(cfg.get("timeout", 600)))


def local_collect(host, cfg: dict) -> str:
    return _run(["sh", "-s"], int(cfg.get("timeout", 600)))


def docker_collect(host, cfg: dict) -> str:
    r = validate_reachability(loads(host["reachability"], {}) or {}, host["id"])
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
