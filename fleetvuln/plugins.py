"""Extension points (R-CFG-3).  Every seam is pluggable without forking:

==================  =========================  ==========================================
seam                entry-point group          config key (``module:Object`` strings)
==================  =========================  ==========================================
advisory sources    ``fleetvuln.sources``      ``plugins.sources``
notifiers           ``fleetvuln.notifiers``    ``plugins.notifiers``
collectors          ``fleetvuln.collectors``   ``plugins.collectors``
correlation         ``fleetvuln.strategies``   ``plugins.strategies``
==================  =========================  ==========================================

A source is a :class:`fleetvuln.feeds.base.Source` subclass; a notifier a
callable ``(channel_cfg, event) -> None``; a collector a callable
``(host_row, collect_cfg) -> str`` returning collector output or a JSON
manifest; a strategy a callable ``(correlator, ctx, comp, vuln_id, rows) ->
Evaluation | None`` registered for a component class (return None to fall
through to the built-in strategy).
"""
from __future__ import annotations

import importlib
import sys
from typing import Any, Callable


def _load_ref(ref: str) -> Any:
    mod, _, attr = ref.partition(":")
    obj = importlib.import_module(mod)
    for part in attr.split(".") if attr else []:
        obj = getattr(obj, part)
    return obj


def _entry_points(group: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    try:
        from importlib.metadata import entry_points
        eps = entry_points()
        sel = eps.select(group=group) if hasattr(eps, "select") else eps.get(group, [])  # type: ignore[attr-defined]
        for ep in sel:
            try:
                out[ep.name] = ep.load()
            except Exception as e:  # a broken plugin must not take the core down -- but say so
                print(f"fleetvuln: plugin {group}:{ep.name} failed to load ({type(e).__name__}: {e}); skipped",
                      file=sys.stderr)
    except Exception:
        pass
    return out


def sources(cfg: dict) -> dict[str, Any]:
    from .feeds.debian_tracker import DebianTrackerSource
    from .feeds.exploits import SOURCES as EXPLOIT_SOURCES
    from .feeds.extra import EPSSSource, KEVSource, LocalSource
    from .feeds.nvd import NVDSource
    from .feeds.osv import OSVSource
    from .feeds.redhat_vex import RedHatVEXSource
    from .feeds.ubuntu_vex import UbuntuVEXSource
    out: dict[str, Any] = {c.name: c for c in (OSVSource, DebianTrackerSource, UbuntuVEXSource, RedHatVEXSource,
                                               NVDSource, KEVSource, EPSSSource, LocalSource)}
    out.update({c.name: c for c in EXPLOIT_SOURCES})
    out.update(_entry_points("fleetvuln.sources"))
    for ref in (cfg.get("plugins") or {}).get("sources", []):
        cls = _load_ref(ref)
        out[cls.name] = cls
    return out


def notifiers(cfg: dict) -> dict[str, Callable]:
    from . import notify
    out: dict[str, Callable] = {"webhook": notify.webhook, "email": notify.email, "command": notify.command}
    out.update(_entry_points("fleetvuln.notifiers"))
    for ref in (cfg.get("plugins") or {}).get("notifiers", []):
        fn = _load_ref(ref)
        out[getattr(fn, "notifier_name", ref.rsplit(":", 1)[-1])] = fn
    return out


def collectors(cfg: dict) -> dict[str, Callable]:
    from . import collect
    out: dict[str, Callable] = {"ssh": collect.ssh_collect, "local": collect.local_collect, "docker": collect.docker_collect}
    out.update(_entry_points("fleetvuln.collectors"))
    for ref in (cfg.get("plugins") or {}).get("collectors", []):
        fn = _load_ref(ref)
        out[getattr(fn, "collector_name", ref.rsplit(":", 1)[-1])] = fn
    return out


def strategies(cfg: dict) -> dict[str, Callable]:
    out: dict[str, Callable] = dict(_entry_points("fleetvuln.strategies"))
    for cls_name, ref in ((cfg.get("plugins") or {}).get("strategies") or {}).items():
        out[cls_name] = _load_ref(ref)
    return out
