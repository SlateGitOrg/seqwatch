"""Seeded synthetic EDR telemetry with injected attack chains and decoys.

Everything here is synthetic: host names, process names, addresses and paths are invented, and
the same seed always yields byte-identical output.

Shape of the default data set (seed 23): 50 hosts, 6 hours, about 60,000 events.

* Arrival delays by event type: process and registry events within 5 s, file events within
  5 min, network events in per-host batches flushed every 5, 10 or 15 minutes.
* Two laptops (lt-01, lt-02) are offline for 2 h; the events inside that window are held back
  and arrive at once, in event order, when it ends (so they are up to 2 h late; file and network
  events from just before the window still arrive during it, with their usual delays).
* On server srv-09 the network pipeline stalls for 2 h while its process events keep flowing.
* Nine attack chains on seven hosts match the rule pack (two on the offline laptops, one on
  srv-09 during the stall). Three decoys must not alert: a chain cancelled by ``until``, a chain
  that spans more than ``maxspan``, and a chain whose join does not match.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Any

from seqwatch.events import Event

BASE_TIME = 1_772_323_200  # 2026-03-01T00:00:00Z
DEFAULT_SEED = 23
DEFAULT_EVENTS = 60_000
HOURS = 6
OFFLINE_SECONDS = 7200
STALL_SECONDS = 7200
NETWORK_FLUSH_CHOICES = (300, 600, 900)

SERVERS = [f"srv-{n:02d}" for n in range(1, 11)]
LAPTOPS = [f"lt-{n:02d}" for n in range(1, 9)]
WORKSTATIONS = [f"ws-{n:03d}" for n in range(1, 33)]
ALL_HOSTS = WORKSTATIONS + LAPTOPS + SERVERS

OFFLINE_HOSTS = {"lt-01": 3600, "lt-02": 7200}  # host -> offline start offset from BASE_TIME
STALLED_HOST = ("srv-09", 5400)  # host and stall start offset

_BENIGN_PROCS = [
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "explorer.exe",
    "svchost.exe",
    "teams.exe",
    "slack.exe",
    "code.exe",
    "notepad.exe",
    "outlook.exe",
    "winword.exe",
    "excel.exe",
    "python.exe",
    "rundll32.exe",
    "msmpeng.exe",
]
_BENIGN_SERVICES = ["Spooler", "wuauserv", "BITS", "Dnscache", "W32Time"]
_BENIGN_TASKS = [
    "\\Microsoft\\Windows\\UpdateOrchestrator\\Schedule Scan",
    "\\Microsoft\\Windows\\Defrag\\ScheduledDefrag",
    "\\Microsoft\\Windows\\Time Synchronization\\SynchronizeTime",
]
_DIRS = [
    "C:\\Users\\{u}\\Documents",
    "C:\\Users\\{u}\\Downloads",
    "C:\\Users\\{u}\\Desktop",
    "C:\\ProgramData\\Vendor",
    "D:\\Shares\\Projects",
    "C:\\Windows\\Logs",
]
_FILE_STEMS = ["report", "notes", "budget", "draft", "export", "log", "build", "slides", "scan"]
_FILE_EXTS = ["docx", "xlsx", "txt", "csv", "pdf", "log", "json", "tmp"]
_CHAIN_PID_BASE = 900_000


@dataclass(frozen=True)
class Injection:
    """A planted chain (must alert) or decoy (must not)."""

    label: str
    kind: str
    rule_id: str
    host: str
    event_ids: tuple[int, ...]


@dataclass
class Dataset:
    """Events in arrival order plus what was planted."""

    events: list[Event]
    injections: list[Injection]
    offline: dict[str, tuple[int, int]] = field(default_factory=dict)
    stall: tuple[str, int, int] = ("", 0, 0)

    @property
    def chains(self) -> list[Injection]:
        return [i for i in self.injections if i.kind == "chain"]

    @property
    def decoys(self) -> list[Injection]:
        return [i for i in self.injections if i.kind == "decoy"]

    def truth(self) -> dict[str, Any]:
        return {
            "offline": {h: list(w) for h, w in sorted(self.offline.items())},
            "stall": {"host": self.stall[0], "start": self.stall[1], "end": self.stall[2]},
            "injections": [
                {
                    "label": i.label,
                    "kind": i.kind,
                    "rule": i.rule_id,
                    "host": i.host,
                    "event_ids": list(i.event_ids),
                }
                for i in self.injections
            ],
        }


@dataclass
class _Raw:
    time: int
    order: int
    fields: dict[str, Any]
    label: str | None = None


def _proc(host: str, action: str, pid: int, ppid: int, name: str, **extra: Any) -> dict[str, Any]:
    record = {
        "host.id": host,
        "event.category": "process",
        "event.action": action,
        "process.pid": pid,
        "process.parent_pid": ppid,
        "process.name": name,
    }
    record.update(extra)
    return record


def _net(host: str, pid: int, name: str, ip: str, port: int, sent: int) -> dict[str, Any]:
    return {
        "host.id": host,
        "event.category": "network",
        "event.action": "connect",
        "process.pid": pid,
        "process.name": name,
        "network.direction": "outbound",
        "destination.ip": ip,
        "destination.port": port,
        "network.bytes_out": sent,
        "network.upload_class": "large" if sent >= 100_000_000 else "small",
    }


def _file(host: str, action: str, pid: int, name: str, path: str) -> dict[str, Any]:
    return {
        "host.id": host,
        "event.category": "file",
        "event.action": action,
        "process.pid": pid,
        "process.name": name,
        "file.path": path,
        "file.name": path.rsplit("\\", 1)[-1],
    }


def _registry(host: str, action: str, **extra: Any) -> dict[str, Any]:
    record = {"host.id": host, "event.category": "registry", "event.action": action}
    record.update(extra)
    return record


def _noise(rng: random.Random, host: str) -> dict[str, Any]:
    """One benign event. None of these can complete a rule in the pack."""
    pid = rng.randint(1000, 65000)
    name = rng.choice(_BENIGN_PROCS)
    roll = rng.random()
    if roll < 0.38:
        sub = rng.random()
        if sub < 0.45:
            return _proc(host, "start", pid, rng.randint(1000, 65000), name)
        if sub < 0.80:
            return _proc(host, "exit", pid, rng.randint(1000, 65000), name)
        if sub < 0.85:
            service = rng.choice(_BENIGN_SERVICES)
            return _proc(host, "service_start", pid, 4, "services.exe", **{"service.name": service})
        if sub < 0.90:
            task = rng.choice(_BENIGN_TASKS)
            return _proc(host, "task_run", pid, 4, "taskhostw.exe", **{"task.name": task})
        if sub < 0.95:
            privilege = rng.choice(["SeChangeNotifyPrivilege", "SeBackupPrivilege"])
            return _proc(
                host, "token_privilege_adjust", pid, 4, name, **{"token.privilege": privilege}
            )
        target = rng.choice(["svchost.exe", "explorer.exe", "msmpeng.exe"])
        return _proc(host, "process_access", pid, 4, name, **{"target.process.name": target})
    if roll < 0.65:
        ip = f"198.51.100.{rng.randint(1, 254)}"
        sent = int(10 ** rng.uniform(2.5, 6.4))
        return _net(host, pid, name, ip, rng.choice([443, 443, 443, 80, 53]), sent)
    if roll < 0.90:
        action = rng.choice(["create", "write", "write", "read", "read", "rename"])
        folder = rng.choice(_DIRS).format(u=f"user{rng.randint(1, 40):02d}")
        stem = rng.choice(_FILE_STEMS)
        ext = "zip" if action == "create" and rng.random() < 0.02 else rng.choice(_FILE_EXTS)
        path = f"{folder}\\{stem}{rng.randint(1, 999)}.{ext}"
        if action == "read" and name == "chrome.exe" and rng.random() < 0.3:
            path = (
                "C:\\Users\\user01\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data"
            )
        return _file(host, action, pid, name, path)
    if rng.random() < 0.5:
        key = f"HKCU\\Software\\Vendor{rng.randint(1, 30)}\\Settings"
        return _registry(host, "set", **{"registry.path": key, "registry.value": rng.randint(0, 9)})
    service = f"vendor-svc-{rng.randint(1, 20)}"
    image = f"C:\\Program Files\\Vendor\\{service}.exe"
    return _registry(
        host, "service_install", **{"service.name": service, "service.image_path": image}
    )


def _chains(base: int) -> list[tuple[str, str, str, str, list[tuple[int, dict[str, Any]]]]]:
    """(label, kind, rule id, host, [(time, fields)]) for every planted chain and decoy."""
    out: list[tuple[str, str, str, str, list[tuple[int, dict[str, Any]]]]] = []
    ip = "203.0.113.50"

    def office_egress(
        label: str,
        kind: str,
        host: str,
        at: int,
        n: int,
        *,
        parent: int | None,
        exit_after: int | None,
    ) -> None:
        office, script = _CHAIN_PID_BASE + n * 100 + 1, _CHAIN_PID_BASE + n * 100 + 2
        t = base + at
        events = [
            (t, _proc(host, "start", office, 3100, "WINWORD.EXE")),
            (t + 25, _proc(host, "start", script, parent or office, "powershell.exe")),
        ]
        if exit_after is not None:
            events.append((t + 25 + exit_after, _proc(host, "exit", script, 4, "powershell.exe")))
        events.append(
            (t + 25 + (exit_after or 0) + 80, _net(host, script, "powershell.exe", ip, 443, 5200))
        )
        out.append((label, kind, "office-script-egress", host, events))

    office_egress("c1", "chain", "ws-003", 2000, 1, parent=None, exit_after=None)
    office_egress("c7", "chain", "lt-01", 5000, 7, parent=None, exit_after=None)
    office_egress("d1", "decoy", "ws-008", 6000, 11, parent=None, exit_after=60)
    office_egress(
        "d3", "decoy", "ws-014", 13000, 13, parent=_CHAIN_PID_BASE + 9999, exit_after=None
    )

    p = _CHAIN_PID_BASE + 200
    t = base + 12000
    out.append(
        (
            "c2",
            "chain",
            "debug-privilege-lsass",
            "ws-003",
            [
                (
                    t,
                    _proc(
                        "ws-003",
                        "token_privilege_adjust",
                        p,
                        3100,
                        "rundll32.exe",
                        **{"token.privilege": "SeDebugPrivilege"},
                    ),
                ),
                (
                    t + 40,
                    _proc(
                        "ws-003",
                        "process_access",
                        p,
                        3100,
                        "rundll32.exe",
                        **{"target.process.name": "lsass.exe"},
                    ),
                ),
            ],
        )
    )

    def service(label: str, kind: str, host: str, at: int, name: str, gap: int) -> None:
        t0 = base + at
        image = f"C:\\Users\\svc\\AppData\\Local\\Temp\\{name}.exe"
        out.append(
            (
                label,
                kind,
                "temp-service-install-start",
                host,
                [
                    (
                        t0,
                        _registry(
                            host,
                            "service_install",
                            **{"service.name": name, "service.image_path": image},
                        ),
                    ),
                    (
                        t0 + gap,
                        _proc(
                            host, "service_start", 4, 0, "services.exe", **{"service.name": name}
                        ),
                    ),
                ],
            )
        )

    service("c3", "chain", "srv-02", 4000, "updsvc", 90)
    service("d2", "decoy", "ws-020", 10000, "syncsvc", 900)

    def archive(label: str, host: str, at: int, pid: int) -> None:
        t0 = base + at
        path = "D:\\Shares\\Finance\\backup_2026.7z"
        out.append(
            (
                label,
                "chain",
                "archive-large-upload",
                host,
                [
                    (t0, _file(host, "create", pid, "7z.exe", path)),
                    (t0 + 420, _net(host, pid + 1, "curl.exe", "203.0.113.77", 443, 2_400_000_000)),
                ],
            )
        )

    archive("c4", "srv-02", 15000, _CHAIN_PID_BASE + 400)
    archive("c9", "srv-09", 6600, _CHAIN_PID_BASE + 900)

    t = base + 8000
    out.append(
        (
            "c5",
            "chain",
            "scheduled-task-create-run",
            "ws-017",
            [
                (t, _registry("ws-017", "task_create", **{"task.name": "\\Updater"})),
                (
                    t + 600,
                    _proc(
                        "ws-017",
                        "task_run",
                        _CHAIN_PID_BASE + 500,
                        4,
                        "taskhostw.exe",
                        **{"task.name": "\\Updater"},
                    ),
                ),
            ],
        )
    )

    def credentials(label: str, host: str, at: int, pid: int) -> None:
        t0 = base + at
        path = "C:\\Users\\user07\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data"
        out.append(
            (
                label,
                "chain",
                "browser-credentials-egress",
                host,
                [
                    (t0, _file(host, "read", pid, "python.exe", path)),
                    (t0 + 50, _net(host, pid, "python.exe", "203.0.113.99", 443, 8800)),
                ],
            )
        )

    credentials("c6", "ws-031", 17000, _CHAIN_PID_BASE + 600)
    credentials("c8", "lt-02", 9000, _CHAIN_PID_BASE + 800)
    return out


def _next_boundary(time: int, interval: int, phase: int) -> int:
    """Smallest batch flush time that is >= ``time``."""
    steps = -((phase - time) // interval)
    return phase + steps * interval


def generate(seed: int = DEFAULT_SEED, events: int = DEFAULT_EVENTS) -> Dataset:
    """Build the data set. ``events`` is the number of benign events (chains come on top)."""
    rng = random.Random(seed)
    span = HOURS * 3600
    weights = [3 if h in SERVERS else 1 for h in ALL_HOSTS]
    raws: list[_Raw] = []
    for order in range(events):
        host = rng.choices(ALL_HOSTS, weights)[0]
        raws.append(_Raw(BASE_TIME + rng.randrange(span), order, _noise(rng, host)))
    chain_specs = _chains(BASE_TIME)
    order = events
    for label, _kind, _rule, _host, steps in chain_specs:
        for time, fields in steps:
            raws.append(_Raw(time, order, fields, label))
            order += 1
    raws.sort(key=lambda r: (r.time, r.order))

    flush = {h: rng.choice(NETWORK_FLUSH_CHOICES) for h in ALL_HOSTS}
    phase = {h: rng.randrange(flush[h]) for h in ALL_HOSTS}
    offline = {
        h: (BASE_TIME + s, BASE_TIME + s + OFFLINE_SECONDS) for h, s in OFFLINE_HOSTS.items()
    }
    stall_host, stall_start = STALLED_HOST
    stall = (stall_host, BASE_TIME + stall_start, BASE_TIME + stall_start + STALL_SECONDS)

    stream: list[Event] = []
    labelled: dict[str, list[int]] = {}
    for event_id, raw in enumerate(raws, start=1):
        host = raw.fields["host.id"]
        category = raw.fields["event.category"]
        if category == "file":
            arrival = raw.time + rng.randint(0, 300)
        elif category == "network":
            arrival = _next_boundary(raw.time, flush[host], phase[host])
        else:
            arrival = raw.time + rng.randint(0, 5)
        window = offline.get(host)
        if window and window[0] <= raw.time < window[1]:
            arrival = window[1]
        if category == "network" and host == stall[0] and stall[1] <= raw.time < stall[2]:
            arrival = stall[2]
        stream.append(Event(event_id, raw.time, arrival, raw.fields))
        if raw.label:
            labelled.setdefault(raw.label, []).append(event_id)
    stream.sort(key=lambda e: (e.arrival_time, e.event_time, e.event_id))

    injections = [
        Injection(label, kind, rule, host, tuple(labelled[label]))
        for label, kind, rule, host, _steps in chain_specs
    ]
    injections.sort(key=lambda i: i.label)
    return Dataset(stream, injections, offline, stall)
