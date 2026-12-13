from bombini_logspot.investigation.tools import InvestigationTools
from bombini_logspot.rules.catalog import RuleCatalog
from bombini_logspot.storage.event_store import EventStore
from tests.dataset import ROOT
from tests.helpers import make_event, process_block

RULES = ROOT / "tests" / "fixtures" / "rules"


def timestamp(second: int) -> str:
    return f"2026-01-01T00:00:{second:02d}.000Z"


def build_tools() -> tuple[EventStore, RuleCatalog, InvestigationTools]:
    root = process_block(
        "ROOT",
        pid=1,
        filename="systemd",
        args="",
        uid=0,
        euid=0,
    )
    parent = process_block(
        "P",
        pid=10,
        parent_exec_id="ROOT",
        filename="bash",
        args="./trigger.sh",
        uid=0,
        euid=0,
    )
    shell = process_block(
        "X",
        pid=100,
        parent_exec_id="P",
        filename="bash",
        args="-c true",
        uid=0,
        euid=0,
    )

    events = [
        make_event(
            "P",
            pid=10,
            parent_exec_id="ROOT",
            event_type="ProcessExec",
            filename="bash",
            args="./trigger.sh",
            uid=0,
            euid=0,
            parent=root,
            timestamp=timestamp(0),
        ),
        make_event(
            "C",
            pid=100,
            parent_exec_id="P",
            event_type="ProcessClone",
            filename="xargs",
            args="-a /dev/null /bin/bash -c true",
            cloned=True,
            parent=parent,
            timestamp=timestamp(1),
        ),
        make_event(
            "C",
            pid=100,
            parent_exec_id="P",
            event_type="ProcessEvent",
            rule="GtfobinsShellEscape",
            filename="xargs",
            args="-a /dev/null /bin/bash -c true",
            cloned=True,
            process_event={"type": "BprmCheck", "binary": "/usr/bin/bash"},
            parent=parent,
            timestamp=timestamp(2),
        ),
        make_event(
            "X",
            pid=100,
            parent_exec_id="P",
            event_type="ProcessExec",
            filename="bash",
            args="-c true",
            uid=0,
            euid=0,
            parent=parent,
            timestamp=timestamp(3),
        ),
        make_event(
            "X",
            pid=100,
            parent_exec_id="P",
            event_type="ProcessExit",
            filename="bash",
            args="-c true",
            uid=0,
            euid=0,
            parent=parent,
            timestamp=timestamp(4),
        ),
        make_event(
            "X",
            pid=100,
            parent_exec_id="P",
            rule="FileCreatedInDev",
            filename="bash",
            args="-c true",
            uid=0,
            euid=0,
            parent=parent,
            timestamp=timestamp(5),
            hook={
                "type": "FileOpen",
                "path": "/dev/shm/x",
                "access_mode": "O_WRONLY",
            },
        ),
        make_event(
            "X",
            pid=100,
            parent_exec_id="P",
            event_type="NetworkEvent",
            rule="CloudMetadataAccess",
            filename="bash",
            args="-c true",
            uid=0,
            euid=0,
            parent=parent,
            timestamp=timestamp(6),
            network_event={
                "type": "TcpConnectionEstablish",
                "saddr": "10.0.0.1",
                "sport": 5555,
                "daddr": "169.254.169.254",
                "dport": 80,
            },
        ),
        make_event(
            "X",
            pid=100,
            parent_exec_id="P",
            event_type="ProcessEvent",
            rule="SetuidToRoot",
            filename="bash",
            args="-c true",
            uid=0,
            euid=0,
            parent=parent,
            timestamp=timestamp(7),
            process_event={"type": "Setuid", "euid": 0, "uid": 0},
        ),
        make_event(
            "D",
            pid=101,
            parent_exec_id="X",
            event_type="ProcessExec",
            filename="dash",
            args="helper",
            parent=shell,
            timestamp=timestamp(8),
        ),
        make_event(
            "E",
            pid=102,
            parent_exec_id="X",
            event_type="ProcessExec",
            filename="cat",
            args="/etc/shadow",
            parent=shell,
            timestamp=timestamp(9),
        ),
        make_event(
            "E",
            pid=102,
            parent_exec_id="X",
            rule="SensitiveFileReadByUntrusted",
            filename="cat",
            args="/etc/shadow",
            parent=shell,
            timestamp=timestamp(10),
            hook={"type": "FileOpen", "path": "/etc/shadow"},
        ),
        make_event(
            "Q",
            pid=200,
            parent_exec_id="ROOT",
            event_type="ProcessExec",
            filename="sudo",
            args="visudo",
            parent=root,
            timestamp=timestamp(11),
        ),
        make_event(
            "Q",
            pid=200,
            parent_exec_id="ROOT",
            rule="OtherRule",
            filename="sudo",
            args="visudo",
            parent=root,
            timestamp=timestamp(12),
            hook={"type": "FileOpen", "path": "/var/log/x"},
        ),
    ]

    store = EventStore()
    store.add_many(events)

    catalog = RuleCatalog(RULES)
    tools = InvestigationTools(store, catalog)

    return store, catalog, tools
