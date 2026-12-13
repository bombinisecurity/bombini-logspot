#!/usr/bin/env bash
# Triggers every rule of the examples/rules pack that can be triggered on a
# plain Ubuntu host.
#
# Each step is wrapped in `step <RuleName>`, which prints a marker to stdout so
# the events in bombini.log can be correlated with the action that produced
# them. Steps that need a binary or a service this host does not have are
# skipped and reported on stderr.
#
# Run it as a user with passwordless sudo: some triggers need root, and a few
# rules only match when the effective uid is 0.
set -u

SUDO="sudo"
SKIPPED=()
FAILED=()

step() {
    printf '\n=== %s\n' "$1"
    sleep 0.3
}

skip() {
    printf 'SKIP %s: %s\n' "$1" "$2" >&2
    SKIPPED+=("$1: $2")
}

have() {
    command -v "$1" >/dev/null 2>&1
}

# wait_call: how long to pause after a network step, so the events land in the
# log before bombini is stopped.
wait_call() {
    sleep 0.5
}

# ---------------------------------------------------------------------------
# procmon: setuid / setgid / capset / userns / ptrace / bprm_check
# ---------------------------------------------------------------------------

if have python3; then
    step SetuidToRoot
    # euid 0 -> 1000 -> 0. The intermediate step is what makes the kernel call
    # task_fix_setuid for a real credential change.
    $SUDO python3 -c 'import os; os.seteuid(1000); os.seteuid(0)'

    step SetgidToRoot
    $SUDO python3 -c 'import os; os.setegid(1000); os.setegid(0)'
else
    skip SetuidToRoot "python3 is not installed"
    skip SetgidToRoot "python3 is not installed"
fi

if have setpriv; then
    step PrivilegedCapabilitiesRaised
    $SUDO setpriv --inh-caps +sys_admin --bounding-set +sys_admin /bin/true
else
    skip PrivilegedCapabilitiesRaised "setpriv (util-linux) is not installed"
fi

if have unshare; then
    # Unprivileged user namespaces: no sudo, so the process does not carry
    # CAP_SYS_ADMIN yet.
    step UnprivilegedUserNamespace
    unshare -Ur /bin/true
else
    skip UnprivilegedUserNamespace "unshare (util-linux) is not installed"
fi

if have strace; then
    step ProcessInspectionTool
    # PTRACE_TRACEME goes through security_ptrace_traceme, not through the
    # ptrace_access_check hook, so attach to a live process instead.
    sleep 5 &
    TRACE_TARGET=$!
    $SUDO strace -f -p "$TRACE_TARGET" -o /dev/null &
    STRACE_PID=$!
    sleep 0.5
    kill "$STRACE_PID" 2>/dev/null || true
    kill "$TRACE_TARGET" 2>/dev/null || true
    wait "$STRACE_PID" 2>/dev/null || true
else
    skip ProcessInspectionTool "strace is not installed"
fi

# ShellSpawnedByServer and RootShellSpawnedByServer are not triggered: the
# pack scopes them to server_binaries (nginx, node, java, ...), and none of
# those is installed here. Install one to cover them; the trigger is simply
# `<server> -c 'bash'` and `sudo <server> -c 'bash'`.
skip ShellSpawnedByServer "no server binary from server_binaries is installed"
skip RootShellSpawnedByServer "no server binary from server_binaries is installed"

step ExecFromWritablePath
cp "$(command -v sleep)" /dev/shm/bombini-demo-exec
chmod +x /dev/shm/bombini-demo-exec
/dev/shm/bombini-demo-exec 0.1
rm -f /dev/shm/bombini-demo-exec

if have xargs; then
    step GtfobinsShellEscape
    # xargs is a GTFOBin: a privileged process that spawns a root shell.
    $SUDO xargs -a /dev/null /bin/bash -c true
else
    skip GtfobinsShellEscape "xargs is not installed"
fi

step UserManagementToolExec
$SUDO useradd --help >/dev/null 2>&1 || true

# Several tools in the rule list are symlinks to a versioned binary on Ubuntu
# (nc -> nc.openbsd, socat -> socat1) and the rule matches the file name of the
# executed binary, so pick a tool that is a real file.
if have tcpdump; then
    step NetworkToolExec
    tcpdump --version >/dev/null 2>&1 || true
elif have socat; then
    step NetworkToolExec
    socat -V >/dev/null 2>&1 || true
elif have nc; then
    step NetworkToolExec
    nc -h >/dev/null 2>&1 || true
else
    skip NetworkToolExec "none of tcpdump, socat, nc is installed"
fi

if systemctl is-active --quiet ssh 2>/dev/null; then
    step SshdSpawnsNonShell
    # The listener re-executes itself for every accepted connection, so a
    # failed login is enough: sshd is a child of sshd and is not a shell.
    ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=3 \
        127.0.0.1 true >/dev/null 2>&1 || true
    wait_call
else
    skip SshdSpawnsNonShell "sshd is not running"
fi

if have runc; then
    step ContainerShellExec
    # A minimal container whose init is a shell, run straight through runc.
    RUNC_DIR=$(mktemp -d)
    cat >"$RUNC_DIR/config.json" <<'EOF'
{
  "ociVersion": "1.0.2",
  "process": {
    "terminal": false,
    "args": ["/bin/sh", "-c", "true"],
    "env": ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"],
    "cwd": "/"
  },
  "root": {"path": "/", "readonly": true},
  "hostname": "bombini-demo",
  "linux": {
    "namespaces": [
      {"type": "pid"}, {"type": "ipc"}, {"type": "uts"}, {"type": "mount"},
      {"type": "network"}
    ]
  }
}
EOF
    if ! $SUDO runc --root "$RUNC_DIR/state" run bombini-demo \
        <"$RUNC_DIR/config.json" >/dev/null 2>&1; then
        # runc read the config from the bundle on stdin in some versions only;
        # retry with the file on disk.
        if ! (cd "$RUNC_DIR" && $SUDO runc --root "$RUNC_DIR/state" run \
            bombini-demo >/dev/null 2>&1); then
            skip ContainerShellExec "runc could not start a container here"
        fi
    fi
    $SUDO rm -rf "$RUNC_DIR"
else
    skip ContainerShellExec "runc is not installed"
fi

# ---------------------------------------------------------------------------
# filemon: file_open / path_unlink / path_chmod / mmap_file / path_truncate
# ---------------------------------------------------------------------------

step SensitiveFileReadByUntrusted
$SUDO cat /etc/shadow >/dev/null

step AuthorizedKeysWrite
$SUDO mkdir -p /root/.ssh
$SUDO touch /root/.ssh/authorized_keys

# The rules below operate on a scratch file in LOG_DIR, so nothing else in
# /var/log is touched. run.sh points it into the runtime directory.
LOG_DIR=${LOG_DIR:-/var/log/bombini}
$SUDO mkdir -p "$LOG_DIR"
$SUDO touch "$LOG_DIR/bombini-demo.log"

step LogFileTruncateOnOpen
# A shell redirect opens the log with O_TRUNC.
$SUDO sh -c ": > '$LOG_DIR/bombini-demo.log'"

step FileCreatedInDev
$SUDO touch /dev/bombini-demo
$SUDO rm -f /dev/bombini-demo

step CronJobScheduled
$SUDO touch /etc/cron.d/bombini-demo
$SUDO rm -f /etc/cron.d/bombini-demo

step ShellStartupFileModified
$SUDO touch /root/.bashrc

step SshDirectoryReadByNonSsh
$SUDO cat /root/.ssh/known_hosts >/dev/null 2>&1 || $SUDO ls /root/.ssh >/dev/null

step KernelSurfaceWrite
# Write the current value back: the rule matches on the open, not the content.
CORE_PATTERN=$(cat /proc/sys/kernel/core_pattern)
printf '%s' "$CORE_PATTERN" | $SUDO tee /proc/sys/kernel/core_pattern >/dev/null

step LdPreloadWrite
LD_PRELOAD_EXISTED=0
[ -e /etc/ld.so.preload ] && LD_PRELOAD_EXISTED=1
$SUDO touch /etc/ld.so.preload
[ "$LD_PRELOAD_EXISTED" -eq 0 ] && $SUDO rm -f /etc/ld.so.preload

step AgentMapTamper
PIN_DIR=$(sed -n 's/^maps_pin_path:[[:space:]]*//p' \
    "${CONFIG_DIR:-/home/user/rules-demo/config}/config.yaml" 2>/dev/null)
PIN_DIR=${PIN_DIR:-/sys/fs/bpf/bombini}
if $SUDO test -d "$PIN_DIR" && have bpftool; then
    # /sys/fs/bpf is mode 0700 root, so the lookup needs sudo as well.
    MAP=$($SUDO find "$PIN_DIR" -maxdepth 1 -type f | head -1)
    if [ -n "$MAP" ]; then
        $SUDO bpftool map show pinned "$MAP" >/dev/null 2>&1 || true
    else
        skip AgentMapTamper "no pinned map under $PIN_DIR"
    fi
else
    skip AgentMapTamper "no pinned maps at $PIN_DIR or bpftool is missing"
fi

step ShellHistoryDeleted
touch "$HOME/.bash_history"
rm -f "$HOME/.bash_history"

step LogFileDeleted
$SUDO touch "$LOG_DIR/bombini-demo.log"
$SUDO rm -f "$LOG_DIR/bombini-demo.log"

step SetuidBitSet
touch /tmp/bombini-demo-suid
chmod u+s /tmp/bombini-demo-suid
rm -f /tmp/bombini-demo-suid

step SystemBinaryMadeWritable
$SUDO chmod g+w /usr/bin/true
$SUDO chmod g-w /usr/bin/true

step ExecutableMapOfWritablePath
cp "$(command -v sleep)" /dev/shm/bombini-demo-mmap
chmod +x /dev/shm/bombini-demo-mmap
/dev/shm/bombini-demo-mmap 0.1
rm -f /dev/shm/bombini-demo-mmap

$SUDO touch "$LOG_DIR/bombini-demo.log"
step LogFileTruncated
$SUDO truncate -s 0 "$LOG_DIR/bombini-demo.log"
$SUDO rm -f "$LOG_DIR/bombini-demo.log"

# ---------------------------------------------------------------------------
# netmon: egress / socket_create
# ---------------------------------------------------------------------------

if have nc; then
    step EgressOutsidePrivateNetwork
    # TEST-NET-3: a public address nothing listens on, which is fine — the
    # rule matches the connection attempt.
    nc -z -w 1 203.0.113.1 80 >/dev/null 2>&1 || true
    wait_call

    step CloudMetadataAccess
    nc -z -w 1 169.254.169.254 80 >/dev/null 2>&1 || true
    wait_call

    step MiningPoolPort
    nc -z -w 1 127.0.0.1 3333 >/dev/null 2>&1 || true
    wait_call
else
    skip EgressOutsidePrivateNetwork "nc is not installed"
    skip CloudMetadataAccess "nc is not installed"
    skip MiningPoolPort "nc is not installed"
fi

if have ssh; then
    step SshToNonStandardPort
    ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=3 \
        -p 8443 127.0.0.1 true >/dev/null 2>&1 || true
    wait_call
else
    skip SshToNonStandardPort "ssh is not installed"
fi

if have python3; then
    step PacketSocketCreated
    $SUDO python3 -c 'import socket; socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
' >/dev/null 2>&1 || true


    step RawSocketCreated
    $SUDO python3 -c 'import socket, os
socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
' >/dev/null 2>&1 || true
else
    skip PacketSocketCreated "python3 is not installed"
    skip RawSocketCreated "python3 is not installed"
fi

# ---------------------------------------------------------------------------
# kernelmon: bpf_prog_load / bpf_prog
# ---------------------------------------------------------------------------

# Both rules look for a tracing tool that is not on their allow-list. The
# allow-lists name the tools, so running a copy under another name is exactly
# the "unknown tool" the rules describe.

if have bpftrace; then
    BPFTRACE_COPY=$(mktemp -u /tmp/bombini-demo-bpftrace.XXXXXX)
    cp "$(command -v bpftrace)" "$BPFTRACE_COPY"
    chmod +x "$BPFTRACE_COPY"
    step TracingProgramLoadedByUnknownTool
    timeout 10 "$BPFTRACE_COPY" -e 'kprobe:vfs_read { exit(); }' >/dev/null 2>&1 || true
    rm -f "$BPFTRACE_COPY"
else
    skip TracingProgramLoadedByUnknownTool "bpftrace is not installed"
fi

if have bpftool; then
    BPFTOOL_COPY=$(mktemp -u /tmp/bombini-demo-bpftool.XXXXXX)
    cp "$(command -v bpftool)" "$BPFTOOL_COPY"
    chmod +x "$BPFTOOL_COPY"
    step ProgramAccessedByUnknownTool
    # Reading program fds needs CAP_BPF, and the renamed copy is what makes the
    # tool unknown to the rule.
    $SUDO "$BPFTOOL_COPY" prog show >/dev/null 2>&1 || true
    rm -f "$BPFTOOL_COPY"
else
    skip ProgramAccessedByUnknownTool "bpftool is not installed"
fi

# ---------------------------------------------------------------------------
printf '\n=== triggers done\n'
if [ ${#SKIPPED[@]} -ne 0 ]; then
    printf 'skipped %d step(s):\n' "${#SKIPPED[@]}" >&2
    printf '  %s\n' "${SKIPPED[@]}" >&2
fi
