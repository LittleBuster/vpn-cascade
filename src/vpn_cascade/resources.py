"""Assemble remote payloads from the project's readable source files.

The role-specific installers exist only in memory and on the target VPS. Their
heredoc format is retained because the remote adapter reads that format and
the deployed server keeps an installer snapshot for recovery.
"""
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[2]
BOOTSTRAP_RESULT = '\nprintf "VPN_SUPER_BOOTSTRAP_OK\\n"\n'
ROLE_TEMPLATE = 'ROLE="${VPN_ROLE:-ru}"'
PYTHON_START = 'cat > "$RUNTIME" <<\'__VPN_CASCADE_PYTHON_EOF__\'\n'
PYTHON_END = '\n__VPN_CASCADE_PYTHON_EOF__\n'
INSTALLER_START = '\nWORK_DIR="$(mktemp -d /tmp/vpn-cascade-installer.XXXXXXXX)"\nRUNTIME="$WORK_DIR/cascade.py"\n'
INSTALLER_END = 'python3 -B "$RUNTIME" --role "$ROLE" --installer "$INSTALLER" "$@"\n'


def build_installer(role):
    """Return a self-contained server installer without checked-in duplicates."""
    if role not in ("ru", "arm"):
        raise ValueError("Unknown VPN server role: " + str(role))
    bootstrap = (PROJECT_ROOT / "server/bootstrap.sh").read_text(encoding="utf-8")
    runtime = (PROJECT_ROOT / "server/cascade.py").read_text(encoding="utf-8")
    if bootstrap.count(ROLE_TEMPLATE) != 1 or not bootstrap.endswith(BOOTSTRAP_RESULT):
        raise ValueError("Unrecognized server/bootstrap.sh template")
    if PYTHON_END.strip() in runtime:
        raise ValueError("The server runtime contains the installer heredoc delimiter")
    bootstrap = bootstrap[:-len(BOOTSTRAP_RESULT)]
    bootstrap = bootstrap.replace(ROLE_TEMPLATE, "ROLE='" + role + "'")
    return (bootstrap + INSTALLER_START + PYTHON_START + runtime.rstrip("\n")
            + PYTHON_END + INSTALLER_END).encode("utf-8")


def read_resources():
    """Return the same flat remote payload contract used by the SSH transport."""
    return {
        "install_arm.sh": build_installer("arm"),
        "install_ru.sh": build_installer("ru"),
        "remote_worker.py": (PROJECT_ROOT / "remote/remote_worker.py").read_bytes(),
        "traffic_tests.py": (PROJECT_ROOT / "remote/traffic_tests.py").read_bytes(),
        "geoip_manager.py": (PROJECT_ROOT / "remote/geoip_manager.py").read_bytes(),
        "geoip_update.py": (PROJECT_ROOT / "server/geoip_update.py").read_bytes(),
        "uninstall.py": (PROJECT_ROOT / "remote/uninstall.py").read_bytes(),
    }
