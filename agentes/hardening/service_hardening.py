import os
from typing import Dict, List, Tuple


class ServiceHardening:
    """
    Audits systemd service units and generates hardened ones, using Linux namespaces,
    filesystem isolation and privilege restrictions.
    """

    SYSTEMD_SERVICE_TEMPLATE = """[Unit]
Description=Hardened application service
After=network.target

[Service]
Type=simple
User=appuser
Group=appgroup
WorkingDirectory=/opt/my_app
ExecStart=/usr/bin/python3 /opt/my_app/main.py
Restart=on-failure

# ---------------------------------------------------------
# Hardening and isolation directives
# ---------------------------------------------------------
# The process can never gain new privileges (setuid/setgid binaries)
NoNewPrivileges=true

# Mount the whole OS filesystem read-only, except the paths listed below
ProtectSystem=strict
ReadWritePaths=/var/log/my_app /tmp

# No access to /home, /root or /run/user
ProtectHome=true

# Private /tmp namespace for this service
PrivateTmp=true

# Hide hardware devices under /dev
PrivateDevices=true

# Block changes to kernel tunables (sysctl)
ProtectKernelTunables=true

# Block loading kernel modules
ProtectKernelModules=true

# Empty bounding set: the process holds no Linux capabilities at all
CapabilityBoundingSet=

[Install]
WantedBy=multi-user.target
"""

    @staticmethod
    def generate_hardened_service(target_path: str) -> str:
        """
        Write the hardened unit template to target_path and return the path.
        """
        with open(target_path, "w", encoding="utf-8") as f:
            f.write(ServiceHardening.SYSTEMD_SERVICE_TEMPLATE)
        return target_path

    @staticmethod
    def audit_systemd_service(filepath: str) -> List[Tuple[str, str, str]]:
        """
        Check a systemd .service file for the essential isolation directives.
        Returns (directive, level, message) tuples, or a single OK entry.
        """
        findings = []
        if not os.path.exists(filepath):
            return [("N/A", "ERROR", f"Service file '{filepath}' does not exist.")]

        with open(filepath, "r", encoding="utf-8") as f:
            content = f.read()

        # Every assignment of each directive, in file order. Comments are skipped, because a
        # commented-out directive enforces nothing even though its text is present in the file.
        # Case is kept: systemd reads booleans in any case but the other values only as written.
        assignments: Dict[str, List[str]] = {}
        for raw in content.splitlines():
            line = raw.strip()
            if not line or line.startswith(("#", ";")) or "=" not in line:
                continue
            key, _, value = line.partition("=")
            assignments.setdefault(key.strip(), []).append(value.strip().strip('"'))

        # systemd reads these directives with parse_boolean(), which accepts every spelling
        # below in any case ('NoNewPrivileges=Y' is on). An empty value is not among them:
        # systemd 259 rejects 'ProtectHome=' like any other value it cannot parse.
        true_values = {"1", "yes", "y", "true", "t", "on"}
        disabled_values = {"0", "no", "n", "false", "f", "off"}
        essential_directives = [
            # (directive, values besides a boolean that enable the protection, level, why it
            # matters). systemd looks these up as written: 'ProtectHome=Read-Only' is
            # rejected and the directive enforces nothing.
            ("NoNewPrivileges", set(), "HIGH",
             "It prevents privilege escalation through setuid binaries."),
            ("ProtectSystem", {"full", "strict"}, "MEDIUM",
             "It protects system files (/usr, /boot, /etc) against writes."),
            # read-only and tmpfs are deliberate settings, not mistakes: a service that lives
            # in a home directory cannot run with ProtectHome=true, which hides /home entirely.
            ("ProtectHome", {"read-only", "tmpfs"}, "MEDIUM",
             "It isolates users' home directories."),
            # 'disconnected' (systemd 257+) is a private /tmp without the /var/tmp link.
            ("PrivateTmp", {"disconnected"}, "LOW",
             "It isolates the temporary files directory /tmp."),
        ]

        for key, keywords, level, reason in essential_directives:
            values = assignments.get(key)
            if not values:
                findings.append((key, level, f"Missing isolation directive '{key}='. {reason}"))
                continue
            # systemd applies the assignments in order and skips, with a warning, one it cannot
            # parse: the last value it accepted is the one in force, and a typo after it
            # changes nothing.
            effective = next((v for v in reversed(values)
                              if v.lower() in true_values | disabled_values or v in keywords), None)
            if effective is None:
                # No value systemd accepts, so the directive enforces nothing.
                valid = ", ".join(sorted(keywords) + ["true"])
                findings.append((key, level, f"'{key}={values[-1]}' is not a value systemd accepts "
                                             f"(valid: {valid}). {reason}"))
            elif effective.lower() in disabled_values:
                findings.append((key, level, f"'{key}={effective}' disables the protection. {reason}"))

        if not findings:
            findings.append(("SYSTEMD", "OK", "The service file has the essential isolation directives."))

        return findings
