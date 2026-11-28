"""Strictly read-only Linux/VPS host security auditor emitting UnifiedFinding objects."""

from __future__ import annotations

import glob as py_glob
import json
from pathlib import Path
import re
import socket
import stat
import subprocess
from typing import Callable, Dict, List, Optional, Sequence, Tuple, Union

from pydantic import BaseModel

from src.ingestors.prowler_ocsf import UnifiedFinding

_EXPOSED_DB_PORTS: Dict[int, str] = {
    5432: "PostgreSQL",
    3306: "MySQL",
    27017: "MongoDB",
    6379: "Redis",
}

_WILDCARD_HOSTS = {"0.0.0.0", "*", "::", "[::]", ":::"}


class CommandResult(BaseModel):
    """Captured output of a read-only diagnostic command."""

    returncode: int = 0
    stdout: str = ""
    stderr: str = ""


CommandRunner = Callable[[Sequence[str]], CommandResult]
FileModeReader = Callable[[Path], int]


def _default_run_cmd(cmd: Sequence[str]) -> CommandResult:
    try:
        proc = subprocess.run(
            list(cmd),
            capture_output=True,
            text=True,
            timeout=10,
            shell=False,
            check=False,
        )
        return CommandResult(returncode=proc.returncode, stdout=proc.stdout or "", stderr=proc.stderr or "")
    except (FileNotFoundError, PermissionError, OSError, subprocess.TimeoutExpired) as exc:
        return CommandResult(returncode=127, stdout="", stderr=str(exc))


def _default_file_mode_reader(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def _strip_ssh_comment(line: str) -> str:
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return ""
    return stripped


class VPSHostAuditor:
    """
    Read-only Ubuntu/Debian VPS host auditor covering:
    1. Docker-UFW iptables bypass detection
    2. SSH hardening drift (/etc/ssh/sshd_config + sshd_config.d/*.conf)
    3. Exposed local databases/caches (5432, 3306, 27017, 6379)
    4. Unattended upgrades & kernel/TLS private-key hygiene
    """

    def __init__(
        self,
        hostname: Optional[str] = None,
        root_path: Union[str, Path] = "/",
        run_cmd: Optional[CommandRunner] = None,
        file_mode_reader: Optional[FileModeReader] = None,
    ):
        self.hostname = hostname or socket.gethostname() or "vps-host"
        self.root_path = Path(root_path)
        self.run_cmd: CommandRunner = run_cmd or _default_run_cmd
        self.file_mode_reader: FileModeReader = file_mode_reader or _default_file_mode_reader

    def _host_path(self, posix_rel: str) -> Path:
        rel = posix_rel.lstrip("/")
        return self.root_path / rel

    def _finding(
        self,
        check_id: str,
        title: str,
        severity: str,
        status: str,
        resource_suffix: str,
        remediation_text: str = "",
        raw_metadata: Optional[dict] = None,
    ) -> UnifiedFinding:
        resource_id = f"{self.hostname}:{resource_suffix}"
        return UnifiedFinding(
            finding_id=f"vps-{self.hostname}-{check_id}-{resource_suffix}".replace(" ", "_"),
            provider="linux",
            check_id=check_id,
            title=title,
            severity=severity,
            status=status,
            resource_id=resource_id,
            region="host-local",
            account_id=self.hostname,
            remediation_text=remediation_text,
            source_tool="vps_host_auditor",
            raw_metadata=raw_metadata or {},
        )

    def audit_docker_ufw_bypass(self) -> List[UnifiedFinding]:
        ufw_res = self.run_cmd(["ufw", "status"])
        if ufw_res.returncode != 0 and not ufw_res.stdout.strip():
            return [
                self._finding(
                    check_id="vps_docker_ufw_bypass",
                    title="Unable to verify UFW status (ufw command unavailable or requires privileges)",
                    severity="INFO",
                    status="MANUAL",
                    resource_suffix="ufw-docker",
                    remediation_text="Run `sudo ufw status` and inspect iptables DOCKER chain manually.",
                    raw_metadata={"stderr": ufw_res.stderr},
                )
            ]

        ufw_active = "status: active" in ufw_res.stdout.lower()
        if not ufw_active:
            return [
                self._finding(
                    check_id="vps_docker_ufw_bypass",
                    title="UFW firewall is inactive; host firewall boundary is not enforced",
                    severity="HIGH",
                    status="FAIL",
                    resource_suffix="ufw-status",
                    remediation_text="Enable UFW with default deny incoming and allow only required SSH/HTTPS ports.",
                    raw_metadata={"ufw_stdout": ufw_res.stdout},
                )
            ]

        docker_ipt = self.run_cmd(["iptables", "-L", "DOCKER", "-n"])
        ss_res = self.run_cmd(["ss", "-tulnp"])

        exposed_ports: set[str] = set()
        if docker_ipt.returncode == 0 and docker_ipt.stdout:
            for line in docker_ipt.stdout.splitlines():
                if "ACCEPT" not in line.upper():
                    continue
                if "0.0.0.0/0" in line or "::/0" in line:
                    dpt_match = re.search(r"\bdpt:(\d+)", line)
                    if dpt_match:
                        exposed_ports.add(dpt_match.group(1))

        if ss_res.returncode == 0 and ss_res.stdout:
            for line in ss_res.stdout.splitlines():
                if "docker-proxy" not in line and "dockerd" not in line:
                    continue
                for host, port in _extract_listen_host_ports(line):
                    if host in _WILDCARD_HOSTS:
                        exposed_ports.add(str(port))

        if exposed_ports:
            ports_list = sorted(exposed_ports, key=lambda p: int(p))
            return [
                self._finding(
                    check_id="vps_docker_ufw_bypass",
                    title=f"Docker exposes port(s) {', '.join(ports_list)} on 0.0.0.0 bypassing active UFW rules",
                    severity="CRITICAL",
                    status="FAIL",
                    resource_suffix="ufw-docker",
                    remediation_text=(
                        "Bind Docker published ports to 127.0.0.1 (e.g. 127.0.0.1:8088:8088) "
                        "behind Caddy/Nginx, or restrict traffic in the DOCKER-USER iptables chain."
                    ),
                    raw_metadata={"exposed_ports": ports_list},
                )
            ]

        return [
            self._finding(
                check_id="vps_docker_ufw_bypass",
                title="UFW is active and no Docker 0.0.0.0 iptables bypass bindings were detected",
                severity="INFO",
                status="PASS",
                resource_suffix="ufw-docker",
            )
        ]

    def _parse_ssh_directives(self) -> Tuple[Dict[str, str], List[str]]:
        main_cfg = self._host_path("/etc/ssh/sshd_config")
        directives: Dict[str, str] = {}
        scanned_files: List[str] = []
        visited: set[Path] = set()

        def read_cfg(path: Path) -> None:
            resolved = path.resolve()
            if resolved in visited or not path.is_file():
                return
            visited.add(resolved)
            scanned_files.append(str(path))
            for raw_line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = _strip_ssh_comment(raw_line)
                if not line:
                    continue
                parts = line.split(None, 1)
                if len(parts) < 2:
                    continue
                key = parts[0].lower()
                val = parts[1].strip()
                if key == "match":
                    break
                if key == "include":
                    for pattern in val.split():
                        target_pattern = (
                            str(self._host_path(pattern)) if pattern.startswith("/") else str(path.parent / pattern)
                        )
                        for inc_file in sorted(py_glob.glob(target_pattern)):
                            read_cfg(Path(inc_file))
                    continue
                # OpenSSH first-match-wins semantics
                if key not in directives:
                    directives[key] = val

        read_cfg(main_cfg)

        dropin_dir = self._host_path("/etc/ssh/sshd_config.d")
        if dropin_dir.is_dir():
            for conf in sorted(dropin_dir.glob("*.conf")):
                read_cfg(conf)

        return directives, scanned_files

    def audit_ssh_hardening(self) -> List[UnifiedFinding]:
        directives, scanned_files = self._parse_ssh_directives()
        if not scanned_files:
            return [
                self._finding(
                    check_id="vps_ssh_hardening_drift",
                    title="SSH configuration (/etc/ssh/sshd_config) not found or unreadable",
                    severity="INFO",
                    status="MANUAL",
                    resource_suffix="sshd_config",
                    remediation_text="Verify /etc/ssh/sshd_config permissions and audit SSH directives manually.",
                )
            ]

        drifts: List[str] = []
        severity = "MEDIUM"

        permit_root = directives.get("permitrootlogin", "prohibit-password").lower()
        if permit_root == "yes":
            drifts.append("PermitRootLogin=yes (expected no or prohibit-password)")
            severity = "CRITICAL"

        password_auth = directives.get("passwordauthentication", "yes").lower()
        if password_auth != "no":
            drifts.append(f"PasswordAuthentication={password_auth} (expected no)")
            if severity != "CRITICAL":
                severity = "HIGH"

        pubkey_auth = directives.get("pubkeyauthentication", "yes").lower()
        if pubkey_auth != "yes":
            drifts.append(f"PubkeyAuthentication={pubkey_auth} (expected yes)")
            if severity != "CRITICAL":
                severity = "HIGH"

        max_auth_raw = directives.get("maxauthtries", "6")
        try:
            max_auth = int(max_auth_raw.split()[0])
            if max_auth > 4:
                drifts.append(f"MaxAuthTries={max_auth} (expected <= 4)")
        except ValueError:
            drifts.append(f"MaxAuthTries={max_auth_raw!r} (unparseable, expected <= 4)")

        if drifts:
            return [
                self._finding(
                    check_id="vps_ssh_hardening_drift",
                    title="SSH hardening drift detected: " + "; ".join(drifts),
                    severity=severity,
                    status="FAIL",
                    resource_suffix="sshd_config",
                    remediation_text=(
                        "Set PermitRootLogin no, PasswordAuthentication no, PubkeyAuthentication yes, "
                        "and MaxAuthTries 3 in /etc/ssh/sshd_config.d/99-hardening.conf and reload sshd."
                    ),
                    raw_metadata={"directives": directives, "drifts": drifts, "files": scanned_files},
                )
            ]

        return [
            self._finding(
                check_id="vps_ssh_hardening_drift",
                title="SSH server configuration meets hardening baseline",
                severity="INFO",
                status="PASS",
                resource_suffix="sshd_config",
                raw_metadata={"directives": directives, "files": scanned_files},
            )
        ]

    def audit_exposed_databases(self) -> List[UnifiedFinding]:
        ss_res = self.run_cmd(["ss", "-tulnp"])
        if ss_res.returncode != 0 and not ss_res.stdout.strip():
            return [
                self._finding(
                    check_id="vps_exposed_local_database",
                    title="Unable to inspect listening sockets via `ss -tulnp`",
                    severity="INFO",
                    status="MANUAL",
                    resource_suffix="sockets",
                    remediation_text="Run `ss -tulnp` on host to ensure DB ports bind only to 127.0.0.1.",
                )
            ]

        exposed: List[Tuple[str, int, str]] = []
        seen: set[Tuple[str, int]] = set()
        for line in ss_res.stdout.splitlines():
            for host, port in _extract_listen_host_ports(line):
                if port in _EXPOSED_DB_PORTS and host in _WILDCARD_HOSTS:
                    svc = _EXPOSED_DB_PORTS[port]
                    if (svc, port) not in seen:
                        seen.add((svc, port))
                        exposed.append((svc, port, host))

        if not exposed:
            return [
                self._finding(
                    check_id="vps_exposed_local_database",
                    title="No database or cache ports (5432, 3306, 27017, 6379) exposed on wildcard interfaces",
                    severity="INFO",
                    status="PASS",
                    resource_suffix="databases",
                )
            ]

        findings: List[UnifiedFinding] = []
        for svc, port, host in sorted(exposed, key=lambda x: x[1]):
            findings.append(
                self._finding(
                    check_id="vps_exposed_local_database",
                    title=f"{svc} is listening on wildcard address {host}:{port}",
                    severity="CRITICAL",
                    status="FAIL",
                    resource_suffix=f"{svc.lower()}:{port}",
                    remediation_text=f"Bind {svc} exclusively to 127.0.0.1:{port} or private VPC interface.",
                    raw_metadata={"service": svc, "port": port, "bind_host": host},
                )
            )
        return findings

    def audit_unattended_upgrades_and_hygiene(self) -> List[UnifiedFinding]:
        findings: List[UnifiedFinding] = []

        # 1. Unattended upgrades check
        auto_upgrades = self._host_path("/etc/apt/apt.conf.d/20auto-upgrades")
        periodic_file = self._host_path("/etc/apt/apt.conf.d/10periodic")
        cfg_text = ""
        for candidate in (auto_upgrades, periodic_file):
            if candidate.is_file():
                cfg_text += "\n" + candidate.read_text(encoding="utf-8", errors="ignore")

        if not cfg_text.strip():
            findings.append(
                self._finding(
                    check_id="vps_unattended_upgrades",
                    title="APT unattended-upgrades configuration not present (non-Debian or unconfigured)",
                    severity="INFO",
                    status="MANUAL",
                    resource_suffix="unattended-upgrades",
                    remediation_text="Install and enable unattended-upgrades (`dpkg-reconfigure -plow unattended-upgrades`).",
                )
            )
        else:
            enabled = bool(re.search(r'APT::Periodic::Unattended-Upgrade\s+"1"', cfg_text))
            if enabled:
                findings.append(
                    self._finding(
                        check_id="vps_unattended_upgrades",
                        title="Automatic security updates via unattended-upgrades are enabled",
                        severity="INFO",
                        status="PASS",
                        resource_suffix="unattended-upgrades",
                    )
                )
            else:
                findings.append(
                    self._finding(
                        check_id="vps_unattended_upgrades",
                        title="Unattended security upgrades are disabled in apt configuration",
                        severity="MEDIUM",
                        status="FAIL",
                        resource_suffix="unattended-upgrades",
                        remediation_text='Set APT::Periodic::Unattended-Upgrade "1"; in /etc/apt/apt.conf.d/20auto-upgrades.',
                    )
                )

        # 2. World-readable private keys check
        key_globs = [
            "/etc/ssh/ssh_host_*_key",
            "/etc/ssl/private/*.key",
            "/etc/ssl/private/*.pem",
            "/etc/letsencrypt/live/*/privkey.pem",
            "/root/.ssh/id_*",
            "/home/*/.ssh/id_*",
        ]
        insecure_keys: List[Dict[str, str]] = []
        inspected_count = 0
        for g in key_globs:
            for matched in sorted(py_glob.glob(str(self._host_path(g)))):
                key_path = Path(matched)
                if not key_path.is_file() or key_path.name.endswith(".pub"):
                    continue
                inspected_count += 1
                try:
                    mode = self.file_mode_reader(key_path)
                except OSError:
                    continue
                if mode & 0o007:
                    insecure_keys.append({"path": str(key_path), "mode": oct(mode)})

        if insecure_keys:
            paths_str = ", ".join(k["path"] for k in insecure_keys)
            findings.append(
                self._finding(
                    check_id="vps_private_key_permissions",
                    title=f"World-accessible private key file(s) detected: {paths_str}",
                    severity="CRITICAL",
                    status="FAIL",
                    resource_suffix="private-keys",
                    remediation_text="Restrict private key permissions immediately (`chmod 600 <key_path>`).",
                    raw_metadata={"insecure_keys": insecure_keys},
                )
            )
        elif inspected_count > 0:
            findings.append(
                self._finding(
                    check_id="vps_private_key_permissions",
                    title="Private key permissions meet restrictive mode requirements",
                    severity="INFO",
                    status="PASS",
                    resource_suffix="private-keys",
                )
            )

        # 3. Kernel ASLR / ICMP redirect hygiene via read-only sysctl
        sysctl_res = self.run_cmd(
            ["sysctl", "kernel.randomize_va_space", "net.ipv4.conf.all.accept_redirects"]
        )
        if sysctl_res.returncode == 0 and sysctl_res.stdout.strip():
            bad_sysctl: List[str] = []
            for line in sysctl_res.stdout.splitlines():
                if "=" not in line:
                    continue
                k, v = [part.strip() for part in line.split("=", 1)]
                if k == "kernel.randomize_va_space" and v != "2":
                    bad_sysctl.append(f"{k}={v} (expected 2)")
                elif k == "net.ipv4.conf.all.accept_redirects" and v != "0":
                    bad_sysctl.append(f"{k}={v} (expected 0)")
            if bad_sysctl:
                findings.append(
                    self._finding(
                        check_id="vps_kernel_sysctl_hygiene",
                        title="Kernel sysctl hardening drift: " + "; ".join(bad_sysctl),
                        severity="MEDIUM",
                        status="FAIL",
                        resource_suffix="sysctl",
                        remediation_text="Set kernel.randomize_va_space=2 and net.ipv4.conf.all.accept_redirects=0 in /etc/sysctl.d/99-hardening.conf.",
                        raw_metadata={"drifts": bad_sysctl},
                    )
                )
            else:
                findings.append(
                    self._finding(
                        check_id="vps_kernel_sysctl_hygiene",
                        title="Kernel ASLR and ICMP redirect sysctl settings are hardened",
                        severity="INFO",
                        status="PASS",
                        resource_suffix="sysctl",
                    )
                )

        return findings

    def run_audit(self) -> List[UnifiedFinding]:
        """Run all read-only VPS host checks and return normalized UnifiedFinding objects."""
        results: List[UnifiedFinding] = []
        results.extend(self.audit_docker_ufw_bypass())
        results.extend(self.audit_ssh_hardening())
        results.extend(self.audit_exposed_databases())
        results.extend(self.audit_unattended_upgrades_and_hygiene())
        return results


def _extract_listen_host_ports(line: str) -> List[Tuple[str, int]]:
    matches: List[Tuple[str, int]] = []
    for token in line.split():
        # Match IPv6 [::]:port or :::port or IPv4 0.0.0.0:port or *:port or 127.0.0.1:port
        m = re.match(r"^(\[::1?\]|::|0\.0\.0\.0|127\.0\.0\.1|\*):(\d+)$", token)
        if m:
            matches.append((m.group(1), int(m.group(2))))
            continue
        m_triple = re.match(r"^:::(\d+)$", token)
        if m_triple:
            matches.append((":::", int(m_triple.group(1))))
    return matches


def audit_vps_host(
    hostname: Optional[str] = None,
    root_path: Union[str, Path] = "/",
    run_cmd: Optional[CommandRunner] = None,
    file_mode_reader: Optional[FileModeReader] = None,
    output_json_path: Optional[Union[str, Path]] = None,
) -> List[UnifiedFinding]:
    """Run read-only VPS host audit and optionally serialize UnifiedFinding list to JSON."""
    auditor = VPSHostAuditor(
        hostname=hostname,
        root_path=root_path,
        run_cmd=run_cmd,
        file_mode_reader=file_mode_reader,
    )
    findings = auditor.run_audit()
    if output_json_path is not None:
        out = Path(output_json_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        payload = [f.model_dump(mode="json") for f in findings]
        out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return findings
