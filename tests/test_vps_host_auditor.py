import json
from pathlib import Path

from src.scanners.vps_host_auditor import CommandResult, VPSHostAuditor, audit_vps_host


def _mock_runner_factory(responses: dict[tuple[str, ...], CommandResult]):
    def _runner(cmd):
        key = tuple(cmd)
        return responses.get(key, CommandResult(returncode=127, stdout="", stderr="not mocked"))

    return _runner


def test_vps_auditor_detects_docker_ufw_bypass_ssh_drift_exposed_dbs_and_insecure_keys(tmp_path):
    # Create simulated /etc layout inside tmp_path
    sshd_dir = tmp_path / "etc" / "ssh"
    sshd_dropin = sshd_dir / "sshd_config.d"
    sshd_dropin.mkdir(parents=True)
    (sshd_dropin / "50-cloud-init.conf").write_text("PasswordAuthentication yes\n", encoding="utf-8")
    (sshd_dir / "sshd_config").write_text(
        "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\nMaxAuthTries 6\nPubkeyAuthentication yes\n",
        encoding="utf-8",
    )

    apt_dir = tmp_path / "etc" / "apt" / "apt.conf.d"
    apt_dir.mkdir(parents=True)
    (apt_dir / "20auto-upgrades").write_text(
        'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "0";\n',
        encoding="utf-8",
    )

    ssl_priv = tmp_path / "etc" / "ssl" / "private"
    ssl_priv.mkdir(parents=True)
    bad_key = ssl_priv / "api.key"
    bad_key.write_text("DUMMY_KEY_NOT_REAL", encoding="utf-8")

    runner = _mock_runner_factory(
        {
            ("ufw", "status"): CommandResult(returncode=0, stdout="Status: active\n22/tcp ALLOW Anywhere\n"),
            ("iptables", "-L", "DOCKER", "-n"): CommandResult(
                returncode=0,
                stdout=(
                    "Chain DOCKER (1 references)\n"
                    "target     prot opt source               destination\n"
                    "ACCEPT     tcp  --  0.0.0.0/0            172.17.0.2           tcp dpt:8080\n"
                ),
            ),
            ("ss", "-tulnp"): CommandResult(
                returncode=0,
                stdout=(
                    "Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
                    'tcp   LISTEN 0      128    0.0.0.0:5432      0.0.0.0:*        users:(("postgres",pid=42,fd=3))\n'
                    'tcp   LISTEN 0      128    [::]:6379         [::]:*           users:(("redis-server",pid=99,fd=6))\n'
                    'tcp   LISTEN 0      128    127.0.0.1:3306    0.0.0.0:*        users:(("mysqld",pid=11,fd=5))\n'
                    'tcp   LISTEN 0      128    0.0.0.0:8080      0.0.0.0:*        users:(("docker-proxy",pid=55,fd=4))\n'
                ),
            ),
            ("sysctl", "kernel.randomize_va_space", "net.ipv4.conf.all.accept_redirects"): CommandResult(
                returncode=0,
                stdout="kernel.randomize_va_space = 0\nnet.ipv4.conf.all.accept_redirects = 1\n",
            ),
        }
    )

    out_json = tmp_path / "vps_findings.json"
    findings = audit_vps_host(
        hostname="oci-ubuntu-demo",
        root_path=tmp_path,
        run_cmd=runner,
        file_mode_reader=lambda p: 0o644 if p.name == "api.key" else 0o600,
        output_json_path=out_json,
    )

    by_check = {f.check_id: [x for x in findings if x.check_id == f.check_id] for f in findings}

    assert by_check["vps_docker_ufw_bypass"][0].status == "FAIL"
    assert by_check["vps_docker_ufw_bypass"][0].severity == "CRITICAL"
    assert "8080" in by_check["vps_docker_ufw_bypass"][0].title

    assert by_check["vps_ssh_hardening_drift"][0].status == "FAIL"
    assert by_check["vps_ssh_hardening_drift"][0].severity == "CRITICAL"
    assert "PermitRootLogin=yes" in by_check["vps_ssh_hardening_drift"][0].title
    assert "PasswordAuthentication=yes" in by_check["vps_ssh_hardening_drift"][0].title

    db_fails = [f for f in by_check["vps_exposed_local_database"] if f.status == "FAIL"]
    # 5432 and 6379 exposed, while 3306 bound to 127.0.0.1 must NOT fail
    assert len(db_fails) == 2
    assert any("PostgreSQL" in f.title and "5432" in f.title for f in db_fails)
    assert any("Redis" in f.title and "6379" in f.title for f in db_fails)

    assert by_check["vps_unattended_upgrades"][0].status == "FAIL"
    assert by_check["vps_private_key_permissions"][0].status == "FAIL"
    assert by_check["vps_kernel_sysctl_hygiene"][0].status == "FAIL"

    assert out_json.is_file()
    loaded = json.loads(out_json.read_text(encoding="utf-8"))
    assert len(loaded) == len(findings)


def test_vps_auditor_passes_hardened_host_with_loopback_docker_and_dbs(tmp_path):
    sshd_dir = tmp_path / "etc" / "ssh"
    sshd_dir.mkdir(parents=True)
    (sshd_dir / "sshd_config").write_text(
        "PermitRootLogin no\nPasswordAuthentication no\nPubkeyAuthentication yes\nMaxAuthTries 3\n",
        encoding="utf-8",
    )

    apt_dir = tmp_path / "etc" / "apt" / "apt.conf.d"
    apt_dir.mkdir(parents=True)
    (apt_dir / "20auto-upgrades").write_text('APT::Periodic::Unattended-Upgrade "1";\n', encoding="utf-8")

    ssl_priv = tmp_path / "etc" / "ssl" / "private"
    ssl_priv.mkdir(parents=True)
    (ssl_priv / "site.key").write_text("DUMMY_KEY_NOT_REAL", encoding="utf-8")

    runner = _mock_runner_factory(
        {
            ("ufw", "status"): CommandResult(returncode=0, stdout="Status: active\n"),
            ("iptables", "-L", "DOCKER", "-n"): CommandResult(
                returncode=0,
                stdout="Chain DOCKER (1 references)\nACCEPT tcp -- 127.0.0.1 172.17.0.2 tcp dpt:8088\n",
            ),
            ("ss", "-tulnp"): CommandResult(
                returncode=0,
                stdout=(
                    'tcp LISTEN 0 128 127.0.0.1:8088 0.0.0.0:* users:(("docker-proxy",pid=5,fd=3))\n'
                    'tcp LISTEN 0 128 127.0.0.1:5432 0.0.0.0:* users:(("postgres",pid=9,fd=3))\n'
                ),
            ),
            ("sysctl", "kernel.randomize_va_space", "net.ipv4.conf.all.accept_redirects"): CommandResult(
                returncode=0,
                stdout="kernel.randomize_va_space = 2\nnet.ipv4.conf.all.accept_redirects = 0\n",
            ),
        }
    )

    auditor = VPSHostAuditor(
        hostname="hardened-oci",
        root_path=tmp_path,
        run_cmd=runner,
        file_mode_reader=lambda _p: 0o600,
    )
    findings = auditor.run_audit()
    assert all(f.status == "PASS" for f in findings)
    assert all(f.provider == "linux" for f in findings)


def test_vps_auditor_missing_tools_returns_manual_without_false_positives(tmp_path):
    auditor = VPSHostAuditor(
        hostname="minimal-box",
        root_path=tmp_path,
        run_cmd=lambda _cmd: CommandResult(returncode=127, stdout="", stderr="command not found"),
    )
    findings = auditor.run_audit()
    assert len(findings) >= 3
    assert all(f.status == "MANUAL" for f in findings)
