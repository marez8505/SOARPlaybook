"""
SOARPlaybook Endpoint Action

Simulates endpoint security actions: isolation, scanning, forensics collection,
process termination, and credential resets.

In a real SOAR platform this would integrate with:
  - CrowdStrike Falcon RTR
  - Microsoft Defender for Endpoint / MDE
  - Carbon Black CB Response
  - SentinelOne Remote Operations
  - Tanium

Author: Edward Marez
License: MIT
"""

import random
from typing import Any, Dict, List, Optional, Union

from soarplaybook.actions.base_action import BaseAction
from soarplaybook.utils import now_iso, generate_ticket_id


class EndpointAction(BaseAction):
    """
    Endpoint security action module.

    Simulates EDR platform API calls for host containment,
    threat removal, and digital forensics collection.
    """

    INTEGRATION = "CrowdStrike Falcon / Microsoft Defender for Endpoint (simulated)"

    def isolate(
        self,
        hostname: str = "",
        ip_address: str = "",
        reason: str = "Malware activity detected",
        allow_soc_access: bool = True,
        **kwargs,
    ) -> Dict[str, Any]:
        """
        Network-isolate a compromised endpoint (contain the host).

        In production: CrowdStrike RTR 'contain' or MDE 'Isolate machine'.
        The host is quarantined from all network traffic except EDR C2.

        Returns:
            isolation_success, isolation_id, hostname, network_status
        """
        self._sim_delay(500, 2000)
        self._maybe_fail("isolate")

        host = str(hostname or ip_address or "unknown-host").strip()
        isolation_id = f"ISO-{generate_ticket_id()}"

        self._sim_banner(
            f"Network-isolate host '{host}' via CrowdStrike Falcon RTR | reason={reason}"
        )

        outputs = {
            "isolation_success": True,
            "isolation_id": isolation_id,
            "hostname": host,
            "ip_address": ip_address or self._random_ip(),
            "network_status": "isolated",
            "soc_access_preserved": allow_soc_access,
            "isolation_reason": reason,
            "isolated_at": now_iso(),
            "edr_agent": "CrowdStrike Falcon 6.58",
            "restoration_ticket": generate_ticket_id(),
        }
        self._log_action("isolate", {"host": host, "reason": reason}, outputs)
        return outputs

    def scan(
        self,
        hostname: str = "",
        scan_type: str = "full",
        include_memory: bool = True,
        **kwargs,
    ) -> Dict[str, Any]:
        """
        Trigger an on-demand AV/EDR scan on a specific endpoint.

        Returns:
            scan_id, threats_found, quarantined_files, scan_duration_seconds
        """
        self._sim_delay(1000, 3000)
        self._maybe_fail("scan")

        host = str(hostname).strip() or "target-host"
        scan_id = f"SCAN-{generate_ticket_id()}"

        self._sim_banner(
            f"Initiate {scan_type} EDR scan on '{host}' | memory_scan={include_memory}"
        )

        # Simulate scan findings
        threats_found = random.randint(0, 4)
        quarantined = threats_found  # assume all quarantined
        threat_names = random.sample(
            ["Emotet.dll", "TrickBot.exe", "Qakbot.bat", "Beacon.ps1", "Mimikatz.exe"],
            min(threats_found, 5),
        )

        outputs = {
            "scan_id": scan_id,
            "hostname": host,
            "scan_type": scan_type,
            "threats_found": threats_found,
            "threat_names": threat_names,
            "quarantined_files": quarantined,
            "files_scanned": random.randint(50000, 500000),
            "scan_duration_seconds": random.randint(120, 600),
            "scan_status": "completed",
            "memory_processes_scanned": random.randint(100, 400) if include_memory else 0,
            "completed_at": now_iso(),
        }
        self._log_action("scan", {"host": host, "type": scan_type}, outputs)
        return outputs

    def collect_forensics(
        self,
        hostname: str = "",
        artifacts: Optional[List[str]] = None,
        **kwargs,
    ) -> Dict[str, Any]:
        """
        Collect digital forensic artifacts from an endpoint.

        Typical artifacts: memory dump, event logs, registry hives,
        prefetch files, browser history, network connections.

        Returns:
            collection_id, artifacts_collected, package_size_mb, storage_path
        """
        self._sim_delay(2000, 5000)
        self._maybe_fail("collect_forensics")

        host = str(hostname).strip() or "target-host"
        collection_id = f"FOR-{generate_ticket_id()}"

        default_artifacts = [
            "Windows Event Logs",
            "Prefetch Files",
            "Registry Hives (SAM, SYSTEM, SOFTWARE)",
            "Memory Dump (partial)",
            "Network Connections (netstat)",
            "Process List (tasklist)",
            "Scheduled Tasks",
            "Browser History",
            "PowerShell History",
        ]
        collected = artifacts or default_artifacts

        self._sim_banner(
            f"Collect forensic artifacts from '{host}' | artifacts={len(collected)}"
        )

        package_size = round(random.uniform(50, 2048), 2)  # MB
        outputs = {
            "collection_id": collection_id,
            "hostname": host,
            "artifacts_collected": collected,
            "artifact_count": len(collected),
            "package_size_mb": package_size,
            "storage_path": f"s3://soar-forensics/{collection_id}/",
            "sha256_hash": f"{''.join(random.choices('0123456789abcdef', k=64))}",
            "collection_status": "completed",
            "collected_at": now_iso(),
            "chain_of_custody": f"CoC-{collection_id}",
        }
        self._log_action("collect_forensics", {"host": host}, outputs)
        return outputs

    def kill_process(
        self,
        hostname: str = "",
        process_name: str = "",
        pid: int = 0,
        **kwargs,
    ) -> Dict[str, Any]:
        """
        Terminate a malicious process on a remote endpoint.

        Returns:
            success, hostname, process_name, pid, terminated_at
        """
        self._sim_delay(200, 1000)
        self._maybe_fail("kill_process")

        host = str(hostname).strip() or "target-host"
        proc = str(process_name).strip() or "malicious.exe"
        effective_pid = pid or random.randint(1000, 9999)

        self._sim_banner(f"Terminate process '{proc}' (PID {effective_pid}) on '{host}'")

        outputs = {
            "kill_success": True,
            "hostname": host,
            "process_name": proc,
            "pid": effective_pid,
            "terminated_at": now_iso(),
            "edr_action_id": f"ACT-{generate_ticket_id()}",
        }
        self._log_action("kill_process", {"host": host, "process": proc}, outputs)
        return outputs

    def reset_credentials(
        self,
        username: str = "",
        domain: str = "",
        reason: str = "Account compromise suspected",
        disable_account: bool = False,
        **kwargs,
    ) -> Dict[str, Any]:
        """
        Force a password reset or disable a compromised user account.

        In production: Active Directory / Azure AD API call.

        Returns:
            success, username, new_temp_password_sent, account_disabled
        """
        self._sim_delay(300, 1000)
        self._maybe_fail("reset_credentials")

        user = str(username).strip() or "compromised.user"
        dom = str(domain).strip() or "CORP"

        self._sim_banner(
            f"Force password reset for '{dom}\\{user}' | disable={disable_account}"
        )

        outputs = {
            "credential_reset_success": True,
            "username": user,
            "domain": dom,
            "account_disabled": disable_account,
            "temp_password_sent": not disable_account,
            "password_reset_at": now_iso(),
            "active_sessions_terminated": random.randint(1, 5),
            "ad_ticket": generate_ticket_id(),
        }
        self._log_action("reset_credentials", {"user": f"{dom}\\{user}"}, outputs)
        return outputs
