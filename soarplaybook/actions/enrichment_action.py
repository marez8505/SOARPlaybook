"""
SOARPlaybook Enrichment Action

Simulates IOC enrichment and contextual data gathering.
In a real SOAR platform this would integrate with:
  - LDAP / Active Directory
  - Asset Management (ServiceNow CMDB, Lansweeper)
  - WHOIS databases
  - GeoIP databases (MaxMind)
  - HR systems
  - UEBA platforms

Author: Edward Marez
License: MIT
"""

import random
import re
from typing import Any, Dict, List, Optional, Union

from soarplaybook.actions.base_action import BaseAction
from soarplaybook.utils import now_iso


# Simulated user directory
_USER_DIRECTORY = {
    "jdoe": {
        "full_name": "John Doe",
        "department": "Finance",
        "manager": "jane.smith",
        "title": "Senior Accountant",
        "email": "jdoe@company.com",
        "location": "HQ - Chicago",
        "mfa_enabled": True,
        "privileged_account": False,
        "risk_score": 15,
    },
    "admin": {
        "full_name": "System Administrator",
        "department": "IT Operations",
        "manager": "cto@company.com",
        "title": "Systems Administrator",
        "email": "admin@company.com",
        "location": "Data Center",
        "mfa_enabled": True,
        "privileged_account": True,
        "risk_score": 45,
    },
    "svc_backup": {
        "full_name": "Backup Service Account",
        "department": "IT Operations",
        "manager": "N/A",
        "title": "Service Account",
        "email": "svc_backup@company.com",
        "location": "N/A",
        "mfa_enabled": False,
        "privileged_account": True,
        "risk_score": 60,
    },
}

# Simulated asset database
_ASSET_DATABASE = {
    "DESKTOP-001": {
        "type": "Workstation",
        "os": "Windows 11",
        "owner": "jdoe",
        "criticality": "low",
        "department": "Finance",
        "last_patched": "2024-01-10",
        "edr_installed": True,
    },
    "SERVER-DC01": {
        "type": "Server",
        "os": "Windows Server 2022",
        "owner": "IT Operations",
        "criticality": "critical",
        "department": "IT Operations",
        "last_patched": "2024-01-05",
        "edr_installed": True,
    },
    "LAPTOP-HR-42": {
        "type": "Laptop",
        "os": "Windows 10",
        "owner": "hr.user",
        "criticality": "medium",
        "department": "Human Resources",
        "last_patched": "2023-11-15",
        "edr_installed": True,
    },
}


class EnrichmentAction(BaseAction):
    """
    IOC enrichment and contextual data gathering action module.

    Provides geolocation, WHOIS, directory lookups, threat intelligence
    correlation, and asset context enrichment.
    """

    INTEGRATION = "Active Directory / CMDB / GeoIP (simulated)"

    def extract_email_iocs(
        self,
        email_sender: str = "",
        email_subject: str = "",
        email_body: str = "",
        **kwargs,
    ) -> Dict[str, Any]:
        """
        Extract indicators of compromise from an email.

        Returns:
            urls_found, attachments_found, sender_domain, ip_addresses,
            suspicious_keywords
        """
        self._sim_delay(100, 400)
        self._maybe_fail("extract_email_iocs")

        sender = str(email_sender).strip()
        subject = str(email_subject).strip()

        # Extract domain from email sender
        sender_domain = ""
        if "@" in sender:
            sender_domain = sender.split("@")[-1].strip().lower()

        # Simulate URL extraction
        urls_found = []
        if "http" in email_body.lower():
            urls_found = [u for u in re.findall(r"https?://[^\s]+", email_body)]
        if not urls_found:
            urls_found = ["http://evil.com/login", "http://phish.example/verify"] if "suspicious" in subject.lower() else []

        # Simulate attachment detection
        attachments_found = []
        suspicious_extensions = [".exe", ".bat", ".ps1", ".docm", ".xlsm", ".zip", ".iso"]
        for ext in suspicious_extensions:
            if ext in email_body.lower() or ext in subject.lower():
                attachments_found.append(f"attachment{ext}")
        if not attachments_found and random.random() > 0.6:
            attachments_found = [random.choice(["invoice.pdf", "report.docm", "update.exe"])]

        # Look for suspicious keywords
        suspicious_keywords = []
        keyword_patterns = ["verify", "urgent", "account", "password", "click here", "suspended", "locked"]
        for kw in keyword_patterns:
            if kw in subject.lower() or kw in email_body.lower():
                suspicious_keywords.append(kw)

        self._sim_banner(
            f"Extract IOCs from email | sender={sender} | subject={subject[:50]}"
        )

        outputs = {
            "email_sender": sender,
            "sender_domain": sender_domain,
            "email_subject": subject,
            "urls_found": urls_found,
            "url_count": len(urls_found),
            "attachments_found": attachments_found,
            "attachment_count": len(attachments_found),
            "suspicious_keywords": suspicious_keywords,
            "suspicious_keyword_count": len(suspicious_keywords),
            "ip_addresses_found": [self._random_ip()] if urls_found else [],
            "has_indicators": bool(urls_found or attachments_found or suspicious_keywords),
        }
        self._log_action("extract_email_iocs", {"sender": sender}, outputs)
        return outputs

    def geolocate_ip(
        self,
        ip_address: str = "",
        **kwargs,
    ) -> Dict[str, Any]:
        """
        Geolocate an IP address using MaxMind GeoIP database.

        Returns:
            country, city, region, lat, lon, isp, is_vpn, is_tor
        """
        self._sim_delay(50, 200)

        ip = str(ip_address).strip()
        self._sim_banner(f"GeoIP lookup for {ip}")

        locations = [
            ("United States", "Ashburn", "Virginia", 39.0469, -77.4903, "Amazon AWS"),
            ("Russia", "Moscow", "Moscow Oblast", 55.7558, 37.6176, "Rostelecom"),
            ("Netherlands", "Amsterdam", "North Holland", 52.3676, 4.9041, "Leaseweb"),
            ("China", "Beijing", "Beijing", 39.9042, 116.4074, "China Telecom"),
            ("Germany", "Frankfurt", "Hesse", 50.1109, 8.6821, "Deutsche Telekom"),
            ("Ukraine", "Kyiv", "Kyiv Oblast", 50.4501, 30.5234, "Kyivstar"),
        ]
        loc = random.choice(locations)

        outputs = {
            "ip_address": ip,
            "country": loc[0],
            "city": loc[1],
            "region": loc[2],
            "latitude": loc[3],
            "longitude": loc[4],
            "isp": loc[5],
            "is_vpn": random.random() > 0.8,
            "is_tor": random.random() > 0.9,
            "is_proxy": random.random() > 0.85,
            "asn": f"AS{random.randint(1000, 65000)}",
        }
        self._log_action("geolocate_ip", {"ip": ip}, outputs)
        return outputs

    def whois_lookup(
        self,
        domain: str = "",
        **kwargs,
    ) -> Dict[str, Any]:
        """
        Perform a WHOIS lookup on a domain to gather registration context.

        Returns:
            registrar, creation_date, expiry_date, registrant_country,
            days_since_registration, is_newly_registered
        """
        self._sim_delay(200, 600)

        domain = str(domain).strip().lower()
        self._sim_banner(f"WHOIS lookup for {domain}")

        # Newly registered domains are more suspicious
        is_newly_registered = random.random() > 0.65

        outputs = {
            "domain": domain,
            "registrar": random.choice(["Namecheap", "GoDaddy", "Tucows", "PDR Ltd."]),
            "registrant_name": "REDACTED FOR PRIVACY" if is_newly_registered else "Legitimate Corp",
            "registrant_country": random.choice(["RU", "US", "CN", "PH", "BR"]),
            "creation_date": "2024-12-01" if is_newly_registered else "2015-03-14",
            "updated_date": "2024-12-15" if is_newly_registered else "2023-03-14",
            "expiry_date": "2025-12-01" if is_newly_registered else "2025-03-14",
            "days_since_registration": 30 if is_newly_registered else 3300,
            "is_newly_registered": is_newly_registered,
            "nameservers": [f"ns1.{'sushost' if is_newly_registered else 'legit'}.com"],
        }
        self._log_action("whois_lookup", {"domain": domain}, outputs)
        return outputs

    def threat_intel(
        self,
        indicator: str = "",
        indicator_type: str = "ip",
        **kwargs,
    ) -> Dict[str, Any]:
        """
        Correlate an indicator against internal and external threat intel feeds.

        Returns:
            threat_actor, campaign, ttps, feed_hits, confidence_score
        """
        self._sim_delay(200, 800)

        indicator = str(indicator).strip()
        self._sim_banner(f"Threat intel correlation for {indicator_type}={indicator}")

        threat_actors = ["APT28", "FIN7", "Lazarus Group", "Scattered Spider", "Unknown"]
        campaigns = ["Operation Nightfox", "SolarWinds Successor", "PhishKit-2024", "BlackCat-3"]
        ttps = random.sample(
            ["T1566", "T1059", "T1071", "T1021", "T1486", "T1078", "T1003"],
            random.randint(1, 4),
        )

        has_intel = random.random() > 0.5
        outputs = {
            "indicator": indicator,
            "indicator_type": indicator_type,
            "threat_actor": random.choice(threat_actors) if has_intel else "Unknown",
            "campaign": random.choice(campaigns) if has_intel else None,
            "ttps": ttps if has_intel else [],
            "feed_hits": random.randint(3, 15) if has_intel else 0,
            "confidence_score": random.randint(60, 95) if has_intel else random.randint(0, 30),
            "first_seen": "2024-01-15" if has_intel else None,
            "last_seen": "2024-03-20" if has_intel else None,
            "has_threat_intel": has_intel,
        }
        self._log_action("threat_intel", {"indicator": indicator}, outputs)
        return outputs

    def user_context(
        self,
        username: str = "",
        **kwargs,
    ) -> Dict[str, Any]:
        """
        Look up user context from Active Directory / HR system.

        Returns:
            full_name, department, manager, is_privileged, risk_score,
            recent_anomalies
        """
        self._sim_delay(100, 300)

        user = str(username).strip().lower()
        self._sim_banner(f"AD/HR lookup for user: {user}")

        if user in _USER_DIRECTORY:
            data = _USER_DIRECTORY[user]
        else:
            data = {
                "full_name": user.replace(".", " ").title(),
                "department": random.choice(["Finance", "IT", "HR", "Sales", "Engineering"]),
                "manager": "manager@company.com",
                "title": "Employee",
                "email": f"{user}@company.com",
                "location": "Remote",
                "mfa_enabled": random.random() > 0.3,
                "privileged_account": random.random() > 0.85,
                "risk_score": random.randint(5, 80),
            }

        outputs = {
            "username": user,
            **data,
            "account_active": True,
            "recent_anomalies": random.randint(0, 5),
            "last_login": "2024-03-20T14:23:00Z",
            "vpn_usage": random.random() > 0.5,
            "off_hours_activity": random.random() > 0.7,
        }
        self._log_action("user_context", {"username": user}, outputs)
        return outputs

    def asset_lookup(
        self,
        hostname: str = "",
        ip_address: str = "",
        **kwargs,
    ) -> Dict[str, Any]:
        """
        Look up an asset in the CMDB / asset management system.

        Returns:
            asset_type, os, owner, criticality, department, edr_installed
        """
        self._sim_delay(100, 300)

        host = str(hostname or ip_address).strip().upper()
        self._sim_banner(f"CMDB lookup for asset: {host}")

        if host in _ASSET_DATABASE:
            raw = _ASSET_DATABASE[host]
            data = {
                "asset_type": raw.get("type", "Workstation"),
                "os": raw.get("os", ""),
                "asset_owner": raw.get("owner", ""),
                "criticality": raw.get("criticality", "low"),
                "department": raw.get("department", ""),
                "last_patched": raw.get("last_patched", ""),
                "edr_installed": raw.get("edr_installed", False),
            }
        else:
            data = {
                "asset_type": random.choice(["Workstation", "Laptop", "Server", "Virtual Machine"]),
                "os": random.choice(["Windows 10", "Windows 11", "Windows Server 2019", "Ubuntu 22.04"]),
                "asset_owner": "unknown@company.com",
                "criticality": random.choice(["low", "medium", "high", "critical"]),
                "department": random.choice(["Finance", "IT", "HR", "Engineering"]),
                "last_patched": "2023-09-01",
                "edr_installed": random.random() > 0.1,
            }

        outputs = {
            "hostname": host,
            **data,
            "asset_found": True,
            "network_zone": random.choice(["Corporate LAN", "DMZ", "Cloud VPC"]),
            "patch_compliance": random.choice(["compliant", "non-compliant"]),
        }
        self._log_action("asset_lookup", {"hostname": host}, outputs)
        return outputs
