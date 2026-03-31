"""
SOARPlaybook IOC Lookup Action

Simulates threat intelligence lookups for IPs, domains, file hashes, and URLs.
In a real SOAR platform this would integrate with:
  - VirusTotal
  - Shodan
  - AlienVault OTX
  - IBM X-Force Exchange
  - MISP
  - Recorded Future

Author: Edward Marez
License: MIT
"""

import random
import hashlib
from typing import Any, Dict, Optional

from soarplaybook.actions.base_action import BaseAction


# Simulated threat intelligence feeds
_KNOWN_MALICIOUS_IPS = {
    "185.220.101.45": {"reputation": 95, "category": "C2_Server", "country": "RU"},
    "192.42.116.16": {"reputation": 88, "category": "TOR_Exit", "country": "NL"},
    "194.165.16.77": {"reputation": 91, "category": "Botnet", "country": "DE"},
    "45.153.160.2": {"reputation": 87, "category": "Scanning", "country": "UA"},
    "10.0.0.1": {"reputation": 0, "category": "Internal", "country": "INTERNAL"},
}

_KNOWN_MALICIOUS_DOMAINS = {
    "evil.com": {"reputation": 99, "category": "Phishing", "first_seen": "2023-01-15"},
    "malware-delivery.net": {"reputation": 97, "category": "Malware_Distribution", "first_seen": "2022-11-03"},
    "c2-beacon.xyz": {"reputation": 95, "category": "C2_Server", "first_seen": "2024-02-20"},
    "phish-bank.tk": {"reputation": 92, "category": "Phishing", "first_seen": "2023-09-11"},
}

_KNOWN_MALICIOUS_HASHES = {
    "d41d8cd98f00b204e9800998ecf8427e": {"verdict": "benign", "family": None, "type": "empty_file"},
    "5d41402abc4b2a76b9719d911017c592": {"verdict": "benign", "family": None, "type": "text"},
    "e10adc3949ba59abbe56e057f20f883e": {"verdict": "malware", "family": "Emotet", "type": "PE32"},
    "aabbccdd11223344556677889900aabb": {"verdict": "malware", "family": "WannaCry", "type": "PE32"},
    "deadbeef12345678abcdef0987654321": {"verdict": "suspicious", "family": "Unknown Dropper", "type": "PE32"},
}


class IOCLookupAction(BaseAction):
    """
    Threat intelligence lookup action module.

    Simulates API calls to threat intel platforms and returns
    reputation scores, verdicts, and enrichment data.
    """

    INTEGRATION = "VirusTotal / AlienVault OTX (simulated)"

    def check_ip(
        self,
        ip_address: str = "",
        threshold: int = 70,
        **kwargs,
    ) -> Dict[str, Any]:
        """
        Look up an IP address against threat intelligence feeds.

        Returns:
            reputation_score (int 0-100), is_malicious (bool),
            country, category, threat_feeds_matched, asn
        """
        self._sim_delay(100, 500)
        self._maybe_fail("check_ip")

        ip = str(ip_address).strip()
        self._sim_banner(f"Query VirusTotal + OTX for IP: {ip}")

        if ip in _KNOWN_MALICIOUS_IPS:
            data = _KNOWN_MALICIOUS_IPS[ip]
            score = data["reputation"]
            category = data["category"]
            country = data["country"]
        else:
            # Generate deterministic-ish score based on IP string
            score = int(hashlib.md5(ip.encode()).hexdigest(), 16) % 60
            category = self._weighted_choice(
                ["Clean", "Suspicious", "Scanner", "Spam"],
                [70, 15, 10, 5],
            )
            country = random.choice(["US", "GB", "DE", "FR", "CN", "RU", "BR", "IN"])

        is_malicious = score >= threshold
        feeds = random.randint(0, 12) if is_malicious else random.randint(0, 2)

        outputs = {
            "ip_address": ip,
            "reputation_score": score,
            "is_malicious": is_malicious,
            "category": category,
            "country": country,
            "threat_feeds_matched": feeds,
            "asn": f"AS{random.randint(1000, 65000)}",
            "whois_registrar": "Example Registrar Inc.",
            "last_seen": "2024-01-15T08:23:11Z",
        }
        self._log_action("check_ip", {"ip": ip}, outputs)
        return outputs

    def check_domain(
        self,
        domain: str = "",
        threshold: int = 70,
        **kwargs,
    ) -> Dict[str, Any]:
        """
        Look up a domain against threat intelligence feeds.

        Returns:
            reputation_score, is_malicious, category, registrar,
            creation_date, dns_records
        """
        self._sim_delay(100, 400)
        self._maybe_fail("check_domain")

        domain = str(domain).strip().lower().rstrip("/")
        self._sim_banner(f"Query VirusTotal + AlienVault OTX for domain: {domain}")

        if domain in _KNOWN_MALICIOUS_DOMAINS:
            data = _KNOWN_MALICIOUS_DOMAINS[domain]
            score = data["reputation"]
            category = data["category"]
        else:
            score = int(hashlib.md5(domain.encode()).hexdigest(), 16) % 55
            category = self._weighted_choice(
                ["Clean", "Suspicious", "Spam", "Parked"],
                [75, 12, 8, 5],
            )

        is_malicious = score >= threshold

        outputs = {
            "domain": domain,
            "reputation_score": score,
            "is_malicious": is_malicious,
            "category": category,
            "registrar": "GoDaddy LLC" if not is_malicious else "Namecheap Inc.",
            "creation_date": "2019-03-14" if not is_malicious else "2023-12-01",
            "expiry_date": "2025-03-14",
            "dns_a_records": [self._random_ip()],
            "dns_mx_records": [f"mail.{domain}"],
            "sender_domain": domain,
        }
        self._log_action("check_domain", {"domain": domain}, outputs)
        return outputs

    def check_hash(
        self,
        file_hash: str = "",
        hash_type: str = "md5",
        **kwargs,
    ) -> Dict[str, Any]:
        """
        Look up a file hash against AV engines and threat feeds.

        Returns:
            verdict, malware_family, detection_ratio, file_type, engine_results
        """
        self._sim_delay(150, 600)
        self._maybe_fail("check_hash")

        fhash = str(file_hash).strip().lower()
        self._sim_banner(f"Query VirusTotal for {hash_type.upper()} hash: {fhash}")

        if fhash in _KNOWN_MALICIOUS_HASHES:
            data = _KNOWN_MALICIOUS_HASHES[fhash]
            verdict = data["verdict"]
            family = data["family"]
            file_type = data["type"]
            detections = 67 if verdict == "malware" else (12 if verdict == "suspicious" else 0)
            total_engines = 72
        else:
            verdict = self._weighted_choice(
                ["benign", "suspicious", "malware"],
                [65, 20, 15],
            )
            family = (
                random.choice(["Emotet", "TrickBot", "Qakbot", "RedLine", "AgentTesla"])
                if verdict == "malware"
                else None
            )
            file_type = random.choice(["PE32", "PDF", "Office Document", "Script", "Archive"])
            detections = (
                random.randint(45, 70) if verdict == "malware"
                else (random.randint(5, 20) if verdict == "suspicious" else 0)
            )
            total_engines = 72

        outputs = {
            "file_hash": fhash,
            "hash_type": hash_type,
            "verdict": verdict,
            "malware_family": family,
            "is_malicious": verdict == "malware",
            "is_suspicious": verdict in ("malware", "suspicious"),
            "detection_ratio": f"{detections}/{total_engines}",
            "detection_count": detections,
            "total_engines": total_engines,
            "file_type": file_type,
            "file_size_bytes": random.randint(4096, 2097152),
        }
        self._log_action("check_hash", {"hash": fhash}, outputs)
        return outputs

    def check_url(
        self,
        url: str = "",
        threshold: int = 70,
        **kwargs,
    ) -> Dict[str, Any]:
        """
        Look up a URL against URL reputation databases.

        Returns:
            reputation_score, is_malicious, category, redirects, final_url
        """
        self._sim_delay(200, 700)
        self._maybe_fail("check_url")

        url = str(url).strip()
        self._sim_banner(f"Query VirusTotal + Google Safe Browsing for URL: {url}")

        domain = url.split("/")[2] if "//" in url else url.split("/")[0]
        score = int(hashlib.md5(url.encode()).hexdigest(), 16) % 100

        # Boost score for obviously malicious patterns
        suspicious_patterns = ["login", "verify", "secure", "update", "account", "signin", "bank"]
        if any(p in url.lower() for p in suspicious_patterns):
            score = min(100, score + 30)

        is_malicious = score >= threshold
        category = (
            self._weighted_choice(
                ["Phishing", "Malware_Distribution", "C2", "Credential_Harvest"],
                [40, 30, 20, 10],
            )
            if is_malicious
            else "Clean"
        )

        outputs = {
            "url": url,
            "reputation_score": score,
            "is_malicious": is_malicious,
            "category": category,
            "redirects": random.randint(0, 3),
            "final_url": url,
            "hosting_country": random.choice(["US", "NL", "RU", "CN"]),
            "ssl_valid": not is_malicious,
        }
        self._log_action("check_url", {"url": url}, outputs)
        return outputs
