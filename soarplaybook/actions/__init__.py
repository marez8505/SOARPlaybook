"""SOARPlaybook actions package - built-in action modules for IR tasks."""

from soarplaybook.actions.base_action import BaseAction
from soarplaybook.actions.ioc_lookup import IOCLookupAction
from soarplaybook.actions.email_alert import EmailAlertAction
from soarplaybook.actions.firewall_action import FirewallAction
from soarplaybook.actions.endpoint_action import EndpointAction
from soarplaybook.actions.ticket_action import TicketAction
from soarplaybook.actions.enrichment_action import EnrichmentAction
from soarplaybook.actions.documentation_action import DocumentationAction

__all__ = [
    "BaseAction",
    "IOCLookupAction",
    "EmailAlertAction",
    "FirewallAction",
    "EndpointAction",
    "TicketAction",
    "EnrichmentAction",
    "DocumentationAction",
]

# Action registry: maps action namespace.method → (class, method)
ACTION_REGISTRY = {
    # IOC Lookup actions
    "ioc_lookup.check_ip": (IOCLookupAction, "check_ip"),
    "ioc_lookup.check_domain": (IOCLookupAction, "check_domain"),
    "ioc_lookup.check_hash": (IOCLookupAction, "check_hash"),
    "ioc_lookup.check_url": (IOCLookupAction, "check_url"),
    # Email alert actions
    "email_alert.notify_users": (EmailAlertAction, "notify_users"),
    "email_alert.notify_soc": (EmailAlertAction, "notify_soc"),
    "email_alert.notify_management": (EmailAlertAction, "notify_management"),
    # Firewall actions
    "firewall.block_ip": (FirewallAction, "block_ip"),
    "firewall.block_domain": (FirewallAction, "block_domain"),
    "firewall.unblock_ip": (FirewallAction, "unblock_ip"),
    "firewall.create_rule": (FirewallAction, "create_rule"),
    # Endpoint actions
    "endpoint.isolate": (EndpointAction, "isolate"),
    "endpoint.scan": (EndpointAction, "scan"),
    "endpoint.collect_forensics": (EndpointAction, "collect_forensics"),
    "endpoint.kill_process": (EndpointAction, "kill_process"),
    "endpoint.reset_credentials": (EndpointAction, "reset_credentials"),
    # Ticket actions
    "ticket.create": (TicketAction, "create"),
    "ticket.update": (TicketAction, "update"),
    "ticket.escalate": (TicketAction, "escalate"),
    "ticket.close": (TicketAction, "close"),
    # Enrichment actions
    "enrichment.extract_email_iocs": (EnrichmentAction, "extract_email_iocs"),
    "enrichment.geolocate_ip": (EnrichmentAction, "geolocate_ip"),
    "enrichment.whois_lookup": (EnrichmentAction, "whois_lookup"),
    "enrichment.threat_intel": (EnrichmentAction, "threat_intel"),
    "enrichment.user_context": (EnrichmentAction, "user_context"),
    "enrichment.asset_lookup": (EnrichmentAction, "asset_lookup"),
    # Documentation actions
    "documentation.generate_report": (DocumentationAction, "generate_report"),
    "documentation.generate_summary": (DocumentationAction, "generate_summary"),
    "documentation.timeline": (DocumentationAction, "timeline"),
}
