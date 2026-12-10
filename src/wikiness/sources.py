from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class SourceCategory(str, Enum):
    VULNERABILITIES = "vulnerabilities"
    PRIORITIZATION = "prioritization"
    ADVISORIES = "advisories"
    RESEARCH = "research"
    DISCLOSURE = "disclosure"


@dataclass(frozen=True)
class Source:
    name: str
    category: SourceCategory
    url: str
    purpose: str
    sync: str | None = None


SOURCES = (
    Source(
        "CVE Program",
        SourceCategory.VULNERABILITIES,
        "https://www.cve.org/",
        "Canonical CVE records",
    ),
    Source(
        "NIST NVD",
        SourceCategory.VULNERABILITIES,
        "https://nvd.nist.gov/",
        "CVE enrichment, CVSS and CPE",
        "nvd",
    ),
    Source(
        "ENISA EUVD",
        SourceCategory.VULNERABILITIES,
        "https://euvd.enisa.europa.eu/",
        "EU vulnerability database",
    ),
    Source(
        "Vulnerability-Lookup",
        SourceCategory.VULNERABILITIES,
        "https://www.vulnerability-lookup.org/",
        "Correlation of public vulnerability records",
    ),
    Source(
        "GitHub Advisory Database",
        SourceCategory.VULNERABILITIES,
        "https://github.com/advisories",
        "Ecosystem and package advisories",
    ),
    Source(
        "OSV",
        SourceCategory.VULNERABILITIES,
        "https://osv.dev/",
        "Open-source package versions and vulnerability aliases",
    ),
    Source(
        "CISA KEV",
        SourceCategory.PRIORITIZATION,
        "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        "Confirmed exploitation and remediation guidance",
        "kev",
    ),
    Source(
        "FIRST EPSS",
        SourceCategory.PRIORITIZATION,
        "https://www.first.org/epss/",
        "Estimated exploitation probability over 30 days",
        "epss",
    ),
    Source(
        "FIRST CVSS",
        SourceCategory.PRIORITIZATION,
        "https://www.first.org/cvss/",
        "Technical severity scoring standard",
    ),
    Source(
        "CERT-FR",
        SourceCategory.ADVISORIES,
        "https://cert.cyber.gouv.fr/",
        "French national alerts and mitigation guidance",
    ),
    Source(
        "Microsoft MSRC",
        SourceCategory.ADVISORIES,
        "https://msrc.microsoft.com/update-guide/",
        "Microsoft product updates and mitigations",
    ),
    Source(
        "FortiGuard",
        SourceCategory.ADVISORIES,
        "https://www.fortiguard.com/psirt",
        "Fortinet affected versions and fixes",
    ),
    Source(
        "Palo Alto Networks",
        SourceCategory.ADVISORIES,
        "https://security.paloaltonetworks.com/",
        "Palo Alto Networks affected versions and fixes",
    ),
    Source(
        "Google Project Zero",
        SourceCategory.RESEARCH,
        "https://projectzero.google/",
        "Research and disclosure timelines",
    ),
    Source(
        "Zero Day Initiative",
        SourceCategory.RESEARCH,
        "https://www.zerodayinitiative.com/advisories/published/",
        "Coordinated vulnerability advisories",
    ),
    Source(
        "Cisco Talos",
        SourceCategory.RESEARCH,
        "https://blog.talosintelligence.com/",
        "Threat research and mitigation context",
    ),
    Source(
        "Synacktiv",
        SourceCategory.RESEARCH,
        "https://www.synacktiv.com/",
        "Security research publications",
    ),
    Source(
        "Quarkslab",
        SourceCategory.RESEARCH,
        "https://blog.quarkslab.com/",
        "Security research publications",
    ),
    Source(
        "Wiz Research",
        SourceCategory.RESEARCH,
        "https://www.wiz.io/research",
        "Cloud security research",
    ),
    Source(
        "GitHub Security Lab",
        SourceCategory.RESEARCH,
        "https://securitylab.github.com/",
        "Open-source security research",
    ),
    Source(
        "OWASP",
        SourceCategory.RESEARCH,
        "https://owasp.org/",
        "Application security standards and guidance",
    ),
    Source(
        "HackerOne",
        SourceCategory.DISCLOSURE,
        "https://www.hackerone.com/",
        "Program policies and disclosure channels",
    ),
    Source(
        "YesWeHack",
        SourceCategory.DISCLOSURE,
        "https://www.yeswehack.com/",
        "Program policies and disclosure channels",
    ),
    Source(
        "Bugcrowd",
        SourceCategory.DISCLOSURE,
        "https://www.bugcrowd.com/",
        "Program policies and disclosure channels",
    ),
    Source(
        "Intigriti",
        SourceCategory.DISCLOSURE,
        "https://www.intigriti.com/",
        "Program policies and disclosure channels",
    ),
)
