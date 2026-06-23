"""
COMMERCIAL-CATALOG - Productized use cases and pricing for the Doktrin platform.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field


@dataclass(frozen=True)
class CommercialOffer:
    offer_id: str
    name: str
    billing: str
    base_price_eur: int
    setup_fee_eur: int
    included_units: int
    extra_unit_price_eur: int
    target_customer: str
    use_cases: list[str] = field(default_factory=list)
    deliverables: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


OFFERS = [
    CommercialOffer(
        offer_id="local-guard",
        name="Doktrin Guard Local",
        billing="per_host_month",
        base_price_eur=89,
        setup_fee_eur=149,
        included_units=1,
        extra_unit_price_eur=89,
        target_customer="Einzelserver, Workstations, kleine Ubuntu-Installationen",
        use_cases=[
            "Patch-Backlog priorisieren",
            "Hardening-Posture sichtbar machen",
            "Performance- und Speicherdruck analysieren",
        ],
        deliverables=[
            "System-Telemetrie und Security-Score",
            "Action Queue mit Rollback-Hinweisen",
            "Audit-Trail fuer lokale Operatoren",
        ],
    ),
    CommercialOffer(
        offer_id="team-estate",
        name="Doktrin Estate Pro",
        billing="base_plus_device_month",
        base_price_eur=349,
        setup_fee_eur=490,
        included_units=10,
        extra_unit_price_eur=19,
        target_customer="Teams mit mehreren Ubuntu-Hosts oder Laboren",
        use_cases=[
            "Mehrere Ubuntu-Systeme zentral beobachten",
            "Security- und Drift-Trends pro Host vergleichen",
            "Freigabepflichtige Wartungsfenster vorbereiten",
        ],
        deliverables=[
            "Mandanten- und Device-Registry",
            "Policy- und Action-Plan pro Host",
            "Betriebsmodell fuer Abo-Managed-Services",
        ],
    ),
    CommercialOffer(
        offer_id="fleet-control-plane",
        name="Doktrin Fleet Control Plane",
        billing="base_plus_device_month",
        base_price_eur=990,
        setup_fee_eur=1500,
        included_units=50,
        extra_unit_price_eur=15,
        target_customer="MSPs, Hosting-Anbieter, AI-Ops- oder Infra-Teams",
        use_cases=[
            "Externe Geraete im Abo-Modell betreiben",
            "Tenant-separierte Device-Flotten absichern",
            "Signierte Wartungs- und Rollback-Prozesse vorbereiten",
        ],
        deliverables=[
            "mTLS-/Enrollment-faehige Zielarchitektur",
            "Fleet-Lifecycle und Billing-Vorstufe",
            "Sicherheits- und Betriebs-Reporting je Tenant",
        ],
    ),
    CommercialOffer(
        offer_id="enterprise-sovereign",
        name="Doktrin Enterprise Sovereign",
        billing="custom_month",
        base_price_eur=2490,
        setup_fee_eur=3500,
        included_units=250,
        extra_unit_price_eur=12,
        target_customer="Regulierte Umgebungen, Rechenzentren, interne Plattform-Teams",
        use_cases=[
            "Souveraene Ubuntu-Control-Plane aufbauen",
            "Doktrinkonforme Operator-Freigaben und Audit-Pfade etablieren",
            "Enterprise-Hardening und Integrationen staffeln",
        ],
        deliverables=[
            "Custom Policy-Profile und Freigabeworkflows",
            "API-/SIEM-/Ticketing-Integrationen",
            "Begleitete Einfuehrung inklusive Runbooks",
        ],
    ),
]


class CommercialCatalog:
    def summary(self) -> dict:
        return {
            "currency": "EUR",
            "pricing_model": "proposed_list_prices",
            "offers": [offer.to_dict() for offer in OFFERS],
        }
