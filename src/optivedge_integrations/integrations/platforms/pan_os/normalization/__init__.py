"""PAN-OS normalization package.

This package owns translation from vendor-specific PAN-OS payloads into OptivEdge
domain models. Raw response persistence should remain a separate concern.
"""

from __future__ import annotations

from optivedge_integrations.integrations.models import (
    Appliance,
    EnforcementPoint,
    ManagementStation,
    Zone,
)
from optivedge_integrations.integrations.platforms.pan_os.collectors.types import PANOSCollectedResponse
from optivedge_integrations.integrations.platforms.pan_os.normalization.panorama import (
    normalize_show_managed_devices,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.addresses import (
    normalize_addresses,
    normalize_appliance_group_shared_objects,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.dynamic_address_content import (
    NormalizedDynamicAddressContent,
    normalize_enforcement_point_dynamic_address_content,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.security_policy import (
    normalize_policy_rule_settings,
    normalize_security_rule_policy_posture,
    normalize_vsys_rule_posture,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.security_rules import (
    normalize_security_rules,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.security_profiles import (
    normalize_appliance_group_security_profiles,
    normalize_security_profiles,
    normalize_security_rule_profile_coverage,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.types import PANOSNormalizedCollection
from optivedge_integrations.integrations.platforms.pan_os.normalization.authentication_settings import (
    normalize_authentication_settings,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.login_banner import (
    normalize_login_banner,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.globalprotect import (
    normalize_enforcement_point_hip_posture,
    normalize_globalprotect,
    normalize_globalprotect_gateways,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.high_availability import (
    normalize_high_availability,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.panorama_registration import (
    normalize_panorama_registration,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.management_ssh import (
    normalize_management_ssh,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.management_tls import (
    normalize_management_tls,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.device_identification import (
    normalize_device_identification_state,
    normalize_rulebase_device_match,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.platform_lifecycle import (
    normalize_configuration_backup_evidence,
    normalize_dataplane_utilisation,
    normalize_globalprotect_portal_presence,
    normalize_licence_inventory,
    normalize_log_alarm_settings,
    normalize_platform_content_streams,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.saas_security import (
    normalize_cloud_app_engine,
    normalize_saas_security,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.user_id import (
    normalize_user_id,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.master_key import (
    normalize_master_key,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.wildfire_settings import (
    normalize_wildfire_settings,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.services_settings import (
    normalize_services_settings,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.content_updates import (
    normalize_content_deployment_schedule,
    normalize_content_update_schedule,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.management_plane import (
    normalize_management_plane,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.device_services import (
    normalize_device_services,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.log_settings import (
    normalize_log_settings,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.password_complexity import (
    normalize_password_complexity,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.password_profiles import (
    normalize_password_profiles,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.authentication import (
    normalize_authentication_profiles,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.admin_users import (
    normalize_admin_users,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.admin_role_posture import (
    normalize_admin_role_posture,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.authentication_sequences import (
    normalize_authentication_sequences,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.server_profiles import (
    normalize_server_profiles,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.name_coverage import (
    normalize_name_coverage,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.certificate_settings import (
    normalize_certificate_settings,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.certificates import (
    normalize_certificate_objects,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.interface_management_profiles import (
    normalize_interface_management_profiles,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.interfaces import (
    NormalizedInterfaces,
    normalize_interfaces,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.network_hardening import (
    normalize_dhcp_interface_configs,
    normalize_lldp_global_settings,
    normalize_routing_adjacencies,
    normalize_session_settings,
    normalize_tunnel_inspection_coverage,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.ike import (
    normalize_ike_crypto_profiles,
    normalize_ike_gateways,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.ipsec import (
    normalize_ipsec_crypto_profiles,
    normalize_ipsec_tunnels,
    normalize_monitor_profiles,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.ipsec_path import (
    normalize_ipsec_tunnel_paths,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.management_interfaces import (
    normalize_management_interfaces,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.decryption import (
    normalize_decryption_policy,
    normalize_decryption_settings,
    normalize_ssl_decryption_exclusions,
    normalize_ssl_decryption_vendor_exclusion_optout,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.zones import (
    normalize_zones,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.zone_dos_protection import (
    normalize_dos_policy_rules,
    normalize_zone_protection_profiles,
)


def normalize_collected_response(
    management_station: ManagementStation,
    collected: PANOSCollectedResponse,
) -> PANOSNormalizedCollection:
    if collected.source_type == "show_managed_devices":
        return normalize_show_managed_devices(management_station, collected)

    return PANOSNormalizedCollection(
        address_objects=[],
        address_groups=[],
        appliances=[],
        appliance_groups=[],
        enforcement_points=[],
        enforcement_nodes=[],
        security_rules=[],
    )


def normalize_enforcement_point_security_rules(enforcement_point: EnforcementPoint) -> PANOSNormalizedCollection:
    return normalize_security_rules(enforcement_point)


def normalize_enforcement_point_addresses(enforcement_point: EnforcementPoint) -> PANOSNormalizedCollection:
    return normalize_addresses(enforcement_point)


def normalize_appliance_group_shared_scope(appliance_group) -> PANOSNormalizedCollection:
    """Shared-scope objects for a group. MUST run before its enforcement points."""
    return normalize_appliance_group_shared_objects(appliance_group)


def normalize_enforcement_point_decryption_policy(
    enforcement_point: EnforcementPoint,
) -> dict:
    """One enforcement point's decryption rules AND its rulebase verdict. PAN-DEC-001 to 010.

    DEPENDS ON NOTHING ELSE IN THIS MODULE, deliberately. The verdict is computed from the rules
    this same call parsed rather than from the rows it just wrote, so unlike
    `normalize_enforcement_point_rulebase_device_match` it carries no ordering obligation on its
    caller - running it first or last gives the same answer, and there is no first collection on
    which it could read nothing.

    A verdict row is written even where the enforcement point holds NO decryption rulebase at
    all, which is the commonest state in this estate and is the finding PAN-DEC-001 exists to
    raise. The per-rule grain has no row for it.
    """
    return normalize_decryption_policy(enforcement_point)


def normalize_appliance_policy_rule_settings(appliance: Appliance) -> dict:
    """The two device-wide policy-rule switches. PAN-POL-011 and PAN-POL-013.

    Reads the same merged device entry as its neighbours in the appliance tuple and depends on
    nothing else in it. It must run BEFORE `normalize_enforcement_point_security_rule_posture`
    on the same appliance's points, which reads `rule_hit_count_enabled` off the row this writes
    to decide whether a hit-count reading can be believed - the appliance loop runs before the
    point loops, so that order comes for free rather than needing to be arranged.
    """
    return normalize_policy_rule_settings(appliance)


def normalize_enforcement_point_security_rule_posture(
    enforcement_point: EnforcementPoint,
) -> dict:
    """Fifteen per-rule columns for the security-policy domain. PAN-POL-003 and nine others.

    MUST RUN AFTER `normalize_enforcement_point_security_rules`, for the reason
    `normalize_enforcement_point_rulebase_device_match` must: the shadowing and duplicate
    columns are computed over the whole rulebase's stored rows, so run first it would compare
    last run's rules or none at all.

    MUST ALSO RUN AFTER `normalize_security_rule_profile_coverage`, which is a second ordering
    obligation and a weaker one - nothing here reads a profile column, but the two passes write
    to the same rows through `save(update_fields=...)` and reading the rules once they are
    settled keeps the two sets of columns describing the same instant.
    """
    return normalize_security_rule_policy_posture(enforcement_point)


def normalize_enforcement_point_vsys_rule_posture(
    enforcement_point: EnforcementPoint,
) -> dict:
    """Eight verdicts over one vsys's whole effective policy. PAN-POL-007, 009, 010, 017 to 019.

    MUST RUN AFTER `normalize_enforcement_point_security_rule_posture`, which is the last of
    this domain's three passes to write the rows these verdicts are taken over.

    A ROW IS WRITTEN FOR A VSYS WITH NO RULEBASE AT ALL, which is the opposite choice from
    `normalize_enforcement_point_rulebase_device_match` and the right one for this subject: such
    a vsys still enforces the two rules PAN-OS ships, and three of nine vsys on one lab
    appliance are in exactly that state.
    """
    return normalize_vsys_rule_posture(enforcement_point)


def normalize_enforcement_point_zones(enforcement_point: EnforcementPoint) -> list[Zone]:
    return normalize_zones(enforcement_point)


def normalize_enforcement_point_dos_policy_rules(
    enforcement_point: EnforcementPoint,
) -> list:
    """This point's DoS rulebase - the vsys-local one and both pushed ones. PAN-ZON-007.

    Depends on nothing else in the point tuple: the rules come out of the merged and pushed
    reads directly, and the profile they name is resolved by the SECURITY PROFILE pass's
    referrer walk rather than here.
    """
    return normalize_dos_policy_rules(enforcement_point)


def normalize_enforcement_point_rulebase_device_match(
    enforcement_point: EnforcementPoint,
) -> dict:
    """Whether this point's rule set names what a device IS. PAN-IOT-004.

    MUST RUN AFTER `normalize_enforcement_point_security_rules`: the verdict is taken over the
    `SecurityRule` rows that normalizer writes, so run first it would find last run's rules or
    none at all - and a point with no rules reads as a point with no device dimension, which is
    the firing side. The dependency is on the caller's order, not on an import.
    """
    return normalize_rulebase_device_match(enforcement_point)


def normalize_appliance_ssl_decryption_exclusions(appliance: Appliance) -> dict:
    """Every SSL decryption exclusion the ORGANIZATION added, in both writable scopes. PAN-DEC-004.

    Depends on nothing else in the appliance tuple: it reads the same merged device entry as its
    neighbours. The vendor's own 330 or 385 shipped exclusions are NOT here - they live at
    /config/predefined/ssl-exclude-cert and are a separate object, which the sibling normalizer
    below reads for its set difference.

    COUNTS AND NOT ROWS, because `APPLIANCE_OBJECT_NORMALIZERS`' loop does `dict(counts or {})`
    on whatever a member returns and a list of model instances is not a mapping. The underlying
    normalizer returns the rows, which is what a test and a readback want.
    """
    rows = normalize_ssl_decryption_exclusions(appliance)
    return {
        "ssl_decryption_exclusions": len(rows),
        "vsys_scoped": sum(1 for r in rows if r.scope == r.SCOPE_VSYS),
        "shared_scoped": sum(1 for r in rows if r.scope == r.SCOPE_SHARED),
        "in_force": sum(1 for r in rows if r.exclude),
    }


def normalize_appliance_ssl_decryption_vendor_exclusion_optout(appliance: Appliance) -> dict:
    """Which VENDOR SSL decryption exclusions somebody switched off on this appliance. PAN-DEC-004.

    Depends on nothing else in the tuple, and its stale-residue count depends on a `show
    predefined ssl-exclude-cert` SNAPSHOT existing. Where it does not the count is zero, which is
    stage 5's declared default and which no column distinguishes from "no departure is stale" -
    the returned dict carries `predefined_list_collected` for a caller that needs the difference.
    """
    return normalize_ssl_decryption_vendor_exclusion_optout(appliance)


def normalize_appliance_decryption_settings(appliance: Appliance) -> dict:
    """Which certificate this appliance signs with when it stands in for a destination.
    PAN-DCP-003, 004 and 006.

    MUST RUN AFTER `normalize_appliance_certificate_objects`, and it is the only ordering this
    normalizer has: the `forward_trust_is_designated_local_ca` verdict follows the designated
    NAME into the certificate rows to ask whether that certificate is a self-signed authority
    this appliance holds. Certificates are normalized earlier in the same per-appliance tuple.
    Where they are not, the map comes back empty and the verdict reads FALSE, which is the
    firing side - a designation whose target cannot be confirmed has not been shown good.
    """
    return normalize_decryption_settings(appliance)


def normalize_appliance_management_tls(appliance: Appliance) -> dict:
    """The management interface's SSL/TLS binding. PAN-MGT-010 and PAN-CRT-006.

    Must run after `normalize_appliance_certificate_objects`: it resolves over the profile ROWS.
    """
    return normalize_management_tls(appliance)


def normalize_appliance_management_ssh(appliance: Appliance) -> dict:
    """The management SSH server's configured offer. PAN-MCR-001 and 003."""
    return normalize_management_ssh(appliance)


def normalize_appliance_high_availability(appliance: Appliance) -> dict:
    """The appliance's HA relationship and its pair's runtime state. PAN-HAP-001 to 004.

    Depends on nothing else in the appliance normalizer tuple. It reads the same merged device
    entry as its neighbours, plus the `show_high_availability_all` snapshot if one exists - and
    where none does, every verdict that rests on it holds its FIRING default and
    `ha_runtime_state_collected` is false.
    """
    return normalize_high_availability(appliance)


def normalize_appliance_panorama_registration(appliance: Appliance) -> dict:
    """The appliance's channel to its management estate. PAN-HAP-005.

    Depends on nothing else in the tuple. The certificate NAME it stores is deliberately NOT
    resolved against the certificate rows: an unresolvable name means the firewall presents no
    customer certificate, which is the same verdict as no name at all, so the hardening column
    is computed from this node alone and does not need the certificate normalizer to have run.
    """
    return normalize_panorama_registration(appliance)


def normalize_appliance_master_key(appliance: Appliance) -> dict:
    """The master key state. PAN-CRT-007."""
    return normalize_master_key(appliance)


def normalize_appliance_device_identification(appliance: Appliance) -> dict:
    """The appliance's device-identification service state. PAN-IOT-001 and PAN-IOT-003.

    Three operational reads and one configuration leaf, all device-wide, so this produces a row
    per HA NODE rather than per pair: a license is per serial and the two peers can legitimately
    differ. Depends on nothing else in the appliance tuple.
    """
    return normalize_device_identification_state(appliance)



def normalize_appliance_platform_content_streams(appliance: Appliance) -> dict:
    """The installed content streams, and the device certificate the same reply carries.

    PAN-PLT-002, with one column for PAN-PLT-003 and PAN-PLT-004. Reads the appliance's own
    `show system info` snapshot - the one another domain's collector already takes - and anchors
    its row to the merged snapshot, so an appliance nobody asked still gets a row with
    `content_streams_collected` false, which FIRES. Depends on nothing else in the tuple.
    """
    return normalize_platform_content_streams(appliance)


# THE TELEMETRY ENTRY POINT WAS DELETED BY RULING P374a, 2026-10-29. One model covers that node
# and `normalize_appliance_device_services` writes it, from the same committed-local snapshot this
# one used. PAN-PLT-003 reads that row for its input.


def normalize_appliance_globalprotect_portal_presence(appliance: Appliance) -> dict:
    """Whether the appliance is a GlobalProtect portal, across EVERY vsys. PAN-PLT-003's input.

    Reads the same merged payload as its neighbours and sweeps every vsys the device's own
    `/vsys` names, because a vsys1-only reading answers "not a portal" on an appliance that is
    one - both PA-5220s in this lab. ONE ROW PER APPLIANCE, which is not the grain of
    `normalize_appliance_globalprotect`'s per-vsys verdict beside it; the two are different
    questions over one subtree and neither reads the other's rows. Depends on nothing else in
    the tuple and may be moved within it.
    """
    return normalize_globalprotect_portal_presence(appliance)


def normalize_appliance_licence_inventory(appliance: Appliance) -> dict:
    """The entitlement verdict AND the per-entitlement rows. PAN-PLT-004, and PAN-PLT-001's half.

    Two models in one pass, because both come from one `request license info` reply and reading
    it twice would let the count disagree with the rows it counted. That snapshot is taken by
    another domain's collector already. Depends on nothing else in the tuple.
    """
    return normalize_licence_inventory(appliance)


def normalize_appliance_log_alarm_settings(appliance: Appliance) -> dict:
    """The log-database alarm mechanism, as COMMITTED. PAN-PLT-006's first half.

    Its own committed-local snapshot. THE ABSENCE IS THE READING on three of four lab
    appliances, and the row keeps three states apart that every obvious reader collapses: the
    node absent, the node present with the master switch unset, and nobody having asked.
    Depends on nothing else in the tuple.
    """
    return normalize_log_alarm_settings(appliance)


def normalize_appliance_configuration_backup_evidence(appliance: Appliance) -> dict:
    """What the firewall records about its own backups, which is nothing usable. PAN-PLT-005.

    Reads no collector's snapshot at all, deliberately: `show config saved` cannot enumerate its
    own argument, so the row is written at its firing values and the companion column is the
    record that the firewall was asked and could not answer. Depends on nothing else in the tuple.
    """
    return normalize_configuration_backup_evidence(appliance)


def normalize_appliance_dataplane_utilisation(appliance: Appliance) -> dict:
    """The dataplane load for one named window. PAN-PLT-006's second half.

    Its own operational snapshot. A wall of zeroes is not an absence - all four lab appliances
    report `0,0,0,...` - so the companion is the only column that can tell an idle appliance from
    one nobody read. Depends on nothing else in the tuple.
    """
    return normalize_dataplane_utilisation(appliance)


def normalize_appliance_services_settings(appliance: Appliance) -> dict:
    """Update server verification and the high-DP-load logging setting. PAN-MGT-009 and 011."""
    return normalize_services_settings(appliance)


def normalize_appliance_content_update_schedule(appliance: Appliance) -> dict:
    """Device > Dynamic Updates, all five content types on one row. PAN-UPD-001 to PAN-UPD-005.

    Reads the same merged device entry as its neighbours and depends on nothing else in the
    appliance tuple. ON AN HA PAIR THIS WRITES A ROW PER PEER and nothing deduplicates them: the
    update schedule does not sync across peers, so the two genuinely hold two independent values
    and in this lab they differ - the active PA-5220 carries four content types and no `threats`
    node, its passive peer carries a `threats` schedule and nothing else.

    AN APPLIANCE WHOSE `deviceconfig/system` NODE ARRIVED EMPTY GETS A ROW AT ITS FIRING VALUES -
    the empty string on all ten cadence and action columns, `update_schedule_collected` false -
    rather than no row and rather than `none`, which would say "we looked and nothing is
    scheduled". An appliance with no merged snapshot at all still gets none, which is the one
    residual case that column cannot plug.
    """
    return normalize_content_update_schedule(appliance)


def normalize_station_content_deployment_schedule(
        management_station: ManagementStation) -> dict:
    """A verdict over the station's own content deployment schedules. PAN-UPD-006.

    THE ONLY STATION-ANCHORED OBJECT NORMALIZER IN THIS PACKAGE, and it takes a
    `ManagementStation` rather than an `Appliance` for that reason - so it does NOT belong in
    `flows.py`'s appliance tuple and is called once per station instead. The object exists only on
    the management station: `config_complete` at its path answers `code=6 Invalid sequence` on
    both lab firewalls, and a firewall carries no value for it at all.

    IT WRITES ITS ROW WHETHER OR NOT ANYTHING WAS COLLECTED. A station nobody read must not be
    absent from every query, because then an uncollected estate and a standalone one with no
    station at all read identically. Depends on nothing else.
    """
    return normalize_content_deployment_schedule(management_station)


def normalize_appliance_management_plane(appliance: Appliance) -> dict:
    """The management plane's own addressing, and the appliance's operational mode.

    PAN-MGT-004 and PAN-MGT-012. Two models, both one row per APPLIANCE and therefore a row per
    HA node rather than per pair - the peers have different management addresses and are
    separately reachable, and the mode is set per appliance from maintenance mode and is
    synchronised by nothing.

    Reads the same merged device entry as its neighbours and additionally the appliance's own
    `show system info` snapshot where one exists; a missing one is a reading in its own right -
    the operational-mode column holds the blank that FIRES - rather than an ordering problem.
    Depends on nothing else in the appliance tuple.
    """
    return normalize_management_plane(appliance)


def normalize_appliance_log_settings(appliance: Appliance) -> dict:
    """Device > Log Settings, the log-settings server profiles and per-vsys Log Forwarding.

    PAN-LOG-001 to 010. Writes three models in one pass - `LogServerTarget`,
    `VsysLogForwarding` and the logging columns of `LoggingSettings` - because they share the
    scope walk, the profile index and the referrer walk over the whole payload.

    MUST RUN AFTER `normalize_appliance_services_settings`, which owns the other column on the
    `LoggingSettings` row. Not for correctness of the values - the two write disjoint column
    sets and each deletes only its own provenance rows - but so that a fresh row is created by
    the normalizer whose columns PAN-MGT-011 reads, keeping that control's behavior unchanged
    on an appliance where this one fails.
    """
    return normalize_log_settings(appliance)


def normalize_appliance_wildfire_settings(appliance: Appliance) -> dict:
    """Device > Setup > WildFire, the device-wide settings. PAN-AVW-004 and PAN-AVW-005.

    Distinct from the WildFire ANALYSIS PROFILE that PAN-AVW-003 reads: a profile decides what
    is asked for, this decides what the platform forwards.
    """
    return normalize_wildfire_settings(appliance)


def normalize_appliance_device_services(appliance: Appliance) -> dict:
    """All six device-services models. PAN-SVC-001 to PAN-SVC-010.

    NTP, SNMP, system identity, the management resolvers, the telemetry decision and one
    service-paths row per enforcement point - the appliance, then every vsys it names. One walk
    of `deviceconfig/system` plus the appliance's own `shared` subtree and three operational
    snapshots.

    MUST run after `normalize_appliance_management_interfaces`, and for TWO reasons now: whether
    SNMP is reachable is a property of the surfaces that normalizer writes, and so is whether
    the surfaces were walked AT ALL - which is what separates
    `default_community_exposure`'s "every surface refuses" from "nobody looked". Run first, this
    would find last run's rows, or none, and reduce a credential finding's severity on the
    strength of a walk that never happened.

    A MISSING OPERATIONAL SNAPSHOT IS A READING and not an ordering problem: it leaves
    `time_source_in_force` at its firing member, `hostname_in_force_known` false and
    `telemetry_delivery_state` empty, which is what those three exist to say.
    """
    return normalize_device_services(appliance)


def normalize_appliance_login_banner(appliance: Appliance) -> dict:
    """The management login banner and its acknowledgement. PAN-MGT-007 and 008."""
    return normalize_login_banner(appliance)


def normalize_appliance_authentication_settings(appliance: Appliance) -> dict:
    """Device-wide administrator authentication settings. PAN-AUTH-014 to 017."""
    return normalize_authentication_settings(appliance)


def normalize_appliance_password_complexity(appliance: Appliance) -> dict:
    """The global minimum password complexity. PAN-AUTH-001 to 013."""
    return normalize_password_complexity(appliance)


def normalize_appliance_password_profiles(appliance: Appliance) -> dict:
    """Password profiles, with the global policy each one would override."""
    return normalize_password_profiles(appliance)


def normalize_appliance_server_profiles(appliance: Appliance) -> dict:
    """Every AAA server profile on one appliance, in every scope, with its referrer count."""
    return normalize_server_profiles(appliance)


def normalize_appliance_name_coverage(appliance: Appliance) -> dict:
    """Where else each authentication object's NAME appears, as a cross-check on the referrer walk.

    LAST of the authentication normalizers, because it builds its name set from the rows the
    other three wrote. See `name_coverage` for why a delete-recommending control needs this.
    """
    return normalize_name_coverage(appliance)


def normalize_appliance_admin_users(appliance: Appliance) -> dict:
    """Every administrator account under mgt-config/users, with the superuser total."""
    return normalize_admin_users(appliance)


def normalize_appliance_admin_role_posture(appliance: Appliance) -> dict:
    """Whether this appliance defines and uses any scoped administrator role. One row."""
    return normalize_admin_role_posture(appliance)


def normalize_appliance_authentication_profiles(appliance: Appliance) -> dict:
    """Authentication profiles, in every scope they occupy."""
    return normalize_authentication_profiles(appliance)


def normalize_appliance_authentication_sequences(appliance: Appliance) -> dict:
    """Authentication sequences, in every scope - after profiles, before admin users."""
    return normalize_authentication_sequences(appliance)


def normalize_appliance_certificate_objects(appliance: Appliance) -> dict:
    """Every certificate, SSL/TLS service, certificate and SCEP profile, in every scope."""
    return normalize_certificate_objects(appliance)


def normalize_appliance_globalprotect(appliance: Appliance) -> dict:
    """Every GlobalProtect portal, its client-auth rows, and one verdict row per vsys.

    Reads the SAME merged payload as its neighbours and the license snapshot another domain's
    collector already takes, so it depends on nothing else in the tuple and may be moved within
    it. Returns counts, which is what `APPLIANCE_OBJECT_NORMALIZERS` requires.
    """
    return normalize_globalprotect(appliance)


def normalize_appliance_globalprotect_gateways(appliance: Appliance) -> dict:
    """Every GlobalProtect gateway, its two child tables, and the posture verdict per vsys.

    MUST RUN AFTER `certificate objects` AND `authentication profiles` in
    `flows.py::APPLIANCE_OBJECT_NORMALIZERS`: five of the gateway's columns are a property of
    the object a NAME reaches - an SSL/TLS service profile's protocol floor, a certificate
    profile's device-binding refusal, an authentication profile's back end - and the resolution
    runs over those rows. Run first, it would resolve against the previous collection's rows or
    against none, and a gateway bound to a hardened profile would report as unresolved.

    Reads the SAME merged payload as its neighbours plus the license snapshot another domain's
    collector already takes, so it adds no read. Returns counts, as the tuple requires.
    """
    return normalize_globalprotect_gateways(appliance)


def normalize_appliance_certificate_settings(appliance: Appliance) -> dict:
    """The appliance's certificate-expiry check. Depends on nothing else in the tuple."""
    return normalize_certificate_settings(appliance)


def normalize_appliance_interface_management_profiles(appliance: Appliance) -> list:
    """Every interface management profile on one appliance, bound or not."""
    return normalize_interface_management_profiles(appliance)


def normalize_appliance_interfaces(appliance: Appliance) -> NormalizedInterfaces:
    """Every interface on one appliance, with whatever could not be made sense of."""
    return normalize_interfaces(appliance)


def normalize_appliance_zone_protection_profiles(appliance: Appliance) -> list:
    """Every zone protection profile on one appliance, attached or not. PAN-ZON-001 to 008.

    MUST RUN AFTER `normalize_enforcement_point_zones` FOR EVERY VSYS OF THIS APPLIANCE, and the
    dependency is on the caller's order rather than on an import - the same shape
    `normalize_enforcement_point_rulebase_device_match` carries. It is not a dependency for the
    PROFILE columns: the attachment count comes out of the merged payload directly, so it is
    right whether the zones were normalized or not. What needs the zone rows is the ZONE side of
    the same join, `Zone.zone_protection_unresolved`, which this pass resolves in place.

    Run first, the profile rows are complete and correct and every zone row keeps the firing
    default its own normalizer set - which reports rather than reassures, so the order costs
    over-reporting and not silence.
    """
    return normalize_zone_protection_profiles(appliance)


def normalize_appliance_ike_crypto_profiles(appliance: Appliance) -> dict:
    """Network > Network Profiles > IKE Crypto. PAN-IKE-002 to -005.

    Depends on nothing else: the profiles come out of the merged device entry directly. The
    GATEWAY pass below resolves the profile a gateway names, and PAN-IKE-009 asks whether that
    profile is a factory one, so running this first is what lets the gateway answer it.
    """
    return {"ike crypto profiles": len(normalize_ike_crypto_profiles(appliance))}


def normalize_appliance_ike_gateways(appliance: Appliance) -> dict:
    """Network > Network Profiles > IKE Gateways. PAN-IKE-001, -006, -007, -008, -009.

    AFTER the crypto profiles, which PAN-IKE-009 resolves against.
    """
    return {"ike gateways": len(normalize_ike_gateways(appliance))}


def normalize_appliance_ipsec_crypto_profiles(appliance: Appliance) -> dict:
    """Network > Network Profiles > IPSec Crypto. PAN-IPS-001 to -005, and -009's referrers."""
    return {"ipsec crypto profiles": len(normalize_ipsec_crypto_profiles(appliance))}


def normalize_appliance_monitor_profiles(appliance: Appliance) -> dict:
    """Network > Network Profiles > Monitor. The action half of PAN-IPS-007.

    BEFORE the tunnels for readability only: the tunnel pass reads the monitor actions out of
    the same merged entry rather than out of these rows.
    """
    return {"monitor profiles": len(normalize_monitor_profiles(appliance))}


def normalize_appliance_ipsec_tunnels(appliance: Appliance) -> dict:
    """Network > IPSec Tunnels. PAN-IPS-006, -007, -008, and -009's referrer count.

    AFTER the IPSec crypto profiles: a tunnel's row carries the profile it names and what that
    profile is worth.
    """
    return {"ipsec tunnels": len(normalize_ipsec_tunnels(appliance))}


def normalize_appliance_ipsec_tunnel_paths(appliance: Appliance) -> dict:
    """Network > IPSec Tunnels, joined to the network profiles each tunnel runs on.

    LAST OF THE IPSEC PASSES AND IT READS NO PAYLOAD. The path rows are assembled from the four
    collections' own rows - tunnels, IKE gateways, IKE crypto profiles, IPSec crypto profiles -
    so every one of those passes must have run for this appliance first.
    """
    return {"ipsec tunnel paths": len(normalize_ipsec_tunnel_paths(appliance))}


def normalize_appliance_zone_protection_counts(appliance: Appliance) -> dict:
    """`normalize_appliance_zone_protection_profiles`, counted for the flow's record.

    SEPARATE FROM THE LIST-RETURNING WRAPPER because the flow's appliance-object registry
    records a count per kind; the list is what a caller normalizing one appliance wants.
    """
    return {"zone protection profiles": len(
        normalize_appliance_zone_protection_profiles(appliance))}


def normalize_appliance_session_settings(appliance: Appliance) -> dict:
    """Device > Setup > Session - policy rematch and IPv6 firewalling. PAN-NET-002 and 005.

    Two sibling leaves under `deviceconfig/setting`, one row per appliance. Reads the same
    merged device entry as its neighbours and depends on nothing else in the appliance
    tuple.
    """
    return normalize_session_settings(appliance)


def normalize_appliance_lldp_global_settings(appliance: Appliance) -> dict:
    """Network > LLDP, the device-wide enable. PAN-NET-003's preferred value.

    One leaf, one row per appliance, out of the same merged device entry. Independent of
    the per-interface LLDP columns, which `normalize_appliance_interfaces` writes.
    """
    return normalize_lldp_global_settings(appliance)


def normalize_appliance_dhcp_interface_configs(appliance: Appliance) -> dict:
    """Network > DHCP - server and relay, per interface. PAN-NET-004.

    A row exists only where `network/dhcp/interface` carries an entry, so an appliance
    with no DHCP produces none - which is the control's passing state. Depends on nothing
    else in this tuple; it does NOT read the `Interface` rows, because the entry's name is
    the interface and a DHCP configuration can name a port the interface walk skipped.
    """
    return normalize_dhcp_interface_configs(appliance)


def normalize_appliance_tunnel_inspection_coverage(appliance: Appliance) -> dict:
    """Policies > Tunnel Inspection, as a coverage verdict per vsys. PAN-NET-006.

    Reads the merged payload for the firewall-local rulebase and, where one was collected,
    the per-vsys `show config pushed-shared-policy` snapshot for the Panorama device
    group's. Depends on nothing else in this tuple - the verdict is computed over the
    payload rather than over stored rule rows, because no normalizer stores a
    tunnel-inspect rule.
    """
    return normalize_tunnel_inspection_coverage(appliance)


def normalize_appliance_routing_adjacencies(appliance: Appliance) -> dict:
    """Network > Virtual Routers - the adjacencies that carry authentication. PAN-NET-007.

    One row per BGP peer and per OSPF attachment, with the authentication reference
    resolved against the profiles on the SAME router. Depends on nothing else in this
    tuple.
    """
    return normalize_routing_adjacencies(appliance)


def normalize_appliance_management_interfaces(appliance: Appliance) -> list:
    """Every administrative surface on one appliance - MGT, aux, and bound layer-3 interfaces."""
    return normalize_management_interfaces(appliance)


def normalize_enforcement_point_saas_security(
    enforcement_point: EnforcementPoint,
) -> dict:
    """One enforcement point's three SaaS verdict rows. PAN-SAS-001 to 004.

    DEPENDS ON NOTHING ELSE IN THIS MODULE. The three verdicts are computed from the merged and
    pushed payloads this same call parses rather than from rows another normalizer wrote, so -
    like `normalize_enforcement_point_decryption_policy` and unlike
    `normalize_enforcement_point_rulebase_device_match` - running it first or last gives the same
    answer and there is no first collection on which it would read nothing.

    A row is written even where the partition holds no application-tag container, no URL
    Filtering profile and no rulebase at all, which is the commonest state in this estate and is
    what three of this domain's five controls fire on. The per-entry grain has no row for it.

    Its two function columns additionally rest on a `/config/predefined/application` SNAPSHOT
    existing for the owning appliance. Where none does, the function-child population is empty,
    both columns hold their firing defaults and nothing distinguishes that from a rulebase naming
    no function application - the returned dict carries
    `predefined_application_catalogue_collected` for a caller that needs the difference.
    """
    return normalize_saas_security(enforcement_point)


def normalize_enforcement_point_user_id(
    enforcement_point: EnforcementPoint,
) -> dict:
    """One enforcement point's User-ID collector, discovery verdict and monitored servers.
    PAN-UID-002 to 006.

    DEPENDS ON NOTHING ELSE IN THIS MODULE, including the one cross-subject resolution it makes:
    `tls_service_profile_bound` on each monitored server is read from the collector's own
    `syslog-service-profile` in the SAME payload parse rather than from the row this call is
    about to write, so running it first or last gives the same answer and there is no first
    collection on which it would read a previous run's rows.

    TWO OF ITS THREE MODELS GET A ROW WHERE THE DEVICE HOLDS NOTHING. `user-id-collector/setting`
    is absent on every vsys of this lab and the agent-setup panel still renders values for it, so
    a settings row is the vendor's defaults rather than an absence; and the discovery verdict's
    commonest FAILING state has no entry in it, so a model with a row only where an entry exists
    could not report the control's baseline failure. The monitored servers are the opposite grain
    and get no row where no sender exists, which is PAN-UID-005's applicability.
    """
    return normalize_user_id(enforcement_point)


def normalize_appliance_cloud_app_engine(appliance: Appliance) -> dict:
    """One appliance's App-ID Cloud Engine, configured and actual. PAN-SAS-005.

    Depends on nothing else in the appliance normalizer tuple: it reads the same merged device
    entry as its neighbours, plus its own `show cloud-appid connection-to-cloud` snapshot if one
    exists - and where none does, `ace_not_operational` holds its firing default and
    `ace_failure_reason` says `unread`, which is what tells that apart from a measured failure.
    """
    return normalize_cloud_app_engine(appliance)


__all__ = [
    "NormalizedDynamicAddressContent",
    "NormalizedInterfaces",
    "PANOSNormalizedCollection",
    "normalize_addresses",
    "normalize_appliance_group_security_profiles",
    "normalize_appliance_group_shared_scope",
    "normalize_appliance_admin_users",
    "normalize_appliance_admin_role_posture",
    "normalize_appliance_server_profiles",
    "normalize_appliance_authentication_profiles",
    "normalize_appliance_authentication_sequences",
    "normalize_appliance_authentication_settings",
    "normalize_appliance_log_settings",
    "normalize_appliance_login_banner",
    "normalize_appliance_management_tls",
    "normalize_appliance_high_availability",
    "normalize_appliance_management_ssh",
    "normalize_appliance_master_key",
    "normalize_appliance_services_settings",
    "normalize_appliance_management_plane",
    "normalize_management_plane",
    "normalize_appliance_device_services",
    "normalize_appliance_panorama_registration",
    "normalize_appliance_password_complexity",
    "normalize_appliance_password_profiles",
    "normalize_appliance_certificate_objects",
    "normalize_appliance_certificate_settings",
    "normalize_appliance_globalprotect",
    "normalize_appliance_globalprotect_gateways",
    "normalize_appliance_interface_management_profiles",
    "normalize_appliance_interfaces",
    "normalize_appliance_session_settings",
    "normalize_appliance_lldp_global_settings",
    "normalize_appliance_dhcp_interface_configs",
    "normalize_appliance_tunnel_inspection_coverage",
    "normalize_appliance_routing_adjacencies",
    "normalize_session_settings",
    "normalize_lldp_global_settings",
    "normalize_dhcp_interface_configs",
    "normalize_tunnel_inspection_coverage",
    "normalize_routing_adjacencies",
    "normalize_appliance_management_interfaces",
    "normalize_enforcement_point_addresses",
    "normalize_enforcement_point_dynamic_address_content",
    "normalize_enforcement_point_security_rules",
    "normalize_appliance_device_identification",
    "normalize_device_identification_state",
    "normalize_appliance_configuration_backup_evidence",
    "normalize_appliance_dataplane_utilisation",
    "normalize_appliance_globalprotect_portal_presence",
    "normalize_appliance_licence_inventory",
    "normalize_appliance_log_alarm_settings",
    "normalize_appliance_platform_content_streams",
    "normalize_configuration_backup_evidence",
    "normalize_dataplane_utilisation",
    "normalize_globalprotect_gateways",
    "normalize_globalprotect_portal_presence",
    "normalize_licence_inventory",
    "normalize_log_alarm_settings",
    "normalize_platform_content_streams",
    "normalize_enforcement_point_rulebase_device_match",
    "normalize_appliance_policy_rule_settings",
    "normalize_enforcement_point_security_rule_posture",
    "normalize_enforcement_point_vsys_rule_posture",
    "normalize_enforcement_point_zones",
    "normalize_rulebase_device_match",
    "normalize_collected_response",
    "normalize_enforcement_point_hip_posture",
    "normalize_security_profiles",
    "normalize_security_rule_profile_coverage",
    "normalize_appliance_cloud_app_engine",
    "normalize_enforcement_point_saas_security",
    "normalize_enforcement_point_user_id",
    "normalize_user_id",
    "normalize_security_rules",
    "normalize_show_managed_devices",
    "normalize_appliance_ike_crypto_profiles",
    "normalize_appliance_ike_gateways",
    "normalize_appliance_ipsec_crypto_profiles",
    "normalize_appliance_monitor_profiles",
    "normalize_appliance_ipsec_tunnel_paths",
    "normalize_appliance_ipsec_tunnels",
    "normalize_appliance_zone_protection_counts",
    "normalize_ike_crypto_profiles",
    "normalize_ike_gateways",
    "normalize_ipsec_crypto_profiles",
    "normalize_ipsec_tunnel_paths",
    "normalize_ipsec_tunnels",
    "normalize_monitor_profiles",
    "normalize_zones",
    "normalize_zone_protection_profiles",
    "normalize_appliance_zone_protection_profiles",
    "normalize_dos_policy_rules",
    "normalize_enforcement_point_dos_policy_rules",
    "normalize_appliance_content_update_schedule",
    "normalize_station_content_deployment_schedule",
    "normalize_content_deployment_schedule",
    "normalize_content_update_schedule",
]
