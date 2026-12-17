"""PAN-OS persistence package.

This package owns raw response persistence for collected PAN-OS data, such as
management-station snapshots. Normalization into OptivEdge domain models should
remain a separate concern, even when endpoint-specific routing lives nearby.
"""

from __future__ import annotations

from datetime import datetime

from optivedge_integrations.integrations.models import Appliance, ApplianceGroup, EnforcementPoint, ManagementStation
from optivedge_integrations.integrations.platforms.pan_os.collectors.device_groups import (
    DG_HIERARCHY_SOURCE_TYPE,
)
from optivedge_integrations.integrations.platforms.pan_os.collectors.managed_devices import (
    MANAGED_DEVICES_SOURCE_TYPE,
)
from optivedge_integrations.integrations.platforms.pan_os.collectors.types import PANOSCollectedResponse
from optivedge_integrations.integrations.platforms.pan_os.persistence.appliance import (
    persist_appliance_dynamic_content_snapshot,
    persist_appliance_snapshot,
    persist_show_dns_proxy_fqdn_all,
    persist_show_external_list,
    persist_show_merged_config,
)
from optivedge_integrations.integrations.platforms.pan_os.persistence.appliance_group import (
    persist_appliance_group_snapshot,
    persist_show_pushed_shared_policy,
)
from optivedge_integrations.integrations.platforms.pan_os.persistence.common import (
    PANOSPersistedCollection,
    persist_management_station_snapshot,
)
from optivedge_integrations.integrations.platforms.pan_os.persistence.enforcement_point import (
    persist_enforcement_point_snapshot,
    persist_show_pushed_shared_policy_vsys,
)
from optivedge_integrations.integrations.platforms.pan_os.persistence.panorama import (
    persist_show_dg_hierarchy,
    persist_show_managed_devices,
)


def persist_collected_response(
    management_station: ManagementStation,
    collected: PANOSCollectedResponse,
    *,
    collected_at: datetime | None = None,
) -> PANOSPersistedCollection:
    if collected.source_type == MANAGED_DEVICES_SOURCE_TYPE:
        return persist_show_managed_devices(
            management_station, collected, collected_at=collected_at)

    if collected.source_type == DG_HIERARCHY_SOURCE_TYPE:
        return persist_show_dg_hierarchy(
            management_station, collected, collected_at=collected_at)

    return persist_management_station_snapshot(
        management_station, collected, collected_at=collected_at)


def persist_appliance_collected_response(
    appliance: Appliance,
    collected: PANOSCollectedResponse,
    *,
    scope_name: str | None = None,
    collected_at: datetime | None = None,
) -> PANOSPersistedCollection:
    if collected.source_type == "show_merged_config":
        return persist_show_merged_config(appliance, collected, collected_at=collected_at)

    if collected.source_type == "show_dns_proxy_fqdn_all":
        return persist_show_dns_proxy_fqdn_all(appliance, collected)

    if collected.source_type == "show_external_list":
        if scope_name is None:
            raise ValueError("scope_name is required to persist a show_external_list snapshot")
        return persist_show_external_list(appliance, collected, scope_name=scope_name)

    return persist_appliance_snapshot(appliance, collected, collected_at=collected_at)


def persist_appliance_group_collected_response(
    appliance_group: ApplianceGroup,
    collected: PANOSCollectedResponse,
    *,
    collected_at: datetime | None = None,
) -> PANOSPersistedCollection:
    if collected.source_type == "show_pushed_shared_policy":
        return persist_show_pushed_shared_policy(
            appliance_group, collected, collected_at=collected_at)

    return persist_appliance_group_snapshot(
        appliance_group, collected, collected_at=collected_at)


def persist_enforcement_point_collected_response(
    enforcement_point: EnforcementPoint,
    collected: PANOSCollectedResponse,
    *,
    collected_at: datetime | None = None,
) -> PANOSPersistedCollection:
    if collected.source_type == "show_pushed_shared_policy_vsys":
        return persist_show_pushed_shared_policy_vsys(
            enforcement_point, collected, collected_at=collected_at)

    return persist_enforcement_point_snapshot(
        enforcement_point, collected, collected_at=collected_at)


__all__ = [
    "PANOSPersistedCollection",
    "persist_appliance_collected_response",
    "persist_appliance_dynamic_content_snapshot",
    "persist_appliance_snapshot",
    "persist_appliance_group_collected_response",
    "persist_appliance_group_snapshot",
    "persist_collected_response",
    "persist_enforcement_point_collected_response",
    "persist_enforcement_point_snapshot",
    "persist_management_station_snapshot",
    "persist_show_dns_proxy_fqdn_all",
    "persist_show_external_list",
    "persist_show_merged_config",
    "persist_show_pushed_shared_policy",
    "persist_show_pushed_shared_policy_vsys",
    "persist_show_dg_hierarchy",
    "persist_show_managed_devices",
]
