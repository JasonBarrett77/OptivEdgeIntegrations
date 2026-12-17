"""Appliance-group scoped PAN-OS persistence helpers."""

from __future__ import annotations

from datetime import datetime

from django.utils import timezone

from optivedge_integrations.integrations.models import ApplianceGroup, Snapshot
from optivedge_integrations.integrations.platforms.pan_os.collectors.types import PANOSCollectedResponse
from optivedge_integrations.integrations.platforms.pan_os.persistence.common import (
    PANOSPersistedCollection,
    extract_result_payload,
)


def persist_appliance_group_snapshot(
    appliance_group: ApplianceGroup,
    collected: PANOSCollectedResponse,
    *,
    collected_at: datetime | None = None,
) -> PANOSPersistedCollection:
    payload = extract_result_payload(collected)
    collected_at = collected_at or timezone.now()
    snapshot = Snapshot.objects.create(
        appliance_group=appliance_group,
        source_type=collected.source_type,
        scope_name=appliance_group.name,
        payload=payload,
        metadata={
            "target": collected.request.target or "",
            "command_name": collected.request.metadata.get("command_name", ""),
        },
        collected_at=collected_at,
    )
    #: THE DEVICE'S HOUR, NOT TODAY'S, and deliberately a plain assignment rather than a
    #: forward-only `max()`. Clamping it forward looks right until you notice that
    #: `normalize_show_managed_devices` stamps this field with `timezone.now()` from the
    #: inventory two steps earlier in the same ingest - so a `max()` would keep today's date
    #: every time and the field would stop reporting how stale an ingested estate's configuration
    #: actually is, which is the one question it exists to answer. The cost is that deliberately
    #: re-ingesting an OLD archive over an estate also collected live pushes this backwards while
    #: the snapshots themselves stay correctly ordered on `-collected_at`. That is a rare,
    #: deliberate act and a display-only field; an estate that reads "synced today" when its
    #: configuration is six weeks old is neither.
    appliance_group.last_synced_at = collected_at
    appliance_group.save(update_fields=["last_synced_at", "updated_at"])
    return PANOSPersistedCollection(
        snapshot=snapshot,
        payload=payload,
    )


def persist_show_pushed_shared_policy(
    appliance_group: ApplianceGroup,
    collected: PANOSCollectedResponse,
    *,
    collected_at: datetime | None = None,
) -> PANOSPersistedCollection:
    return persist_appliance_group_snapshot(
        appliance_group, collected, collected_at=collected_at)
