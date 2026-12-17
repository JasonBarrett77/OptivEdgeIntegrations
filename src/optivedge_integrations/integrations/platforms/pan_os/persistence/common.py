"""Shared PAN-OS persistence helpers.

This module owns generic snapshot persistence helpers that apply across PAN-OS
collection flows before endpoint-specific normalization is introduced.
"""

from __future__ import annotations

from datetime import datetime

from dataclasses import dataclass
from typing import Any

from django.utils import timezone

from optivedge_integrations.integrations.models import ManagementStation, Snapshot
from optivedge_integrations.integrations.platforms.pan_os.collectors.types import PANOSCollectedResponse


@dataclass(slots=True)
class PANOSPersistedCollection:
    snapshot: Snapshot
    payload: Any


#: WHY EVERY PERSIST FUNCTION BELOW TAKES `collected_at`.
#:
#: It is WHEN THE DEVICE ANSWERED, not when the row was written. Defaulting to now is right for
#: the live path, where the two are the same moment. A scripted-collection bundle is the case
#: they diverge: the customer ran the script weeks ago and the manifest records the hour of each
#: reply. Every reader in this codebase orders `-collected_at, -pk`, and three of these
#: functions also set `last_synced_at` from it, so defaulting an ingested bundle to now would
#: make a six-week-old configuration outrank a live collection taken yesterday - silently, and
#: across the whole estate.
#:
#: `persist_appliance_dynamic_content_snapshot` deliberately does NOT take it: no EDL or FQDN
#: cache read is in the bundle, and that function's freshness semantics are its own (see its
#: docstring). Adding a parameter nothing passes would be a claim that ingest covers it.


def extract_result_payload(collected: PANOSCollectedResponse) -> Any:
    response_root = collected.response.get("response")
    if not isinstance(response_root, dict):
        raise ValueError("collected response does not include a response root")
    if "result" not in response_root:
        raise ValueError("collected response does not include a response.result subtree")
    return response_root["result"]


def persist_management_station_snapshot(
    management_station: ManagementStation,
    collected: PANOSCollectedResponse,
    *,
    collected_at: datetime | None = None,
) -> PANOSPersistedCollection:
    payload = extract_result_payload(collected)
    collected_at = collected_at or timezone.now()
    snapshot = Snapshot.objects.create(
        management_station=management_station,
        source_type=collected.source_type,
        payload=payload,
        metadata={},
        collected_at=collected_at,
    )
    return PANOSPersistedCollection(
        snapshot=snapshot,
        payload=payload,
    )
