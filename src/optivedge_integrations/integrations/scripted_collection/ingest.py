"""Read a scripted-collection bundle back into the same snapshots the live path writes.

THE BUNDLE IS A SECOND SOURCE FOR AN EXISTING PIPELINE, not a second pipeline. A collector is
`Callable[[PANSession], PANOSCollectedResponse]` and persistence consumes that dataclass, so this
module's whole job is to build `PANOSCollectedResponse` objects out of files. Nothing here
persists, normalizes or decides topology - `flows.ingest_collection_bundle` does that, through the
same `persist_*` and `normalize_*` functions a live collection uses.

SEPARATORS ARE WINDOWS ON BOTH SIDES, WHICH THE ZIP SPEC SAYS THEY MUST NOT BE. `Join-Path`
builds `stations\\host\\station\\x.xml` into the manifest, and - MEASURED 2026-12-18 against a real
bundle from a real Panorama - `[System.IO.Compression.ZipFile]::CreateFromDirectory` on .NET
Framework writes those BACKSLASHES INTO THE ENTRY NAMES TOO. APPENDIX 4.4.17.1 of the zip
specification requires forward slashes; .NET Framework does not comply, and .NET Core fixed it
later. So neither separator can be assumed: every member is indexed by a normalized name and
looked up through that index, never by string equality against `namelist()`.

THE MANIFEST IS THE CONTRACT. Only items whose status is `ok` are read. The distinction matters
more than it looks: a `failed` item's file is DELETED by the script, but an `error` item's file
STAYS ON DISK holding a PAN-OS error envelope. Walking the tree instead of the manifest would
persist `<response status="error">` as though it were configuration.

WHAT THIS CANNOT ANSWER. The bundle carries 11 source types; a live configuration refresh writes
28. Eighteen are simply absent, and the controls resting on them report "not collected" - which is
their designed behavior for an unread source, and is why `BUNDLE_SOURCE_TYPES` is published here:
the page shows an operator what a bundle cannot answer before the ingest runs, rather than leaving
it to be discovered in a finding.
"""

from __future__ import annotations

import dataclasses
import json
import os
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone as dt_timezone
from typing import Any

import xmltodict

from optivedge_integrations.integrations.platforms.pan_os.collectors.device_groups import (
    DG_HIERARCHY_SOURCE_TYPE,
    SHOW_DG_HIERARCHY_COMMAND,
)
from optivedge_integrations.integrations.platforms.pan_os.collectors.managed_devices import (
    MANAGED_DEVICES_SOURCE_TYPE,
    SHOW_MANAGED_DEVICES_COMMAND,
)
from optivedge_integrations.integrations.platforms.pan_os.collectors.merged_config import (
    SHOW_MERGED_CONFIG_COMMAND,
)
from optivedge_integrations.integrations.platforms.pan_os.collectors.predefined import (
    PREDEFINED_CERTIFICATE_XPATH,
    PREDEFINED_SECURITY_PROFILES_XPATH,
    PREDEFINED_SSL_TLS_SERVICE_PROFILE_XPATH,
    SHOW_PREDEFINED_IP_BLOCK_LISTS_COMMAND,
    SHOW_PREDEFINED_URL_LISTS_COMMAND,
)
from optivedge_integrations.integrations.platforms.pan_os.collectors.pushed_shared_policy import (
    SHOW_PUSHED_SHARED_POLICY_COMMAND,
    build_show_pushed_shared_policy_vsys_command,
)
from optivedge_integrations.integrations.platforms.pan_os.collectors.system import (
    SHOW_MASTERKEY_PROPERTIES_COMMAND,
)
from optivedge_integrations.integrations.platforms.pan_os.collectors.types import (
    PANOSCollectedResponse,
    PANOSConfigRequest,
    PANOSOperationRequest,
)
from optivedge_integrations.integrations.platforms.pan_os.session import _DEFAULT_FORCE_LIST
from optivedge_integrations.integrations.scripted_collection.envelope import (
    EnvelopeError,
    decrypt_to_path,
    looks_encrypted,
    peek_header,
)


class BundleError(Exception):
    """The archive is not a bundle this version can read. Carries text for the page."""


#: The schema versions this reader understands. The script stamps `schema_version` into the
#: manifest; refusing an unknown one is better than guessing at a layout that moved.
SUPPORTED_SCHEMA_VERSIONS = (1,)

#: Per-member and whole-archive ceilings. A merged config runs to tens of megabytes and a large
#: estate's bundle to several gigabytes, so these are generous - they exist to stop an archive
#: that claims to expand to a petabyte, not to second-guess a real estate.
MAX_MEMBER_BYTES = 512 * 1024 * 1024
MAX_TOTAL_BYTES = 8 * 1024 * 1024 * 1024
#: XML compresses 20-50x, so a ratio alone proves nothing. A thousandfold expansion on a member
#: that is already large is not a configuration file.
MAX_COMPRESSION_RATIO = 1000
RATIO_CHECK_FLOOR = 64 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class BundleCommand:
    """How one collected file becomes a request, so its snapshot carries the live provenance.

    `source_type` is deliberately NOT the file name. Two of them differ, and both are the kind of
    difference that is invisible until a normalizer reads nothing: the bundle writes
    `show_config_merged.xml` where the live source type is `show_merged_config`, and
    `show_devices_all.xml` where it is `show_managed_devices`. The command strings come from the
    collectors themselves rather than being retyped here.
    """

    source_type: str
    command_name: str
    #: An op command, or an xpath for a `type=config` read. Exactly one is set.
    command_xml: str | None = None
    xpath: str | None = None


#: File name (without `.xml`) to what it becomes. Asserted against the script and against the
#: collectors' own constants in the test suite, so a rename on either side fails loudly.
BUNDLE_COMMANDS: dict[str, BundleCommand] = {
    "show_devices_all": BundleCommand(
        MANAGED_DEVICES_SOURCE_TYPE, "show managed devices",
        command_xml=SHOW_MANAGED_DEVICES_COMMAND),
    "show_dg_hierarchy": BundleCommand(
        DG_HIERARCHY_SOURCE_TYPE, "show dg-hierarchy",
        command_xml=SHOW_DG_HIERARCHY_COMMAND),
    "show_config_merged": BundleCommand(
        "show_merged_config", "show config merged",
        command_xml=SHOW_MERGED_CONFIG_COMMAND),
    "show_masterkey_properties": BundleCommand(
        "show_masterkey_properties", "show system masterkey-properties",
        command_xml=SHOW_MASTERKEY_PROPERTIES_COMMAND),
    "show_pushed_shared_policy": BundleCommand(
        "show_pushed_shared_policy", "show config pushed-shared-policy",
        command_xml=SHOW_PUSHED_SHARED_POLICY_COMMAND),
    "show_predefined_ip_block_lists": BundleCommand(
        "show_predefined_ip_block_lists", "show predefined ip-block-list-v2",
        command_xml=SHOW_PREDEFINED_IP_BLOCK_LISTS_COMMAND),
    "show_predefined_url_lists": BundleCommand(
        "show_predefined_url_lists", "show predefined url-predefined",
        command_xml=SHOW_PREDEFINED_URL_LISTS_COMMAND),
    "config_predefined_ssl_tls_service_profiles": BundleCommand(
        "config_predefined_ssl_tls_service_profiles", "get predefined ssl-tls-service-profile",
        xpath=PREDEFINED_SSL_TLS_SERVICE_PROFILE_XPATH),
    "config_predefined_certificates": BundleCommand(
        "config_predefined_certificates", "get predefined certificate",
        xpath=PREDEFINED_CERTIFICATE_XPATH),
    "config_predefined_security_profiles": BundleCommand(
        "config_predefined_security_profiles", "get predefined profiles",
        xpath=PREDEFINED_SECURITY_PROFILES_XPATH),
    # The vsys command carries the vsys name, so its command_xml is built per item below.
    "show_pushed_shared_policy_vsys": BundleCommand(
        "show_pushed_shared_policy_vsys", "show config pushed-shared-policy vsys"),
}

#: Every source type a bundle can carry. Published so a page can name what is missing.
BUNDLE_SOURCE_TYPES = frozenset(c.source_type for c in BUNDLE_COMMANDS.values())

#: WHAT A BUNDLE CANNOT ANSWER, named rather than left to be discovered in a finding.
#:
#: A live configuration refresh writes 28 source types and a bundle carries 11, so these 18 are
#: absent from every bundle. Most degrade honestly - the normalizers that read them report "not
#: collected" rather than "nothing configured", which is their designed behavior for an unread
#: source - but an assessor looking at an ingested estate needs to know which questions were never
#: put to the device at all. Measured against the collectors 2026-12-17; the test suite asserts
#: every name here is a real source type and that none of them overlaps the bundle's own.
SOURCE_TYPES_A_BUNDLE_CANNOT_CARRY = (
    "config_deployment_update_schedule",
    "config_predefined_application",
    "config_predefined_gp_app_config",
    "config_predefined_log_forwarding_profiles",
    "config_pushed_vsys_profiles",
    "request_license_info",
    "show_cloud_appid_connection",
    "show_device_telemetry_settings",
    "show_dhcp_client_mgmt_interface_state",
    "show_high_availability_all",
    "show_iot_icd_version",
    "show_logging_status",
    "show_ntp",
    "show_panorama_status",
    "show_predefined_ssl_exclude_cert",
    "show_predefined_url_categories",
    "show_rule_hit_count_vsys",
    "show_system_info",
)

#: Where in the bundle a file sits decides WHICH ROW OWNS ITS SNAPSHOT, and the three scopes are
#: not interchangeable: a station snapshot hangs off ManagementStation, an appliance one off
#: Appliance, and a vsys one off EnforcementPoint.
SCOPE_STATION = "station"
SCOPE_APPLIANCE = "appliance"
SCOPE_VSYS = "vsys"


@dataclass(frozen=True, slots=True)
class BundleItem:
    """One collected file, located and dated."""

    path: str
    status: str
    collected_at: datetime
    scope: str
    station_folder: str
    serial: str = ""
    vsys_name: str = ""
    file_name: str = ""
    declared_bytes: int | None = None
    message: str = ""
    key: str = ""

    @property
    def command(self) -> BundleCommand | None:
        return BUNDLE_COMMANDS.get(self.file_name)


@dataclass(frozen=True, slots=True)
class BundleStation:
    hostname: str
    folder: str
    serials: tuple[str, ...]


@dataclass(slots=True)
class CollectionBundle:
    """A validated bundle, open for reading.

    Holds the archive open: `response_for` reads one member at a time, because a bundle is
    gigabytes and the whole point of streaming it to disk on the customer's machine was to avoid
    holding a merged config in memory.
    """

    archive: zipfile.ZipFile
    #: Normalized member name -> the name the archive ACTUALLY holds. Built once at open time,
    #: because the two differ on every bundle a real Windows machine produces.
    members: dict[str, str]
    root: str
    schema_version: int
    script_version: str
    collected_on: str
    started_at: str
    finished_at: str
    stations: tuple[BundleStation, ...]
    items: tuple[BundleItem, ...]
    #: Items the manifest records as not `ok`. Kept rather than dropped: a gap that is described
    #: is a different thing from a gap that is silent, and these become recorded events.
    skipped: tuple[BundleItem, ...] = field(default_factory=tuple)
    #: Items whose file name this version does not recognise. A newer script collecting something
    #: new must not make an older reader throw away the rest of the bundle.
    unrecognized: tuple[BundleItem, ...] = field(default_factory=tuple)
    #: Set when the upload was ENCRYPTED: the plaintext this reader decrypted it to, which is a
    #: customer's whole configuration in the clear and is deleted when the bundle closes.
    decrypted_path: str = ""
    #: The key the envelope named, for the page to show. Empty when the upload was plaintext.
    encrypted_to_key_id: str = ""

    def close(self) -> None:
        self.archive.close()
        if self.decrypted_path:
            try:
                os.unlink(self.decrypted_path)
            except OSError:  # pragma: no cover - already gone is the outcome wanted
                pass

    def __enter__(self) -> CollectionBundle:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def read_bytes(self, item: BundleItem) -> bytes:
        wanted = f"{self.root}{item.path}" if self.root else item.path
        member = self.members.get(wanted)
        if member is None:
            raise BundleError(
                f"the manifest lists {item.path} but the archive does not hold it")
        info = self.archive.getinfo(member)
        _check_member(info)
        data = self.archive.read(member)
        # THE SCRIPT'S SUCCESS TEST READS ONLY THE FIRST 512 BYTES, so a 40 MB merged config cut
        # short by a full disk or a dropped connection is recorded `ok` on the strength of its
        # header. The manifest's own byte count is the only thing that can catch it.
        if item.declared_bytes is not None and len(data) != item.declared_bytes:
            raise BundleError(
                f"{item.path} holds {len(data)} bytes where the manifest records "
                f"{item.declared_bytes} - the file is truncated or was modified")
        return data

    def response_for(self, item: BundleItem) -> PANOSCollectedResponse:
        """The file, parsed exactly as a live reply would have been.

        `force_list` is imported rather than retyped: parse `entry` or `member` without it and
        every normalizer that walks a list gets a dict for a single-entry node.
        """
        command = item.command
        if command is None:
            raise BundleError(f"no command is mapped for {item.file_name!r}")
        data = self.read_bytes(item)
        try:
            parsed = xmltodict.parse(data, force_list=_DEFAULT_FORCE_LIST)
        except Exception as exc:
            raise BundleError(f"{item.path} is not valid XML: {exc}") from exc
        if not isinstance(parsed, dict):
            raise BundleError(f"{item.path} did not parse to a response")

        target = item.serial or None
        if command.xpath is not None:
            request: PANOSOperationRequest | PANOSConfigRequest = PANOSConfigRequest(
                xpath=command.xpath, target=target,
                metadata={"command_name": command.command_name},
            )
            # AN XPATH THAT MATCHED NOTHING PARSES TO None, and the snapshot's payload is NOT
            # NULL. `collect_config_response` rewrites it to `{}` for exactly this reason -
            # measured on the PA-VM, which has no predefined ssl-tls-service-profile at all -
            # and three of the bundle's eight per-appliance commands are config reads. Without
            # this the first PA-VM in a bundle crashes the ingest.
            response_root = parsed.get("response")
            if isinstance(response_root, dict) and response_root.get("result", "missing") is None:
                response_root["result"] = {}
        else:
            command_xml = command.command_xml
            if item.scope == SCOPE_VSYS:
                command_xml = build_show_pushed_shared_policy_vsys_command(item.vsys_name)
            metadata = {"command_name": command.command_name}
            if item.vsys_name:
                metadata["vsys_name"] = item.vsys_name
            request = PANOSOperationRequest(
                command_xml=command_xml or "", target=target, metadata=metadata)
        return PANOSCollectedResponse(
            source_type=command.source_type, request=request, response=parsed)


def _check_member(info: zipfile.ZipInfo) -> None:
    """Refuse a member that is not a plain file inside the archive.

    A customer's archive is untrusted input even when the customer is not: an absolute path, a
    `..` segment or a symlink in a zip is how an extraction writes outside its directory. This
    reader never extracts to disk, but the same checks keep a crafted name from being used as a
    lookup key and keep a declared size from being believed.
    """
    name = info.filename
    if name.startswith("/") or name.startswith("\\") or ":" in name.split("/")[0][1:]:
        raise BundleError(f"the archive holds an absolute path: {name}")
    if any(part == ".." for part in name.replace("\\", "/").split("/")):
        raise BundleError(f"the archive holds a parent-directory path: {name}")
    # The high 16 bits of external_attr hold the Unix mode; 0xA000 is a symlink.
    if (info.external_attr >> 16) & 0xF000 == 0xA000:
        raise BundleError(f"the archive holds a symbolic link: {name}")
    if info.file_size > MAX_MEMBER_BYTES:
        raise BundleError(
            f"{name} expands to {info.file_size} bytes, over this reader's per-file ceiling")
    if (info.file_size > RATIO_CHECK_FLOOR and info.compress_size
            and info.file_size / info.compress_size > MAX_COMPRESSION_RATIO):
        raise BundleError(f"{name} expands {info.file_size // info.compress_size}x; refusing it")


def _parse_timestamp(value: Any) -> datetime:
    """The script writes `yyyy-MM-ddTHH:mm:ssZ`, always UTC.

    A timestamp that cannot be read is an error rather than a fallback to now: falling back is
    precisely the failure this field exists to prevent.
    """
    if not isinstance(value, str) or not value:
        raise BundleError(f"an item carries no collected_at: {value!r}")
    text = value.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise BundleError(f"an item's collected_at is unreadable: {value!r}") from exc
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=dt_timezone.utc)


def _locate(path: str) -> tuple[str, str, str, str, str]:
    """(scope, station folder, serial, vsys, file name) from a manifest path.

    THE PATH IS PARSED, NOT THE KEY. `Join-Path` builds the path from known literals -
    `stations/<folder>/station/<name>.xml`, `.../appliance/<serial>/<name>.xml` and
    `.../appliance/<serial>/vsys/<vsys>/<name>.xml` - while the item key mixes the UNSANITISED
    hostname with a varying number of pipe-separated parts, three per appliance and four per vsys.
    """
    parts = [p for p in path.split("/") if p]
    if len(parts) < 4 or parts[0] != "stations":
        raise BundleError(f"a manifest path is not in the bundle's layout: {path}")
    folder = parts[1]
    name = parts[-1]
    if not name.endswith(".xml"):
        raise BundleError(f"a manifest path does not name an XML file: {path}")
    stem = name[: -len(".xml")]
    if parts[2] == "station" and len(parts) == 4:
        return SCOPE_STATION, folder, "", "", stem
    if parts[2] == "appliance" and len(parts) == 5:
        return SCOPE_APPLIANCE, folder, parts[3], "", stem
    if parts[2] == "appliance" and len(parts) == 7 and parts[4] == "vsys":
        return SCOPE_VSYS, folder, parts[3], parts[5], stem
    raise BundleError(f"a manifest path is not in the bundle's layout: {path}")


def _member_index(archive: zipfile.ZipFile) -> dict[str, str]:
    """Normalized member name -> the name the archive actually holds.

    BUILT ONCE RATHER THAN NORMALIZING AT EVERY LOOKUP, and it has to exist at all because a real
    bundle's entry names carry backslashes (see this module's docstring). Where two entries
    normalize to the same name - which a hand-built archive could do - the FIRST is kept, so a
    later entry cannot displace the file the manifest meant.
    """
    index: dict[str, str] = {}
    for info in archive.infolist():
        if info.is_dir():
            continue
        normalized = info.filename.replace("\\", "/").lstrip("/")
        index.setdefault(normalized, info.filename)
    return index


def _manifest_root(
    archive: zipfile.ZipFile,
    members: dict[str, str],
) -> tuple[str, dict[str, Any]]:
    """The manifest, and the prefix every other member sits under.

    `CreateFromDirectory(..., includeBaseDirectory: $false)` writes members at the archive root,
    but a customer who re-zips the folder by hand produces one wrapping directory. Both are
    accepted; anything else is refused rather than guessed at.
    """
    candidates = [
        name for name in members
        if name == "manifest.json" or name.endswith("/manifest.json")
    ]
    if not candidates:
        raise BundleError(
            "this archive holds no manifest.json, so it is not a collection bundle")
    name = min(candidates, key=lambda n: n.count("/"))
    if name.count("/") > 1:
        raise BundleError(f"manifest.json is nested too deeply in the archive: {name}")
    root = name[: -len("manifest.json")]
    member = members[name]
    info = archive.getinfo(member)
    _check_member(info)
    try:
        manifest = json.loads(archive.read(member).decode("utf-8-sig"))
    except Exception as exc:
        raise BundleError(f"manifest.json is not readable JSON: {exc}") from exc
    if not isinstance(manifest, dict):
        raise BundleError("manifest.json does not hold an object")
    return root, manifest


def default_private_key_for(key_id: str) -> bytes:
    """The stored private half of the collection key an envelope names.

    Imported inside the function: this module is the file reader and is exercised with no
    database behind it, so the model is reached only on the path that actually needs it.
    """
    from optivedge_integrations.integrations.models import CollectionKey

    key = CollectionKey.objects.filter(key_id=key_id).first()
    if key is None:
        raise BundleError(
            f"this bundle is encrypted to collection key {key_id}, which this deployment does "
            f"not hold. It was produced by a script generated somewhere else, or the key was "
            f"deleted - and without it the archive cannot be opened by anyone.")
    return key.private_key_pem.encode("ascii")


def open_bundle(source: Any, *, private_key_for=None) -> CollectionBundle:
    """Validate an archive and return it open for reading. Raises `BundleError` with page text.

    AN ENCRYPTED UPLOAD IS DECRYPTED TO A SIBLING FILE FIRST. `zipfile` seeks, so the archive
    has to exist as a whole before it can be read; the plaintext is written beside the upload
    and deleted when the returned bundle closes. `private_key_for` is injectable so the reader
    can be tested without a database.
    """
    decrypted_path = ""
    key_id = ""
    if isinstance(source, (str, os.PathLike)) and looks_encrypted(os.fspath(source)):
        resolver = private_key_for or default_private_key_for
        try:
            key_id = peek_header(os.fspath(source)).key_id
            pem = resolver(key_id)
            decrypted_path = os.fspath(source) + ".plain"
            decrypt_to_path(os.fspath(source), decrypted_path, pem)
        except EnvelopeError as exc:
            raise BundleError(str(exc)) from exc
        source = decrypted_path

    try:
        archive = zipfile.ZipFile(source)
    except zipfile.BadZipFile as exc:
        if decrypted_path:
            try:
                os.unlink(decrypted_path)
            except OSError:  # pragma: no cover
                pass
            raise BundleError(
                "this bundle decrypted and passed its integrity check, but what came out is not "
                "a .zip archive. The collection script that produced it is not one this version "
                "of OptivEdge reads.") from exc
        raise BundleError("this file is not a readable .zip archive") from exc

    try:
        total = sum(i.file_size for i in archive.infolist())
        if total > MAX_TOTAL_BYTES:
            raise BundleError(
                f"the archive expands to {total} bytes, over this reader's ceiling")
        members = _member_index(archive)
        root, manifest = _manifest_root(archive, members)

        version = manifest.get("schema_version")
        if version not in SUPPORTED_SCHEMA_VERSIONS:
            raise BundleError(
                f"this bundle declares schema version {version!r}, which this version of "
                f"OptivEdge does not read (it reads {', '.join(map(str, SUPPORTED_SCHEMA_VERSIONS))})")

        stations: list[BundleStation] = []
        for entry in manifest.get("stations") or []:
            if not isinstance(entry, dict):
                continue
            hostname = (entry.get("hostname") or "").strip()
            folder = (entry.get("folder") or "").replace("\\", "/").strip("/")
            if folder.startswith("stations/"):
                folder = folder[len("stations/"):]
            if not hostname or not folder:
                raise BundleError("a station record in the manifest names no hostname or folder")
            serials = tuple(str(s).strip() for s in (entry.get("serials") or []) if str(s).strip())
            stations.append(BundleStation(hostname=hostname, folder=folder, serials=serials))
        if not stations:
            raise BundleError("the manifest names no management station")

        ok: list[BundleItem] = []
        skipped: list[BundleItem] = []
        unrecognized: list[BundleItem] = []
        for record in manifest.get("items") or []:
            if not isinstance(record, dict):
                continue
            # MANIFEST PATHS ARE WINDOWS-SEPARATED AND ZIP ENTRIES ARE NOT. `Join-Path` builds
            # `stations\host\station\x.xml`; `CreateFromDirectory` writes forward slashes. Without
            # this line the manifest resolves nothing at all, on every bundle.
            path = str(record.get("path") or "").replace("\\", "/").lstrip("/")
            status = str(record.get("status") or "").strip().lower()
            if not path:
                continue
            declared = record.get("bytes")
            common = {
                "path": path,
                "status": status,
                "declared_bytes": int(declared) if isinstance(declared, int) else None,
                "message": str(record.get("message") or ""),
                "key": str(record.get("key") or ""),
            }
            if status != "ok":
                # A failed item's FILE IS GONE - the script deletes it - and an error item's file
                # is a PAN-OS error envelope. Neither is readable configuration, so neither is
                # located; it is recorded and reported.
                skipped.append(BundleItem(
                    collected_at=_parse_timestamp(record.get("collected_at")),
                    scope="", station_folder="", **common))
                continue
            scope, folder, serial, vsys, stem = _locate(path)
            item = BundleItem(
                collected_at=_parse_timestamp(record.get("collected_at")),
                scope=scope, station_folder=folder, serial=serial, vsys_name=vsys,
                file_name=stem, **common)
            (ok if item.command is not None else unrecognized).append(item)

        # AN ITEM IN A FOLDER NO STATION NAMES WOULD OTHERWISE VANISH WITHOUT A WORD. The ingest
        # walks `stations` and filters items by folder, so such a file is never read and never
        # reported, while the preview counts it - the page promises N files and fewer land.
        #
        # It is reachable, not theoretical: `state.json` persists per output folder across runs,
        # so an operator who collects station A, then edits the scope file down to station B and
        # resumes into the same folder, ships a manifest whose items still hold A's files while
        # `stations` names only B.
        known = {s.folder for s in stations}
        orphans = [i for i in ok if i.station_folder not in known]
        if orphans:
            ok = [i for i in ok if i.station_folder in known]
            skipped.extend(
                dataclasses.replace(
                    i, status="orphaned",
                    message=(f"collected under {i.station_folder!r}, which the manifest does not "
                             f"name as a management station"))
                for i in orphans)

        if not ok:
            raise BundleError(
                "the manifest records no successfully collected file, so there is nothing to "
                "ingest")

        return CollectionBundle(
            archive=archive,
            members=members,
            root=root,
            schema_version=int(version),
            script_version=str(manifest.get("script_version") or ""),
            collected_on=str(manifest.get("collected_on") or ""),
            started_at=str(manifest.get("started_at") or ""),
            finished_at=str(manifest.get("finished_at") or ""),
            stations=tuple(stations),
            items=tuple(ok),
            skipped=tuple(skipped),
            unrecognized=tuple(unrecognized),
            decrypted_path=decrypted_path,
            encrypted_to_key_id=key_id,
        )
    except Exception:
        archive.close()
        if decrypted_path:
            # A REFUSED BUNDLE MUST NOT LEAVE ITS PLAINTEXT BEHIND. The caller never receives a
            # CollectionBundle on this path, so nothing else can close it.
            try:
                os.unlink(decrypted_path)
            except OSError:  # pragma: no cover
                pass
        raise


__all__ = [
    "BUNDLE_COMMANDS",
    "BUNDLE_SOURCE_TYPES",
    "BundleCommand",
    "BundleError",
    "BundleItem",
    "BundleStation",
    "CollectionBundle",
    "SCOPE_APPLIANCE",
    "SCOPE_STATION",
    "SCOPE_VSYS",
    "SOURCE_TYPES_A_BUNDLE_CANNOT_CARRY",
    "SUPPORTED_SCHEMA_VERSIONS",
    "default_private_key_for",
    "open_bundle",
]
