"""A cross-check on the referrer walk: where else does an object's NAME appear?

THE CONTROL THIS EXISTS FOR IS A DELETE. PAN-AUTH-025, PAN-AAA-013 and the sequence control of
the same shape all recommend deleting an object nothing references, and "nothing references
this" is derived by `authentication.find_references`, which walks the whole merged payload
looking for a FIXED SET OF REFERRER KEYS. That set is the claim's only weak point: a referrer
path the key set does not know about makes the control report an in-use object as unused, and
the remediation printed beside it is deletion. PAN-AUTH-025's own catalog description says so
in terms, and the checklist item in OptivEdgeAssessments
(`docs/building-a-control.md`, "When the control walks a reference") names the cross-check that
found the last two gaps: *search the payload for the object NAMES and list every path whose
value is one. Run it whenever a referrer key set changes.*

So this module is that cross-check, run on every normalization pass instead of by hand.

WHAT IT IS FOR, IN JASON'S WORDS, 2026-12-09: *"The COV solution needs to be simple and perform
well. The point is that I get alerted if a profile name is used outside where we expect, then I
can update the normalization and derivation code accordingly, removing the COV finding before
the artifacts are finalized."* It is a DEVELOPMENT-TIME ALERT that should read zero by delivery,
not a permanent client disclosure - which is why it writes a `NormalizationIssue`, a record this
repository replaces per owner on every run: extend the referrer key set, renormalize that
appliance from its stored snapshot, and the row is gone.

IT DOES NOT GATE ANY CONTROL. Jason ruled on the same day that an object with a coverage row
STILL gets its unused verdict presented: the coverage row is a parallel signal, not a
suppression. Nothing here touches `referrer_paths`, `referrer_count` or any other column.

WHY IT MATCHES NAMES AND NOT PATHS. The key-based walk can only find shapes it already believes
in. A name search cannot miss a shape, because it is indexed on the thing that does not change:
the object is called what it is called wherever it is named.

THREE THINGS IT DELIBERATELY DOES NOT DO.

    no value->paths index   A merged payload holds tens of thousands of scalars - 52,124 nodes
                            on fw-core-tpa-a, measured 2026-12-09 - and indexing all of them to
                            answer a question about seventeen names is the wrong shape. The name
                            set is built FIRST, from the rows already written for the appliance,
                            and the walk records a path only where a value is in that set. One
                            pass, 0.013s on each of the lab's three appliances.

    no substring matching   `pan-fw-111` holds authentication profiles named `asdf` and
                            `auth_profile`. A substring match on either lights up most of the
                            payload; equality on `asdf` found six paths, and all six were real
                            occurrences of that exact string.

    no reader of its own    Every value here is read through `common.scalar_value` and
                            `common.iter_member_values`. THIS IS THE MOST IMPORTANT LINE IN THE
                            MODULE. A hand-rolled reader would inherit the exact blind spot this
                            check exists to catch. The instance it was written against:
                            `authentication._referenced_names` called `str(m)` on each member
                            of a member list, so a member pushed from a Panorama template -
                            `{"#text": "oep-prof-ldap", "@loc": "tpl-core"}` - was filed under
                            the dict's repr and the profile reported `referrer_count = 0` while
                            a sequence named it. Verified 2026-12-09 by running
                            `find_references` over both member shapes. A check that read
                            members the same way would have reported that payload CLEAN.

                            THAT ONE IS FIXED - P641a, 2026-12-10, across all fourteen readers
                            of the member shape - and the line still stands, for two reasons.
                            The argument was never about that defect: it is that a cross-check
                            sharing a reader with the thing it checks cannot find a reading
                            fault. And `tests.py::MemberReaderBoundaryTests` now fences the raw
                            `member` key out of every normalization module but `common.py`, so
                            a hand-rolled reader here fails the suite rather than quietly
                            reporting clean.
"""

from __future__ import annotations

import re
from typing import Any

from optivedge_integrations.integrations.models import (
    Appliance, AuthenticationProfile, AuthenticationSequence, NormalizationIssue, ServerProfile)
from optivedge_integrations.integrations.platforms.pan_os.normalization.common import (
    iter_member_values, scalar_value)
from optivedge_integrations.integrations.platforms.pan_os.normalization.device_configuration import (
    latest_merged_snapshot)


#: `NormalizationIssue.source` on every row this module writes, and NOTHING ELSE writes it.
#: It is the whole discriminator: the OEA control that reports these rows clauses on
#: `source eq "name coverage walk"` and so cannot pick up a malformed-payload issue, and this
#: module deletes its own previous rows by the same pair `(appliance, source)` rather than by
#: `kind`, which `server_profiles.py` already writes for a different reason.
#:
#: A SENTINEL IN `source` RATHER THAN IN `kind`, measured against the alternatives 2026-12-09.
#: `kind` is the client's word for the object and the OEA finding prose prints it, so it cannot
#: also be a marker; and three `kind` clauses would still match a future issue row written about
#: an authentication profile for some other reason. `node` holds a payload node path and is 64
#: characters, which a definition path does not fit in. `source` is documented as "which read it
#: came from", and the read here is the whole merged configuration walked for these names.
COVERAGE_SOURCE = "name coverage walk"

#: Paths stored on one row at most. A name that is also an ordinary configuration VALUE lights up
#: the payload: `all` is what an authentication profile's `allow-list/member` holds on nine of
#: the lab's profiles, so a profile named `all` would match every one of them and several
#: thousand other leaves besides. The row still reports - the count is the honest total and the
#: reason says the list was cut - because an object whose name collides with a vendor keyword is
#: exactly the object a reader needs told about. What is bounded is the JSON this writes, not the
#: measurement.
MAX_STORED_PATHS = 100

#: Full paths whose value is free text an administrator typed rather than a reference to a named
#: object, so a name appearing there is a COINCIDENCE and extending the referrer key set can
#: never clear it. This is the narrow suppression mechanism Jason asked for on 2026-12-09, in
#: code and documented, rather than per-engagement curation - and it is deliberately a list of
#: PATH patterns and not of names, so suppressing one does not blind the check to the same name
#: appearing somewhere that matters.
#:
#: BOTH ENTRIES ARE MEASURED AND NEITHER IS A GUESS. The first lab run, 2026-12-09, produced one
#: firing object across the three appliances: the authentication profile `asdf` on `pan-fw-111`,
#: with six paths - four LDAP `bind-dn` leaves and two SAML `entity-id` leaves - whose stored
#: text is literally `asdf`. An LDAP bind distinguished name and a SAML entity ID are identity
#: strings belonging to somebody else's directory; neither can name a firewall object, in any
#: PAN-OS version, so there is no key set that would account for them.
#:
#: ADDING TO THIS LIST IS NOT THE DEFAULT ANSWER. A path that looks like noise and COULD hold a
#: reference belongs in the referrer key set instead - that is the fix the alert exists to
#: prompt. An entry here is a claim that the leaf cannot refer to anything, and it has to be
#: argued for the leaf rather than for the engagement.
SUPPRESSED_PATH_PATTERNS = (
    re.compile(r"/server-profile/[^/\[\]]+/entry\[[^\]]*\]/bind-dn$"),
    re.compile(r"/server-profile/[^/\[\]]+/entry\[[^\]]*\]/entity-id$"),
)

#: (model, the payload container key its definitions sit under, the client's word for it). The
#: third element reaches a customer-facing finding through `NormalizationIssue.kind`, so it is
#: the vocabulary `finding_registry` calls the `common_name` and not the model name: the
#: registry already settled that a `ServerProfile` is an "AAA server profile" to a reader.
COVERED_KINDS = (
    (AuthenticationProfile, "authentication-profile", "authentication profile"),
    (AuthenticationSequence, "authentication-sequence", "authentication sequence"),
    (ServerProfile, "server-profile", "AAA server profile"),
)


def _is_list_node(value: Any) -> bool:
    """Whether `iter_member_values` is the right reader for this node.

    Checked BEFORE the scalar test, because a member list is a dict and so is a scalar carrying
    provenance, and the two are told apart by which keys they hold rather than by their type.
    """
    return isinstance(value, dict) and ("member" in value or "entry" in value)


def _is_scalar(value: Any) -> bool:
    """Whether `scalar_value` is the right reader for this node.

    A plain string is one. So is `{"#text": "x", "@loc": "tpl"}`, which is what a leaf pushed
    from a template looks like and is the shape whose mishandling elsewhere is the reason this
    module exists. `None` is one too - `scalar_value` answers `("", ABSENT, None)` for it, and
    an empty string is never in the name set.
    """
    if value is None or not isinstance(value, (dict, list)):
        return True
    return isinstance(value, dict) and "#text" in value


def _record(found: dict[str, set[str]], names: set[str], text: Any, path: str) -> None:
    if (stripped := str(text).strip()) in names:
        found.setdefault(stripped, set()).add(path)


def name_paths(node: Any, names: set[str], path: str = "",
               found: dict[str, set[str]] | None = None) -> dict[str, set[str]]:
    """{name: every path in `node` whose value is that name} - the single payload walk.

    THE PATHS ARE SPELLED THE WAY `find_references` SPELLS THEM, because the whole point is to
    subtract one set from the other. That function names a node from its OWN `@name` rather than
    from its parent's - `f"{path}[{name}]"` - and reports a member list at the list's path with
    `/member` appended rather than once per member. Both are reproduced here. A second spelling
    would make every path look unaccounted and the check would fire on everything.

    AN ENTRY'S `@name` IS RECORDED TOO, and the caller subtracts the object's own definition. The
    reason is a shape the value-only reading cannot see: PAN-OS spells some references as the
    NAME OF AN ENTRY in an entry-keyed list, and a check that only looked at values would be
    blind to exactly the kind of structure it exists to find. The cost is that a name shared
    across kinds - a zone and an authentication profile both called `trust` - shows the other
    object's definition as unaccounted, which is a real collision and is reported as one.
    """
    if found is None:
        found = {}
    if isinstance(node, list):
        for item in node:
            # A SCALAR ITEM IS READ HERE AND NOWHERE ELSE. `xmltodict` turns a leaf that appears
            # TWICE under one parent into a bare list of strings - `{"authentication-profile":
            # ["a", "b"]}` - and `scalar_value` of a list returns the list's REPR, which is the
            # same shape of blind spot `_referenced_names` has for a template-pushed member. This
            # walk must not inherit it. The path is the parent key's, because that is the leaf
            # that repeated; `find_references` reports a repeated leaf at its key too, so the two
            # still subtract.
            if not isinstance(item, (dict, list)):
                text, _raw_key, _raw_value = scalar_value(item)
                _record(found, names, text, path)
                continue
            name_paths(item, names, path, found)
        return found
    if not isinstance(node, dict):
        return found

    entry_name = str(node.get("@name") or "")
    here = f"{path}[{entry_name}]" if entry_name else path
    _record(found, names, entry_name, here)

    for key, value in node.items():
        # `@`-prefixed keys are attributes and `#text` is this node's own text, already read by
        # whoever read this node as a scalar. Descending into either doubles every path.
        if key.startswith("@") or key == "#text":
            continue
        child = f"{here}/{key}"
        if _is_list_node(value):
            # `member` wins when both are present: `iter_member_values` checks `entry` first, so
            # the suffix has to be derived the same way round or the path would name the wrong
            # leaf. Measured on the lab 2026-12-09: no node holds both.
            leaf = "entry" if "entry" in value else "member"
            for text, _prov in iter_member_values(value):
                _record(found, names, text, f"{child}/{leaf}")
            # AND recurse: a member list's siblings are ordinary children, and an entry-keyed
            # list's entries hold whole objects.
            name_paths(value, names, child, found)
            continue
        if _is_scalar(value):
            text, _raw_key, _raw_value = scalar_value(value)
            _record(found, names, text, child)
            continue
        name_paths(value, names, child, found)
    return found


def definition_pattern(container: str, name: str) -> re.Pattern[str]:
    """The path(s) the object's OWN definition occupies, which are not references to it.

    Built as a pattern rather than as a literal because the real paths were measured rather than
    guessed, and two of the three shapes are not what a first attempt writes. On the lab,
    2026-12-09:

        /shared/authentication-profile/entry[oep-aaa6-p01]
        /devices/entry[localhost.localdomain]/vsys/entry[vsys1]/authentication-profile/entry[X]
        /shared/server-profile/ldap/entry[aegis_ldap_svr_prof]

    So the vsys prefix is NOT `/vsys/entry[...]` - it hangs off the device entry - and a server
    profile nests a KIND segment between the container and the entry. A literal built from the
    row's scope and vsys name got all of the first two wrong and every server profile wrong, and
    the symptom was 44 of pan-fw-111's 61 objects firing on their own definitions.

    The trailing `[name]` is OPTIONAL because the definition is reached two ways: from the
    entry's own `@name`, which gives the bracketed form, and from `iter_member_values` reading
    the container as an entry-keyed list, which gives the bare `/entry`. Both are the definition.
    """
    entry = re.escape(f"[{name}]")
    if container == "server-profile":
        return re.compile(rf"/server-profile/[^/\[\]]+/entry(?:{entry})?$")
    return re.compile(rf"/{re.escape(container)}/entry(?:{entry})?$")


def unaccounted_for(row, container: str, found: dict[str, set[str]]) -> list[str]:
    """Every path holding this row's name that nothing accounts for, sorted.

    Three subtractions, and each one is a different kind of "accounted for":

        the referrer paths      what `reference_counts` already attributed to this object. The
                                row carries them; they are the control's own evidence.
        its own definition      being named at the place you are defined is not a reference.
        the suppressed set      a leaf that cannot refer to anything. See
                                `SUPPRESSED_PATH_PATTERNS` for why that list is short.
    """
    accounted = set(row.referrer_paths or [])
    definition = definition_pattern(container, row.name)
    return sorted(
        path for path in found.get(row.name, ())
        if path not in accounted
        and not definition.search(path)
        and not any(pattern.search(path) for pattern in SUPPRESSED_PATH_PATTERNS))


def _reason(kind: str, row, paths: list[str]) -> str:
    """The prose the OEA finding prints. It has to say WHERE to look, or it is not actionable."""
    shown = paths[:MAX_STORED_PATHS]
    where = f"{row.scope} scope" + (f", vsys {row.vsys_name}" if row.vsys_name else "")
    tail = ("" if len(paths) <= MAX_STORED_PATHS
            else f" The first {MAX_STORED_PATHS} are listed; {len(paths)} were found.")
    return (
        f"The name {row.name!r} ({kind}, {where}) appears in the merged configuration at "
        f"{len(paths)} path(s) that the reference walk does not account for, so this object's "
        f"referrer count of {row.referrer_count} rests on a key set that does not cover them. "
        f"Either a referrer key is missing from "
        f"`pan_os/normalization/authentication.py::REFERRER_KEYS` and the three hygiene controls "
        f"that recommend deleting an unreferenced object are under-counting, or the name "
        f"collides with an unrelated value and the path belongs in "
        f"`name_coverage.SUPPRESSED_PATH_PATTERNS` with the argument for it. "
        f"Unaccounted paths: {'; '.join(shown)}.{tail}")


def normalize_name_coverage(appliance: Appliance) -> dict[str, int]:
    """One payload walk for this appliance, and an issue row per object it cannot account for.

    RUNS LAST of the authentication normalizers and the ordering is required, not cosmetic: the
    name set comes from the rows the other three have already written, so running this first
    would walk the payload for an empty set and report a clean appliance. Declared in
    `flows.APPLIANCE_OBJECT_NORMALIZERS`.

    `is_missing` ROWS ARE EXCLUDED. Those are objects the device no longer defines, kept by sync
    tracking; the payload holds no definition to subtract and the referrer walk attributes
    nothing to them, so every appearance of the name would read as unaccounted. That is an answer
    about our retention policy rather than about the referrer key set.
    """
    snapshot = latest_merged_snapshot(appliance)
    # The rows are deleted whether or not a snapshot exists, because a stale row outliving the
    # snapshot it was computed from is the one failure a replaced-per-run record must not have.
    NormalizationIssue.objects.filter(appliance=appliance, source=COVERAGE_SOURCE).delete()
    if snapshot is None:
        return {"name_coverage_issues": 0}

    rows_by_kind = [
        (model, container, kind,
         list(model.objects.filter(appliance=appliance, is_missing=False)))
        for model, container, kind in COVERED_KINDS
    ]
    names = {row.name for _m, _c, _k, rows in rows_by_kind for row in rows if row.name}
    if not names:
        return {"name_coverage_issues": 0}

    payload = snapshot.payload if isinstance(snapshot.payload, dict) else {}
    found = name_paths(payload.get("config"), names)

    issues = []
    for _model, container, kind, rows in rows_by_kind:
        for row in rows:
            paths = unaccounted_for(row, container, found)
            if not paths:
                continue
            issues.append(NormalizationIssue(
                management_station=appliance.management_station,
                appliance=appliance,
                kind=kind,
                name=row.name,
                # WARNING and not ERROR. `diagnostics.health.has_normalization_errors` filters on
                # ERROR for the shell indicator, and a gap in OUR key set is not a reason to
                # light "this estate's data cannot be trusted" on every page of the app.
                severity=NormalizationIssue.Severity.WARNING,
                # KEPT, and this is the one field whose reading had to be argued. The object
                # normalized perfectly - it exists downstream, with every column populated. What
                # is incomplete is our accounting for who references it. `SKIPPED` would tell the
                # OEA finding prose to say "does not exist downstream, so no control has looked
                # at it", which would be false about this row in both halves.
                disposition=NormalizationIssue.Disposition.KEPT,
                reason=_reason(kind, row, paths),
                node=f"{container}/entry"[:64],
                source=COVERAGE_SOURCE,
                raw_entry={
                    "unaccounted_paths": paths[:MAX_STORED_PATHS],
                    "unaccounted_path_count": len(paths),
                    "accounted_paths": sorted(row.referrer_paths or []),
                    "referrer_count": row.referrer_count,
                    "scope": row.scope,
                    "vsys_name": row.vsys_name,
                },
            ))
    NormalizationIssue.objects.bulk_create(issues)
    return {"name_coverage_issues": len(issues)}
