"""PAN-OS anti-spyware and vulnerability profiles, and security profile groups.

Follows normalization/addresses.py deliberately: the same four sources (merged vsys, merged
shared, and the two pushed reads merged and classified by @loc), the same owner split (vsys
and vendor scope on the enforcement point, shared scope on the appliance group), and the same
per-entry failure handling. What is specific to profiles:

- PREDEFINED `default` and `strict` come from /config/predefined/profiles, which `show config
  merged` does not carry - a separate snapshot per appliance, synthesized per point like the
  other vendor objects. A missing snapshot is reported, not assumed empty.
- Every definition gets a VERDICT per severity and a REFERRER list. The verdict rule is on the
  model; the referrer walk is below.

THE REFERRER WALK does not scan by path. It walks every payload for a `spyware` or
`vulnerability` key holding a MEMBER LIST - which is what a rule's `profile-setting/profiles`
and a profile group both carry - and skips the same keys holding `entry`, which are the
definitions. The checklist item on "unused" controls is why: an enumerated path list is only as
good as its hiding places, and two referrer walks have already missed member-list references.
A reference resolves within its own scope first - vsys, then shared, then predefined - which is
PolicyObjectScope.ORDER. For profiles that order is ASSUMED, as it is for policy objects: what a
custom profile named `default` would do has not been measured.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from django.contrib.contenttypes.models import ContentType
from django.db import transaction
from django.db.models import Q

from optivedge_integrations.integrations.models import (
    ApplianceGroup,
    EnforcementPoint,
    FieldProvenance,
    DataFilteringPosture,
    PolicyObjectNamespace,
    PolicyObjectScope,
    SecurityProfile,
    SecurityProfileApplicationOverride,
    SecurityProfileDecoder,
    SecurityProfileDnsSignatureSource,
    SecurityProfileGroup,
    SecurityProfileMlModel,
    SecurityProfileInlineDetector,
    SecurityProfileWildfireRule,
    SecurityProfileCategoryVerdict,
    SecurityProfileSeverityVerdict,
    SecurityProfileThreatException,
    SecurityRuleProfileVerdict,
    SecurityRule,
    Snapshot,
    precedence_for,
    scope_for,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.addresses import (
    is_shared_scope,
    replace_normalization_issues,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.common import (
    ABSENT,
    classify_prov_type,
    provenance_raw_key,
    provenance_value,
    ensure_list,
    entry_provenance,
    member_values,
    merged_shared,
    merged_vsys_entry,
    merge_pushed_entries,
    pushed_entry_scope,
    pushed_shared,
    pushed_vsys_panorama,
    pushed_vsys_profiles,
    SHARED_LOC,
    scalar_value, parse_text_field, parse_yes_no_field, Implicit, was_absent,
    DESCRIPTION_ABSENT)
# THE SAME FUNCTION THIS DOMAIN NEEDS, ALREADY WRITTEN AND ALREADY MEASURED, under a private
# name in another domain's module: weakest-by-an-explicit-order, None where nothing was
# collected, and an unranked member returned AS THE DEVICE GAVE IT rather than silently dropped.
# Imported rather than copied - six flatteners taught this repo what a redundant private helper
# costs. It belongs in `common.py` and this is its second caller; promoting it would be a
# refactor of code this domain did not add, so the move is recorded in
# reference/consumer-repo-notes.md instead.
from optivedge_integrations.integrations.platforms.pan_os.normalization.ike import (
    _weakest as weakest_member,
)
# THE DECRYPTION RULEBASE WALK, ALREADY WRITTEN AND ALREADY MEASURED by the `decryption-policy`
# domain, which owns those models. Imported rather than re-walked: `local_decryption_rules` goes
# through the security rulebase normalizer's own accessor for the same parent node, and
# `pushed_decryption_rules` raises on a shape nobody has seen rather than returning nothing. A
# private copy here would be a fourth reading of one node and free to drift from the three.
#
# THIS IS NOT A ROW DEPENDENCY. Nothing here reads `DecryptionPolicyRule`, so the two
# normalizers need no ordering between them: the referrer facts come out of the same payload the
# profiles came out of, which is what makes them impossible to get out of step.
from optivedge_integrations.integrations.platforms.pan_os.normalization.decryption import (
    local_decryption_rules,
    pushed_decryption_rules,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.security_rules import (
    effective_in_scope_order,
)
# THE URL-FILTERING KIND'S OWN READERS AND VERDICTS, and the custom-URL-category collection
# beside it. A separate module because the kind adds forty-five columns and a second model, and
# because every read both subjects need is already issued here - the profiles arrive as a
# SIBLING COLLECTION of profiles/spyware in the same payload, and the custom categories as a
# sibling of the profiles themselves. See that module's docstring for the three measured
# payload shapes its readers exist to survive.
from optivedge_integrations.integrations.platforms.pan_os.normalization.url_filtering import (
    CATEGORY_COLLECTION,
    CategoryReference,
    NormalizedCustomUrlCategory,
    UrlFilteringContext,
    attribute_category_references,
    latest_url_category_catalogue_snapshot,
    normalize_custom_url_category,
    profile_category_references,
    replace_custom_url_categories,
    rule_category_references,
    url_category_catalogue,
    url_filtering_profile_values,
    url_filtering_verdicts,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.services_settings import (
    write_node_row,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.snapshots import (
    choose_local_appliance,
    is_panorama_managed,
    latest_merged_snapshot,
    latest_pushed_shared_snapshot,
    latest_pushed_vsys_profiles_snapshot,
    latest_pushed_vsys_snapshot,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.types import (
    PolicyObjectIssue,
)
from optivedge_integrations.integrations.platforms.pan_os.normalization.zone_dos_protection import (
    dos_profile_references,
    dos_protection_profile_values,
)
# THE HIP KIND'S OWN REFERRER SURFACE, imported for exactly the reason the DoS one above is: a
# rule names a HIP profile at `source-hip`/`destination-hip` and the shipped walk reads neither.
from optivedge_integrations.integrations.platforms.pan_os.normalization.globalprotect import (
    hip_profile_references,
)

#: Every profile kind normalized into rows. Antivirus is here for PAN-AVW-006 and so a rule's
#: `virus` profile resolves to an object; it writes no severity verdicts - see below.
PROFILE_KINDS = (SecurityProfile.KIND_SPYWARE, SecurityProfile.KIND_VULNERABILITY,
                SecurityProfile.KIND_VIRUS, SecurityProfile.KIND_WILDFIRE_ANALYSIS,
                SecurityProfile.KIND_FILE_BLOCKING, SecurityProfile.KIND_DATA_FILTERING,
                SecurityProfile.KIND_DECRYPTION, SecurityProfile.KIND_URL_FILTERING,
                SecurityProfile.KIND_DOS_PROTECTION,
                SecurityProfile.KIND_HIP_PROFILE)

#: THE DOS KIND IS IN `PROFILE_KINDS` AND THAT COLLECTS ITS DEFINITIONS AND NOT ITS
#: REFERRERS, which is worth stating because the silence would be invisible.
#: `collect_profile_and_group_references` matches a payload key whose NAME is a profile kind
#: carrying a member list - `{"spyware": {"member": [...]}}` - and a DoS rule names its
#: profile at `protection/aggregate/profile`, a text leaf under a key called `profile`. No
#: node anywhere in the payload is a `dos-protection` member list, so that walk finds nothing
#: to refer to a DoS profile and `reference_reach` would read `unreferenced` on every one of
#: them in every estate with nothing erroring. `dos_profile_references` is the second surface
#: and is collected beside the first below.

#: The file types PAN-FIL-001 asserts a profile must stop, SPELLED AS THE DEVICE SPELLS THEM.
#: Nine come from the control's own command and `PE` is the tenth. The case matters and is
#: measured: the lower-case spellings are REFUSED at the write with code=12, "file-type 'pe' is
#: not an allowed keyword", so a verdict computed against the asserted spelling matches no
#: stored row anywhere.
FLOOR_FILE_TYPES = frozenset({
    "PE", "bat", "chm", "dll", "hlp", "hta", "pif", "scr", "torrent", "vbe"})

#: The nested-encoding member, spelled as /config/predefined/tdb/file-type spells it. Measured
#: 2026-10-26: `multi-level-encoding` is refused at the write and this spelling is accepted; the
#: member carries @id=116, category Archives, and the vendor's `strict file blocking` blocks it.
NESTED_ENCODING_FILE_TYPE = "Multi-Level-Encoding"

#: File types the firewall cannot look inside - password-protected archives and protected office
#: documents. Enumerated on the leaf itself and confirmed present on all three lab builds.
UNOPENABLE_FILE_TYPES = frozenset({
    "encrypted-7z", "encrypted-doc", "encrypted-docx", "encrypted-office2007", "encrypted-pdf",
    "encrypted-ppt", "encrypted-pptx", "encrypted-rar", "encrypted-xls", "encrypted-xlsx",
    "encrypted-zip", "aip-encrypted-docx", "aip-encrypted-pptx", "aip-encrypted-xlsx"})

#: The only transfer direction that covers both ways. The leaf's whole value set is
#: upload|download|both; `inbound` and `outbound` are refused at the write, so a floor of "at
#: minimum inbound from untrusted zones" has exactly one satisfying value.
FILE_TRANSFER_BOTH = "both"

#: The file-blocking action that stops a transfer.
FILE_BLOCK_ACTION = "block"

#: The file-blocking action that stops a transfer only if a user declines a prompt. The vendor
#: permits it on `web-browsing` alone.
FILE_CONTINUE_ACTION = "continue"

#: The one application the vendor's precondition allows beside a `continue` action.
WEB_BROWSING_APPLICATION = "web-browsing"

#: Weakest LAST. A rule naming a floor file type is read for the action it HOLDS, and where two
#: rules name the same type the WEAKEST of their actions is stored - weakest rather than first
#: because rule ORDER is not stored and nothing has measured whether PAN-OS evaluates a
#: profile's rules first-match-wins. The error that leaves is in the conservative direction.
FILE_BLOCK_ACTION_STRENGTH = (FILE_BLOCK_ACTION, FILE_CONTINUE_ACTION, "alert")

#: What counts as blocking a threat. Jason, 2026-09-11: any blocking action passes - a deviation
#: from the corpus minimum, which names reset-both alone. `default` is NOT here: a signature's
#: default action is "typically either Alert or Reset Both" (Help p.272), so it cannot be relied
#: on to block, and the shipped `default` profile is exactly that case.
BLOCKING_ACTIONS = frozenset({"drop", "reset-client", "reset-server", "reset-both", "block-ip"})

#: Critical and high are what PAN-SPY-001 and PAN-VLN-001 assert; medium is the corpus
#: PREFERRED value, carried for the tab.
ASSESSED_SEVERITIES = ("critical", "high", "medium")

#: Every profile type a group can name. Read now so antivirus, URL filtering and the rest do not
#: need a second walk when their controls are built.
GROUP_MEMBER_TYPES = ("virus", "spyware", "vulnerability", "url-filtering", "file-blocking",
                      "wildfire-analysis", "data-filtering", "gtp", "sctp")

PREDEFINED_PROFILES_SOURCE_TYPE = "config_predefined_security_profiles"

ISSUE_KINDS = ("security profile", "security profile group", "security profile reference",
               "custom url category")

_DETAIL_MAX = 255


# --------------------------------------------------------------------------- the verdict


def rule_action(rule: dict[str, Any]) -> str:
    """The action a rule takes. `action` is a CHOICE element - `<action><reset-both/></action>`
    parses to {"reset-both": None} - and a pushed rule's carries @loc beside the choice."""
    node = rule.get("action")
    if isinstance(node, dict):
        choices = [k for k in node if not k.startswith("@") and k != "#text"]
        if len(choices) == 1:
            return choices[0]
        return str(node.get("#text") or "").strip() or ",".join(choices)
    if isinstance(node, str):
        return node.strip()
    return ""


def _members(node: Any) -> list[str]:
    return [value for value, _ in member_values(node)]


def _text(node: Any) -> str:
    return scalar_value(node)[0]


def _text_or_none(node: Any) -> str | None:
    """The text, or None where the key is absent. For a column stage 5 declared `stores: null`.

    `_text` cannot answer this: it reads an absent key and an empty element alike as `''`. On the
    keys this is used for the device REFUSES an empty element, so the absent case is the only one
    reachable and the two cannot be told apart from the store either way.
    """
    return _text(node) or None


def _is_any_text(value: str) -> bool:
    # An absent threat-name or category is read as any. Unmeasured: every rule the device and
    # the predefined profiles store carries both explicitly.
    return value in ("", "any")


def _is_any_members(values: list[str]) -> bool:
    return not values or "any" in values


def is_catch_all(kind: str, rule: dict[str, Any]) -> bool:
    """A rule matching every signature of the severities it names - no name, category, CVE or
    vendor narrowing. Only such a rule COVERS a severity; a narrow one can only open a hole."""
    if not (_is_any_text(_text(rule.get("threat-name"))) and _is_any_text(_text(rule.get("category")))):
        return False
    if kind == SecurityProfile.KIND_VULNERABILITY:
        return _is_any_members(_members(rule.get("cve"))) and _is_any_members(_members(rule.get("vendor-id")))
    return True


def profile_rules(entry: dict[str, Any]) -> list[dict[str, Any]]:
    rules = entry.get("rules")
    return [r for r in ensure_list(rules.get("entry") if isinstance(rules, dict) else None)
            if isinstance(r, dict)]


def _severity_sides(kind: str) -> tuple:
    """The host sides a severity has to be judged on separately, for this kind.

    Vulnerability rules match on host and anti-spyware rules do not, so one kind is judged twice
    and the other once. Extracted so the verdict and the weakest-action axis beside it cannot
    walk different sides - which would let a profile fail on the server side and be graded by
    the client side's action.
    """
    return ("client", "server") if kind == SecurityProfile.KIND_VULNERABILITY else (None,)


def _severity_matching(kind: str, rules: list[dict[str, Any]], severity: str,
                       side: str | None) -> list[dict[str, Any]]:
    """The rules that can match this severity on this host side.

    `any` at the severity member position is the device's own schema default, help-string `All
    severities`, so a rule naming it matches every band; the same reading for `host`, where an
    absent key and the literal `any` are one state.

    ONE READER FOR THE TWO CALLERS - `severity_verdict` and `severity_weakest_action`. They were
    one loop and a copy until 2026-10-30, and the copy is the shape this repo has paid for six
    times over in flatteners.
    """
    matching = []
    for rule in rules:
        severities = _members(rule.get("severity"))
        if severity not in severities and "any" not in severities:
            continue
        if side is not None and (_text(rule.get("host")) or "any") not in ("any", side):
            continue
        matching.append(rule)
    return matching


def severity_weakest_action(kind: str, rules: list[dict[str, Any]], severity: str) -> str:
    """The WEAKEST action any rule covering this band takes, on either host side, or "".

    PAN-VLN-001's grading axis as a VALUE, where `severity_verdict` beside it answers only
    whether. Same rule list, same sides, same `is_catch_all` reading of what COVERS a band - so
    the two cannot disagree about which rules were looked at.

    THE EMPTY STRING MEANS NO RULE COVERS THE BAND and is not an action value - stage 3 is
    explicit that this is a different failure from a weak action. A side with no catch-all rule
    contributes it, and it sorts weakest over any action, so one uncovered side decides.

    EVERY MATCHING RULE IS READ AND NOT ONLY THE CATCH-ALL ONE. A narrow rule can only open a
    hole - it is why `severity_verdict` fails the band when any matching rule is non-blocking -
    so the weakest action on offer is the weakest of all of them.
    """
    found: list[str] = []
    for side in _severity_sides(kind):
        matching = _severity_matching(kind, rules, severity, side)
        if not any(is_catch_all(kind, r) for r in matching):
            found.append("")
            continue
        found.extend(rule_action(r) for r in matching)
    return SecurityProfileSeverityVerdict.weakest_of(found)


def severity_verdict(kind: str, rules: list[dict[str, Any]], severity: str) -> tuple[bool, str]:
    """(blocked, detail) for one severity, ORDER-INDEPENDENT - see the model's docstring.

    Vulnerability rules also match on host, so a severity is judged separately for the client
    and the server side and must pass on both: a catch-all rule for `host client` leaves every
    server-side exploit of that severity unmatched.
    """
    sides = _severity_sides(kind)
    reasons: dict[Any, str | None] = {}
    actions: list[str] = []
    for side in sides:
        matching = _severity_matching(kind, rules, severity, side)
        if not any(is_catch_all(kind, r) for r in matching):
            reasons[side] = "no catch-all rule"
            continue
        weak = [r for r in matching if rule_action(r) not in BLOCKING_ACTIONS]
        if weak:
            reasons[side] = f"{rule_action(weak[0]) or 'no action'} by rule {weak[0].get('@name')}"
            continue
        reasons[side] = None
        for rule in matching:
            if is_catch_all(kind, rule) and rule_action(rule) not in actions:
                actions.append(rule_action(rule))

    failures = {side: reason for side, reason in reasons.items() if reason}
    if not failures:
        return True, ", ".join(actions)[:_DETAIL_MAX]
    if len(failures) == len(sides) and len(set(failures.values())) == 1:
        # Both sides fail for the same reason - usually one host-any rule - so say it once.
        return False, next(iter(failures.values()))[:_DETAIL_MAX]
    return False, "; ".join(f"{side} side: {reason}" if side else reason
                            for side, reason in failures.items())[:_DETAIL_MAX]


def _narrows_beyond_category(kind: str, rule: dict[str, Any]) -> bool:
    """Does this rule pick out particular signatures, rather than a whole category?

    `is_catch_all` cannot be reused: it requires `category any`, and a rule naming exactly the
    category being asked about is the BEST case here, not a disqualifying one.
    """
    if not _is_any_text(_text(rule.get("threat-name"))):
        return True
    if kind == SecurityProfile.KIND_VULNERABILITY:
        return not (_is_any_members(_members(rule.get("cve")))
                    and _is_any_members(_members(rule.get("vendor-id"))))
    return False


def _blocks_source(rule: dict[str, Any]) -> bool:
    """`block-ip` WITH a `track-by`. Anything else lets the next attempt through.

    `track-by` is required at commit, so a rule without one cannot be running - but it can sit
    in a candidate, and a profile read from one should not be credited with blocking.
    """
    if rule_action(rule) != "block-ip":
        return False
    node = rule.get("action")
    block = node.get("block-ip") if isinstance(node, dict) else None
    return bool(_text(block.get("track-by")) if isinstance(block, dict) else "")


def _block_ip_settings(rule: dict[str, Any]) -> tuple[str, int | None]:
    """(track_by, duration) off a `block-ip` rule. duration None means the config is SILENT."""
    node = rule.get("action")
    block = node.get("block-ip") if isinstance(node, dict) else None
    if not isinstance(block, dict):
        return "", None
    raw = _text(block.get("duration"))
    return _text(block.get("track-by")), (int(raw) if raw.isdigit() else None)


def category_verdict(
    kind: str, rules: list[dict[str, Any]], category: str,
) -> tuple[bool, str, str, int | None, str]:
    """(blocks_source, weakest_action, track_by, duration, detail) for one threat category.

    PAN-VLN-002. Order-independent and conservative in the same way `severity_verdict` is: the
    WEAKEST rule covering the category decides, because which rule a given signature hits is
    not knowable from the config alone.

    **A rule NAMING the category establishes coverage; a `category any` rule can only ADD
    coverage, never remove it.** That is a deliberate asymmetry, and the one place this differs
    from `severity_verdict`'s weakest-wins. Without it the two vulnerability controls are
    mutually unsatisfiable in practice: PAN-VLN-001 wants a catch-all rule blocking critical,
    high and medium, the vendor says that action should be `reset-both` (Help p.291), and any
    such rule also matches brute-force signatures - so weakest-wins let it defeat a dedicated
    `block-ip` rule and the only profile that could pass both controls was one using `block-ip`
    as its catch-all action for every severity. Measured against the lab 2026-10-11: a profile
    written exactly as the corpus's own remediation describes failed this control.

    **RULE ORDER IS NOT READ, and whether it matters here is NOT established.** PAN-OS
    evaluates a profile's rules top-down, so a `category any` reset-both rule sitting ABOVE a
    `brute-force` block-ip rule may well take precedence and leave the source unblocked. This
    reads the config as a set and credits the specific rule wherever it sits, because the
    alternative - reporting a profile whose rules express the right intent - is a false
    positive on a correct configuration, and because settling it needs brute-force traffic
    against both orderings rather than another read. See in-flight.json.

    A rule covers the category when it does not narrow to particular signatures by name, CVE or
    vendor id. Coverage is then required across ASSESSED_SEVERITIES and both host sides - the
    same two dimensions the severity verdict walks, reused rather than re-decided, so a rule
    blocking only critical brute-force does not read as blocking brute-force.
    """
    sides = ("client", "server") if kind == SecurityProfile.KIND_VULNERABILITY else (None,)
    weakest, track_by, duration = "", "", None
    failure = ""
    for side in sides:
        for severity in ASSESSED_SEVERITIES:
            named, broad = [], []
            for rule in rules:
                severities = _members(rule.get("severity"))
                if severity not in severities and not _is_any_members(severities):
                    continue
                if side is not None and (_text(rule.get("host")) or "any") not in ("any", side):
                    continue
                rule_category = _text(rule.get("category"))
                if rule_category not in ("", "any", category):
                    continue
                if _narrows_beyond_category(kind, rule):
                    continue
                (named if rule_category == category else broad).append(rule)

            # A broad rule counts only when it blocks the source - it can ADD coverage and
            # never take it away. See the asymmetry in the docstring.
            covering = named or [r for r in broad if _blocks_source(r)]
            if not covering:
                weak = [r for r in broad if not _blocks_source(r)]
                if weak:
                    action = rule_action(weak[0]) or "no action"
                    weakest = weakest or action
                    failure = failure or (
                        f"{action} by rule {weak[0].get('@name')}"
                        + (f" ({severity}, {side} side)" if side else f" ({severity})"))
                else:
                    failure = failure or (
                        f"no rule covers {category} for {severity}"
                        + (f" on the {side} side" if side else ""))
                continue

            weak = [r for r in covering if not _blocks_source(r)]
            if weak:
                action = rule_action(weak[0]) or "no action"
                weakest = weakest or action
                failure = failure or (
                    f"{action} by rule {weak[0].get('@name')}"
                    + (f" ({severity}, {side} side)" if side else f" ({severity})"))
                continue
            for rule in covering:
                found_track, found_duration = _block_ip_settings(rule)
                if found_track and not track_by:
                    track_by, duration = found_track, found_duration
            weakest = weakest or "block-ip"
    if failure:
        return False, weakest, track_by, duration, failure[:_DETAIL_MAX]
    return True, "block-ip", track_by, duration, ""


def _choice(node: Any) -> str:
    """The selected member of a PAN-OS choice element, e.g. `{"sinkhole": None}` -> "sinkhole"."""
    if isinstance(node, dict):
        chosen = [k for k in node if not k.startswith("@") and k != "#text"]
        if len(chosen) == 1:
            return chosen[0]
        return str(node.get("#text") or "").strip() or ",".join(chosen)
    return node.strip() if isinstance(node, str) else ""


def dns_signature_sources(entry: dict[str, Any]) -> list[tuple]:
    """(name, is_paloalto_content, configured, effective, sinkholes, implicit) per source.

    PAN-SPY-002. One row per entry under `botnet-domains/lists`, PLUS a synthesized row for the
    Palo Alto Networks Content list when the config does not name it - the same synthesis the
    antivirus decoders get, and for the same reason: a source that is absent still has an
    effective action, and only a row can carry it.

    THE SYNTHESIZED ROW PASSES, because Help p.284 says an unconfigured Palo Alto Networks
    Content list sinkholes. It is flagged `action_is_implicit` so the claim is visible as
    documentation rather than measurement - see the model's docstring.
    """
    src = SecurityProfileDnsSignatureSource
    botnet = entry.get("botnet-domains")
    lists = (botnet or {}).get("lists") if isinstance(botnet, dict) else None
    rows, seen_content = [], False
    for item in ensure_list(lists.get("entry") if isinstance(lists, dict) else None):
        if not isinstance(item, dict):
            continue
        name = str(item.get("@name") or "")
        action = _choice(item.get("action"))
        is_content = name == src.PALOALTO_CONTENT
        seen_content = seen_content or is_content
        rows.append((name, is_content,
                     src.TYPE_PALOALTO_CONTENT if is_content else src.TYPE_EDL,
                     action, action, action == "sinkhole",
                     action in src.ENFORCING_ACTIONS, False))
    if not seen_content:
        implicit = src.DOCUMENTED_IMPLICIT_ACTION
        rows.append((src.PALOALTO_CONTENT, True, src.TYPE_PALOALTO_CONTENT, "", implicit,
                     implicit == "sinkhole", implicit in src.ENFORCING_ACTIONS, True))
    return rows


def dns_security_categories(entry: dict[str, Any]) -> list[tuple]:
    """PAN-SPY-003: one row per DNS Security category, and per Advanced DNS Security category.

    **ABSENCE FIRES HERE, and absence PASSES for the Palo Alto Networks Content list on the
    same screen.** Both readings come from one sentence of Help p.284 - "the locally-accessed
    Palo Alto Networks Content DNS signatures are sinkholed, while the cloud-based DNS Security
    is set to allow" - reinforced by "If you want to enable sinkholing using DNS Security, you
    must configure the action on DNS queries to sinkhole". So a category nobody configured is
    not enforcing, and a row is synthesized saying so rather than left absent.

    `default` IS A POINTER, not an action, and it resolves per signature (p.280). The stored
    `effective_action` therefore stays `default` rather than being resolved to `allow`: the
    config genuinely says `default`, and what that resolves to for a DNS Security category is
    the vendor's documented `allow` rather than something measured here. `enforces` is False
    either way, which is what a control needs.

    BOTH PREDEFINED PROFILES LEAVE ALL TWELVE AT `default`, so every profile inheriting one
    reports - which is the corpus's own claim: "leaving them at default allows resolution of
    known-bad infrastructure".
    """
    src = SecurityProfileDnsSignatureSource
    botnet = entry.get("botnet-domains") if isinstance(entry.get("botnet-domains"), dict) else {}
    rows, seen = [], set()
    for node_key, source_type in (
            ("dns-security-categories", src.TYPE_DNS_SECURITY),
            ("advanced-dns-security-categories", src.TYPE_ADVANCED_DNS_SECURITY)):
        node = botnet.get(node_key) if isinstance(botnet, dict) else None
        for item in ensure_list(node.get("entry") if isinstance(node, dict) else None):
            if not isinstance(item, dict):
                continue
            name = str(item.get("@name") or "")
            action = scalar_value(item.get("action"))[0] or _choice(item.get("action"))
            seen.add(name)
            rows.append((name, False, source_type, action, action, action == "sinkhole",
                         action in src.ENFORCING_ACTIONS, False))
    # SYNTHESIZE THE ASSERTED ONES so a profile that never opened the tab still reports. Only
    # the categories a control asks about - writing all ten would bury the three that matter
    # under seven nobody asserts, and the corpus marks several as a risk-tolerance choice.
    #
    # NO BUILD-DERIVED CATALOGUE, unlike the ML models and the inline detectors. One was
    # written and removed: because synthesis covers only the asserted set, a catalogue read
    # from the predefined profiles could add nothing it did not already contain, and dead
    # machinery that looks load-bearing is worse than none. A content release that RENAMES a
    # category breaks the constant, which is why it is named in the model beside its
    # measurement date.
    implicit = src.CATEGORY_IMPLICIT_ACTION
    for name in src.ASSERTED_MALICIOUS_CATEGORIES:
        if name in seen:
            continue
        rows.append((name, False, src.TYPE_DNS_SECURITY, "", implicit, False, False, True))
    return rows


def _weakest_action(actions: list[str]) -> str:
    """The weakest of `actions` by FILE_BLOCK_ACTION_STRENGTH, or "" where there are none.

    An action this table does not know sorts last, which is the weakest end: a value nobody has
    measured must not be read as protection.
    """
    if not actions:
        return ""
    return max(actions, key=lambda a: (FILE_BLOCK_ACTION_STRENGTH.index(a)
                                       if a in FILE_BLOCK_ACTION_STRENGTH
                                       else len(FILE_BLOCK_ACTION_STRENGTH)))


def _rule_file_types(rule: dict[str, Any]) -> set[str]:
    return set(_members(rule.get("file-type")))


def file_blocking_verdicts(entry: dict[str, Any]) -> dict[str, Any]:
    """Every file-blocking column for one profile, from one pass over its rules.

    COMPUTED OVER THE RULE SET AND NOT THE RULE SEQUENCE. The rules are an ordered collection and
    the device preserves write order in both views, but whether the FIRST matching rule wins has
    never been measured - it needs a file transfer across the firewall. So where two rules name
    one file type the weakest action is stored, which can only under-state protection.

    `application` is deliberately not part of the stopping test: the assertion is about the file
    types, the action and the direction, and a rule that stops those types on a narrower
    application still stops them there. The application list is read by exactly one column, the
    `continue` precondition below.
    """
    rules = profile_rules(entry)
    floor_actions: list[str] = []
    nested_actions: list[str] = []
    stops_floor = False
    stops_nested = False
    unopenable = False
    confirm_beyond_web = False
    for rule in rules:
        types = _rule_file_types(rule)
        action = rule_action(rule)
        direction = _text(rule.get("direction"))
        covers_both = direction == FILE_TRANSFER_BOTH
        if FLOOR_FILE_TYPES <= types:
            floor_actions.append(action)
            if action == FILE_BLOCK_ACTION and covers_both:
                stops_floor = True
        if NESTED_ENCODING_FILE_TYPE in types:
            nested_actions.append(action)
            if action == FILE_BLOCK_ACTION and covers_both:
                stops_nested = True
        if types & UNOPENABLE_FILE_TYPES:
            unopenable = True
        # `any` is a MEMBER of the application list and not an absence, so a rule naming `any`
        # satisfies the test. An EMPTY list satisfies it too: an absent application list is a key
        # nobody measured, and an unmeasured precondition must not read as the vendor's one case.
        if action == FILE_CONTINUE_ACTION:
            applications = set(_members(rule.get("application")))
            if applications != {WEB_BROWSING_APPLICATION}:
                confirm_beyond_web = True
    return {
        "stops_floor_file_types": stops_floor,
        "floor_file_type_action": _weakest_action(floor_actions),
        "stops_nested_encoding": stops_nested,
        "nested_encoding_action": _weakest_action(nested_actions),
        "expresses_unopenable_file_decision": unopenable,
        "confirm_rule_beyond_web_browsing": confirm_beyond_web,
    }


def data_filtering_verdicts(entry: dict[str, Any]) -> dict[str, Any]:
    """Every data-filtering column for one profile, from one pass over its rules.

    THE QUANTIFIER IS UNIVERSAL and that is the whole point: a profile carrying two rules with
    different thresholds is the normal configuration, so an answer computed PER PROFILE would
    pass a profile whose second rule stops nothing. A profile with NO rules is False and not
    vacuously true - the assertion is about a profile that is watching.

    A STORED 0 PASSES, because the key is present. What 0 MEANS is unsettled: it is inside the
    device's writable range at both ends, `alert > block` is accepted so the pair is not
    validated as ordered, and 0 is what the dialog's OK writes by default.
    """
    rules = profile_rules(entry)
    both_counts = bool(rules)
    blocks: list[int] = []
    for rule in rules:
        # PRESENCE and not truthiness: a stored 0 is present, and `was_absent` is the only
        # correct absence test here - an absent key arrives as an `Implicit`, not as None.
        _, alert_key, _ = scalar_value(rule.get("alert-threshold"))
        block_raw, block_key, _ = scalar_value(rule.get("block-threshold"))
        if was_absent(alert_key) or was_absent(block_key):
            both_counts = False
        try:
            blocks.append(int(block_raw))
        except (TypeError, ValueError):
            continue
    return {
        "every_rule_carries_both_counts": both_counts,
        "lowest_block_threshold": min(blocks) if blocks else None,
    }


#: The three branches a data pattern object's `pattern-type` can take, and the leaf that has to
#: be present under one of them for the object to define anything. Measured 2026-10-26: the
#: device makes `pattern-type` mandatory at commit and a pattern entry under it mandatory too, so
#: a committed object always defines something - what is NOT guaranteed is that the regex is
#: meaningful or that the predefined name is the one the organisation needs, and that is beyond
#: any column.
DATA_PATTERN_BRANCHES = ("predefined", "regex", "file-properties")


def data_pattern_defines_a_pattern(entry: dict[str, Any]) -> tuple[bool, str]:
    """(defines at least one pattern, which branch) for one data pattern object.

    An object whose `pattern-type` holds a branch with no pattern entry defines NOTHING, which is
    valid configuration that filters nothing - and is the half the device does not enforce for
    free.
    """
    node = entry.get("pattern-type")
    if not isinstance(node, dict):
        return False, ""
    for branch in DATA_PATTERN_BRANCHES:
        inner = node.get(branch)
        if not isinstance(inner, dict):
            continue
        pattern = inner.get("pattern")
        entries = [e for e in ensure_list(pattern.get("entry") if isinstance(pattern, dict) else None)
                   if isinstance(e, dict)]
        if entries:
            return True, branch
    return False, ""


def data_filtering_rule_pattern_names(entry: dict[str, Any]) -> list[str]:
    """Every data pattern object this profile's rules name, in order, without duplicates."""
    names: list[str] = []
    for rule in profile_rules(entry):
        name = _text(rule.get("data-object"))
        if name and name not in names:
            names.append(name)
    return names


def dns_sinkhole_address(entry: dict[str, Any]) -> tuple[str, str]:
    """(ipv4, ipv6) from `botnet-domains/sinkhole`. A PREREQUISITE, not a setting.

    IPv4 is the one the device demands - measured 2026-10-11, setting only the IPv6 address
    leaves `sinkhole IPv4 information is missing` unchanged.
    """
    botnet = entry.get("botnet-domains")
    node = (botnet or {}).get("sinkhole") if isinstance(botnet, dict) else None
    if not isinstance(node, dict):
        return "", ""
    return scalar_value(node.get("ipv4-address"))[0], scalar_value(node.get("ipv6-address"))[0]


# --------------------------------------------------------------------------- decryption
#
# PAN-DCP-001, 002 and 007. Objects > Decryption Profile, which is a `profiles/decryption` entry
# and so scopes exactly like every other kind on this model - which is why it is a KIND here and
# not a model of its own. This module's own docstring named decryption as planned work.

#: THE DEVICE'S OWN VERSION ORDER for `ssl-protocol-settings`, weakest first. FIVE members on
#: the floor leaf and six on the ceiling, measured by `action=complete` with_body=True on
#: pan-fw-201 (11.2.5), pan-fw-111 (11.2.3-h3) and fw-core-tpa-a (11.1.13-h3) - identical on all
#: three.
#:
#: THE TWO LEAVES DO NOT SHARE A VALUE SET and the device enforces it: writing `max` to
#: min-version is refused `code=12 ... min-version 'max' is not an allowed keyword`. A
#: comparison that reuses one leaf's set on the other compares against a value that leaf cannot
#: hold, and never fires.
#:
#: THIS IS NOT `SslTlsServiceProfile.VERSION_ORDER` AND MUST NOT BE. That tuple is four members
#: for `protocol-settings/min-version` on a DIFFERENT object; this one has `sslv3` below them.
#: Ranking a decryption profile's floor against the four-member order would place `sslv3` as
#: unrecognised. The two shapes rhyme and the value sets differ, which is exactly why the
#: ordering is applied here instead of shared.
DECRYPTION_VERSION_ORDER = ("sslv3", "tls1-0", "tls1-1", "tls1-2", "tls1-3")

#: The literal that exists on the CEILING leaf alone. A POINTER AND NOT A VERSION: two
#: appliances storing it can negotiate different ceilings, and an appliance upgraded between two
#: collections changes what the literal means without the stored value moving.
DECRYPTION_VERSION_MAX = "max"

#: The floor the assertions are written against.
DECRYPTION_TLS12 = "tls1-2"

#: What `max` resolves to, per PAN-OS major version. DERIVED and not measured - no session was
#: put on the wire - so the table is deliberately narrow: it answers for the majors whose
#: completion sets were read on a device and for nothing else.
#:
#: AN UNRECOGNISED BUILD RESOLVES TO THE EMPTY STRING rather than to the newest version this
#: table happens to know. Guessing upward would make `ssl_max_version_restrictive` read FALSE -
#: the PASSING side - for an appliance whose ceiling nobody could place, which is the one
#: direction that must not happen. Blank leaves the verdict true and the row reports itself.
DECRYPTION_MAX_VERSION_BY_MAJOR = {
    "11.1": "tls1-3",
    "11.2": "tls1-3",
}


def decryption_version_rank(token: str) -> int:
    """The token's position in the device's own order, or -1 for one the order does not place.

    -1 SORTS BELOW EVERY REAL VERSION, so every "the floor is too low" comparison FIRES on an
    unrecognized token. That is the direction stage 0 measured the enumerated query gets wrong:
    a list of the forbidden values reads a token it does not recognize as compliant.
    """
    text = str(token or "")
    return DECRYPTION_VERSION_ORDER.index(text) if text in DECRYPTION_VERSION_ORDER else -1


def resolve_max_version(configured: str, software_version: str) -> str:
    """`max` resolved against the build; the configured token unchanged otherwise. Blank if
    neither can be placed.

    The build arrives as `Appliance.software_version` - `11.2.5`, `11.2.3-h3`, `11.1.13-h3` -
    and only the first two components decide this, so the hotfix suffix is dropped. A build this
    table does not name resolves to BLANK, which keeps the verdict beside it firing.
    """
    token = str(configured or "")
    if token != DECRYPTION_VERSION_MAX:
        return token if token in DECRYPTION_VERSION_ORDER else ""
    parts = str(software_version or "").split(".")
    major = ".".join(parts[:2]) if len(parts) >= 2 else ""
    return DECRYPTION_MAX_VERSION_BY_MAJOR.get(major, "")


def appliance_top_version(software_version: str) -> str:
    """The highest protocol version this build implements, or blank where it is unknown."""
    parts = str(software_version or "").split(".")
    major = ".".join(parts[:2]) if len(parts) >= 2 else ""
    return DECRYPTION_MAX_VERSION_BY_MAJOR.get(major, "")


#: SIX ALGORITHM KEYS ASSERT ENABLED WHEN ABSENT AND MD5 ASSERTS DISABLED. Measured 2026-10-25
#: on pan-fw-201 across three key-less committed objects, in the grid and in the dialog: every
#: member of the family reads enabled except MD5, whose checkbox is unticked, and writing `yes`
#: makes it appear. THERE IS NO FAMILY DEFAULT TO WRITE - twelve keys of this node assert
#: enabled and two assert disabled - so the implicit is declared PER KEY and never shared. A
#: normaliser that materialises one value per family reports MD5 as permitted on every
#: unconfigured profile in the estate, which is a false finding at high severity.
_ALGO_ENABLED = Implicit.measured(
    True,
    "stage 4, decryption-profile ssl-protocol-settings/*: absent = ENABLED, measured 2026-10-25 "
    "on pan-fw-201 across three key-less committed objects, in the grid and in the dialog")
_MD5_DISABLED = Implicit.measured(
    False,
    "stage 4, decryption-profile ssl-protocol-settings/auth-algo-md5: absent = DISABLED, the "
    "OPPOSITE of its siblings - measured 2026-10-25, the dialog checkbox is unticked while "
    "every other member of the family reads enabled on the same objects in the same second")

#: (column, key, implicit) for the seven `ssl-protocol-settings` ALLOW switches this domain
#: stores. TRUE MEANS THE PRIMITIVE IS PERMITTED, which is the weak direction - the inverse of
#: every `block-*` key below, inside the same entry.
DECRYPTION_ALGORITHM_SWITCHES = (
    ("enc_algo_rc4", "enc-algo-rc4", _ALGO_ENABLED),
    ("enc_algo_3des", "enc-algo-3des", _ALGO_ENABLED),
    ("auth_algo_sha1", "auth-algo-sha1", _ALGO_ENABLED),
    ("auth_algo_md5", "auth-algo-md5", _MD5_DISABLED),
    ("keyxchg_algo_rsa", "keyxchg-algo-rsa", _ALGO_ENABLED),
    ("enc_algo_aes_128_cbc", "enc-algo-aes-128-cbc", _ALGO_ENABLED),
    ("enc_algo_aes_256_cbc", "enc-algo-aes-256-cbc", _ALGO_ENABLED),
)

#: The two version leaves. Both materialise the value an absent key asserts and both of those
#: FIRE. The floor's is the most consequential default in this domain: the vendor's predefined
#: `default` profile stores no version key at all, so every appliance whose rules name it is
#: running a TLS 1.0 floor.
_MIN_VERSION_ABSENT = Implicit.measured(
    "tls1-0",
    "stage 4, decryption-profile ssl-protocol-settings/min-version: absent renders Min Version "
    "TLSv1.0, measured 2026-10-25 on pan-fw-201 across four key-less objects including the "
    "vendor predefined `default` and the Panorama-pushed `zz_sslssh_shared`")
_MAX_VERSION_ABSENT = Implicit.measured(
    "tls1-2",
    "stage 4, decryption-profile ssl-protocol-settings/max-version: absent renders Max Version "
    "TLSv1.2 and NOT `max`, measured 2026-10-25 on pan-fw-201 - so an absent ceiling makes the "
    "newest protocol version unreachable on every session the profile governs")

_BLOCK_ABSENT = Implicit.measured(
    False,
    "stage 4, decryption-profile ssl-forward-proxy/* and ssl-inbound-proxy/*: absent = NOT "
    "BLOCKING, measured 2026-10-25 - the dialog checkboxes are unticked on a profile storing no "
    "key of either container")

#: (column, container, key) for the twelve BLOCK switches. THE OPPOSITE POLARITY from the
#: algorithm tuple above: false means the profile does not perform the check, which is weak.
#:
#: THE TWO CONTAINERS ARE NOT SYMMETRIC. `block-expired-certificate` and
#: `block-untrusted-issuer` exist on the FORWARD container only - an inbound-proxy session
#: presents the organisation's own certificate, so there is no issuer to distrust.
DECRYPTION_BLOCK_SWITCHES = (
    ("fwd_block_expired_certificate", "ssl-forward-proxy", "block-expired-certificate"),
    ("fwd_block_untrusted_issuer", "ssl-forward-proxy", "block-untrusted-issuer"),
    ("fwd_block_unsupported_version", "ssl-forward-proxy", "block-unsupported-version"),
    ("fwd_block_unsupported_cipher", "ssl-forward-proxy", "block-unsupported-cipher"),
    ("fwd_block_if_no_resource", "ssl-forward-proxy", "block-if-no-resource"),
    ("fwd_block_tls13_downgrade_no_resource", "ssl-forward-proxy",
     "block-tls13-downgrade-no-resource"),
    ("fwd_block_if_hsm_unavailable", "ssl-forward-proxy", "block-if-hsm-unavailable"),
    ("inb_block_unsupported_version", "ssl-inbound-proxy", "block-unsupported-version"),
    ("inb_block_unsupported_cipher", "ssl-inbound-proxy", "block-unsupported-cipher"),
    ("inb_block_if_no_resource", "ssl-inbound-proxy", "block-if-no-resource"),
    ("inb_block_tls13_downgrade_no_resource", "ssl-inbound-proxy",
     "block-tls13-downgrade-no-resource"),
    ("inb_block_if_hsm_unavailable", "ssl-inbound-proxy", "block-if-hsm-unavailable"),
)

#: Which stored column permits which member of each weakest-primitive order. The ORDER lives on
#: the model and this is what connects it to the booleans.
_BROKEN_PRIMITIVE_COLUMNS = {
    "rc4": "enc_algo_rc4",
    "3des": "enc_algo_3des",
    "md5": "auth_algo_md5",
    "sha1": "auth_algo_sha1",
}
_NON_PFS_COLUMNS = {
    "rsa": "keyxchg_algo_rsa",
    "aes-128-cbc": "enc_algo_aes_128_cbc",
    "aes-256-cbc": "enc_algo_aes_256_cbc",
}


def _weakest_permitted(values: dict[str, Any], columns: dict[str, str],
                       order: tuple[str, ...]) -> str:
    """The worst primitive of one class whose ALLOW switch reads true, or `none`.

    `weakest_member` is the shared implementation of weakest-by-an-explicit-order and is reused
    rather than re-expressed. What is local is the mapping from a primitive's name to the column
    that permits it, and the fallback to `none` where the class permits nothing - which
    `weakest_member` reports as None, meaning "nothing on offer" rather than "nothing collected".
    """
    permitted = [name for name in order if values.get(columns[name])]
    return weakest_member(permitted, order) or SecurityProfile.PRIMITIVE_NONE


def decryption_profile_values(
    entry: dict[str, Any], *, software_version: str,
) -> tuple[dict[str, Any], list[tuple[str, Any, str | None]]]:
    """Every decryption column readable from ONE entry, as (columns, provenance rows).

    THE CONTAINERS ARE NAMED-CHILDREN AND NOT MEMBER LISTS, which is the one shape trap on this
    node: `ssl-protocol-settings` parses to `{"enc-algo-rc4": "no", ...}` and has no `member`
    key at all, so a reader written for a member list returns the empty list for it with no
    exception and no warning - and for a container an empty list is a REAL answer. Every leaf
    here is read through `parse_yes_no_field` or `parse_text_field` on the named child.

    THE FIVE CONTAINER KEYS CARRY NO VALUE OF THEIR OWN and are deliberately not columns: their
    absence asserts each child's implicit and nothing else, measured. So a container that is
    ABSENT and one that is PRESENT AND EMPTY produce identical columns, which is correct - the
    lab subject that writes three empty containers reads the same as a profile with none.

    `software_version` is the owning appliance's build, needed by ONE column because the stored
    ceiling may be the literal `max`. An empty string is accepted and leaves the resolution
    blank, which keeps the verdict beside it firing.
    """
    protocol = entry.get("ssl-protocol-settings")
    protocol = protocol if isinstance(protocol, dict) else {}

    values: dict[str, Any] = {}
    provenance: list[tuple[str, Any, str | None]] = []

    min_version, min_rk, min_rv = parse_text_field(
        protocol.get("min-version"), implicit=_MIN_VERSION_ABSENT)
    max_version, max_rk, max_rv = parse_text_field(
        protocol.get("max-version"), implicit=_MAX_VERSION_ABSENT)
    values["ssl_min_version"] = min_version
    values["ssl_max_version"] = max_version
    provenance.append(("ssl_min_version", min_rk, min_rv))
    provenance.append(("ssl_max_version", max_rk, max_rv))

    for column, key, implicit in DECRYPTION_ALGORITHM_SWITCHES:
        value, raw_key, raw_value = parse_yes_no_field(protocol.get(key), implicit=implicit)
        values[column] = value
        provenance.append((column, raw_key, raw_value))

    for column, container, key in DECRYPTION_BLOCK_SWITCHES:
        node = entry.get(container)
        node = node if isinstance(node, dict) else {}
        value, raw_key, raw_value = parse_yes_no_field(node.get(key), implicit=_BLOCK_ABSENT)
        values[column] = value
        provenance.append((column, raw_key, raw_value))

    # THE VERDICTS, computed from the columns immediately above so a verdict and its own
    # evidence cannot disagree. Each is written in the firing direction, which on this kind is
    # also the measured reading of a profile that stores nothing.
    resolved = resolve_max_version(max_version, software_version)
    top = appliance_top_version(software_version)
    values["ssl_max_version_resolved"] = resolved
    values["ssl_min_version_below_tls12"] = (
        decryption_version_rank(min_version) < decryption_version_rank(DECRYPTION_TLS12))
    # TRUE where the ceiling could not be resolved OR the build's top could not be placed: both
    # are "not shown to reach the newest version", which has to report rather than pass.
    values["ssl_max_version_restrictive"] = bool(
        not resolved or not top
        or decryption_version_rank(resolved) < decryption_version_rank(top))
    values["weakest_broken_primitive_permitted"] = _weakest_permitted(
        values, _BROKEN_PRIMITIVE_COLUMNS, SecurityProfile.BROKEN_PRIMITIVE_ORDER)
    values["weakest_non_pfs_or_unauthenticated_permitted"] = _weakest_permitted(
        values, _NON_PFS_COLUMNS, SecurityProfile.NON_PFS_OR_UNAUTHENTICATED_ORDER)
    return values, provenance


def decryption_rule_references(rules: list[dict[str, Any]]) -> list[tuple[str, bool]]:
    """(profile name, whether that rule narrows its destination) for a list of decryption rules.

    THE REFERRER WALK FOR THIS KIND IS NOT THE SHIPPED ONE, and it is the one thing adding
    `decryption` to `PROFILE_KINDS` does not turn on correctly by itself.
    `collect_profile_and_group_references` walks SECURITY rules' `profile-setting` and profile
    GROUPS' member lists; neither can ever name a decryption profile - a decryption RULE names
    it at its own `profile` key, and `GROUP_MEMBER_TYPES` correctly does not list `decryption`
    because a profile group cannot hold one. A decryption-kind row left to the shipped walk
    reads `is_used` false and `referrer_count` zero for every profile in the estate, with a
    deletion remediation attached.

    `destination` OF `any` IS NOT A NARROWING. `any` is a MEMBER of the list rather than an
    absence, so the test is on the member values; an absent or empty destination is not a
    narrowing either, because an unmeasured precondition must not read as the vendor's
    recommended exception.
    """
    references: list[tuple[str, bool]] = []
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        name = _text(rule.get("profile"))
        if not name:
            continue
        destinations = set(_members(rule.get("destination")))
        narrows = bool(destinations) and destinations != {"any"}
        references.append((name, narrows))
    return references


def decryption_rule_facts(
    references: list[tuple[str, bool]], *, collected: bool,
) -> dict[str, dict[str, Any]]:
    """{profile name: the four rule-facing columns} over one owner's decryption rulebases.

    KEYED BY NAME AND NOT BY SCOPE, because that is how the DEVICE joins them: a decryption rule
    carries a profile NAME and the firewall resolves it against vsys, then shared, then
    predefined. Resolving per scope here would drop a rule naming a profile defined at a scope
    this root cannot see. The cost is that two profiles of one name at two scopes share a
    referrer count; the alternative drops referrers, which is the direction that reports a used
    profile as unused and offers to delete it.

    `collected` is whether a rulebase read was ISSUED for this owner, including one that came
    back empty, and it is the whole point of the companion column: stage 4 measured that an
    absent decryption rulebase is NOT distinguishable from one never collected, and rules.md
    requires such a reading to be treated as an unknown PER FIELD rather than per device.
    """
    facts: dict[str, dict[str, Any]] = {}
    for name, narrows in references:
        fact = facts.setdefault(name, {"referrer_count": 0, "narrowed": False})
        fact["referrer_count"] += 1
        fact["narrowed"] = fact["narrowed"] or narrows
    return {
        name: {
            "referrer_count": fact["referrer_count"],
            "is_used": fact["referrer_count"] > 0,
            # NEGATED so the column reads in the firing direction: true means the vendor's
            # recommended exception is not in evidence.
            "rule_destination_unrestricted": not fact["narrowed"],
            "decryption_rulebase_collected": collected,
        }
        for name, fact in facts.items()
    }


# --------------------------------------------------------------------------- normalized forms


@dataclass(slots=True)
class NormalizedSecurityProfile:
    source_snapshot: Snapshot
    config_source: str
    kind: str
    name: str
    namespace_type: str
    namespace_value: str
    precedence_rank: int
    description: str
    rule_count: int
    threat_exception_count: int
    #: {surface: count} for the surfaces that hold any. The total is what the column stores;
    #: this says WHERE, which is what a hygiene finding has to name.
    exception_surfaces: dict[str, int]
    verdicts: dict[str, tuple[bool, str]]
    #: Antivirus only, one tuple per decoder, THREE action columns each:
    #: (protocol, configured, effective, blocks, wf_configured, wf_effective, wf_blocks,
    #:  ml_configured, ml_effective, ml_blocks). Empty for every other kind.
    decoders: list[tuple]
    #: Antivirus only: {ml model name: configured action}, as the CONFIG holds it. Which models
    #: exist is settled against the catalogue at persist time.
    ml_models: dict[str, str]
    #: Antivirus only: (application, configured action, blocks) per per-application override.
    #: Only what the config names - see `profile_application_overrides`.
    application_overrides: list[tuple]
    #: WildFire-analysis only: one tuple per match rule. Empty for every other kind, AND for a
    #: wildfire-analysis profile that has no rules - which is a real state, not a missing one.
    wildfire_rules: list[tuple]
    #: Spyware and vulnerability only: {detector name: configured inline-policy-action}, as
    #: the CONFIG holds it. Which detectors exist is settled against the catalogue at persist
    #: time, the same way the antivirus ML models are.
    inline_detectors: dict[str, str]
    #: Spyware only: {detector name: configured local-deep-learning}, for the names that STORE
    #: one. A detector missing from here stored nothing, and nothing is materialised for it.
    inline_detector_ldl: dict[str, str]
    #: Spyware and vulnerability only: (threat_id, action, exempt_ip_count) per per-signature
    #: exception. NOT synthesized - a profile with no exception has no rows.
    threat_exceptions: list[tuple[str, str, int]]
    #: Spyware only: the Inline Cloud Analysis tab's own enable. FALSE where the key is absent,
    #: which is MEASURED and is also what both predefined profiles read.
    cloud_inline_analysis: bool
    category_verdicts: dict[str, tuple[bool, str, str, int | None, str]]
    #: Anti-spyware only: one tuple per DNS signature source, including a
    #: synthesized row for the Palo Alto Networks Content list when absent.
    dns_signature_sources: list[tuple]
    #: Anti-spyware only: the DNS Security and Advanced DNS Security category
    #: rows, including synthesized ones for the categories a control asserts.
    dns_categories: list[tuple]
    dns_sinkhole_ipv4: str
    dns_sinkhole_ipv6: str
    #: Whether the profile carries any rule at all, for every kind. Written from the same
    #: `profile_rules()` call as `rule_count`, so the two cannot disagree.
    has_rules: bool
    #: The file-blocking columns, keyed by field name. EMPTY for every other kind, so the
    #: model's own defaults stand - which are the firing side.
    file_blocking: dict[str, Any]
    #: The data-filtering columns, keyed by field name. Empty for every other kind.
    data_filtering: dict[str, Any]
    #: Data-filtering only: the pattern objects this profile's rules name, in order. Not a
    #: column on this model - it feeds the enforcement point's posture verdict.
    pattern_names: list[str]
    raw_profile: dict[str, Any]
    field_provenance_data: list[tuple[str, Any, str | None]]
    #: The decryption columns, keyed by field name. EMPTY for every other kind, so the model's
    #: own defaults stand - which are the firing side.
    #:
    #: DEFAULTED, UNLIKE EVERY FIELD ABOVE IT, and deliberately: this dataclass has no field
    #: defaults at all, so an undefaulted field is a required positional argument everywhere and
    #: breaks the fixture builder the reference tests share. A default at the end costs nothing
    #: and the one production construction site passes it explicitly.
    decryption: dict[str, Any] = field(default_factory=dict)
    #: The eighteen MEASURED url-filtering columns, keyed by field name. EMPTY for every other
    #: kind, so the model's own defaults stand. Defaulted for the same reason `decryption` is.
    #:
    #: The twenty-seven DERIVED ones are NOT here: they need the device's own category
    #: catalogue and the custom-category rows, neither of which is on this entry, so they are
    #: computed in the persist loop from this dict and a `UrlFilteringContext` - the same place
    #: and for the same reason as the antivirus aggregates over the satellite rows.
    url_filtering: dict[str, Any] = field(default_factory=dict)
    #: DOS PROTECTION ONLY: the mandatory `type` key and the flood-and-resource structure. Both
    #: come off this entry alone - no rulebase, no catalogue, no satellite rows - so unlike the
    #: url-filtering dict there is nothing for the persist loop to compute over it.
    dos_protection: dict[str, Any] = field(default_factory=dict)
    #: VULNERABILITY ONLY: the profile's own `cloud-inline-analysis` reading. THE SAME KEY
    #: `cloud_inline_analysis` above reads, held in a second field because that one is gated to
    #: the SPYWARE kind and stores a hardcoded False everywhere else - see the two columns'
    #: comments on the model, where the hazard is written down. False where the key is absent,
    #: which on this kind is an INFERENCE and not a measurement.
    #:
    #: Defaulted for the same reason `decryption` is: this dataclass has no field defaults, so an
    #: undefaulted field is a required positional argument at every construction site including
    #: the fixture builder the reference tests share.
    inline_cloud_analysis_enabled: bool = False
    #: VULNERABILITY ONLY: the widest exemption shape, "" for none. See
    #: `widest_exemption_surface()`, and the model column for why a shape and not a count.
    widest_exemption_surface: str = ""
    #: BOTH THREAT-RULE KINDS: {severity: weakest action any covering rule takes}, "" where no
    #: rule covers the band. Written beside `verdicts`, from the same rule list and the same host
    #: sides, so the verdict and its grading axis cannot be computed off different readings.
    severity_weakest_actions: dict[str, str] = field(default_factory=dict)

    @property
    def is_predefined(self) -> bool:
        return self.namespace_type == PolicyObjectNamespace.PREDEFINED

    @property
    def key(self) -> tuple[str, str, str, str]:
        return (self.kind, self.name, str(self.namespace_type), self.namespace_value)


@dataclass(slots=True)
class NormalizedSecurityProfileGroup:
    source_snapshot: Snapshot
    config_source: str
    name: str
    namespace_type: str
    namespace_value: str
    precedence_rank: int
    members: dict[str, list[str]]
    raw_group: dict[str, Any]
    field_provenance_data: list[tuple[str, Any, str | None]]


#: What named the profile. A SECURITY RULE puts the profile in the enforcement path; a PROFILE
#: GROUP only makes it reachable, and whether anything reaches the GROUP is the second hop.
#: `other` is anything else the member-list walk finds, which is nothing today and is kept as a
#: value rather than guessed at, because the walk deliberately does not enumerate paths.
VIA_RULE = "rule"
VIA_GROUP = "group"
VIA_OTHER = "other"


@dataclass(frozen=True, slots=True)
class ProfileReference:
    kind: str
    name: str
    #: Readable path to the rule or group that names the profile, e.g.
    #: "vsys1 rulebase/security/rules/allow-web".
    referrer: str
    #: Whether the REFERRER lives in shared scope. A shared referrer cannot see vsys
    #: definitions, so it resolves shared first.
    shared_scope: bool
    #: VIA_RULE / VIA_GROUP / VIA_OTHER - see above. Defaulted so a caller constructing one by
    #: hand still gets a reference that resolves; what it cannot get is a reach verdict better
    #: than `other`.
    via: str = VIA_OTHER
    #: The profile group's own name when `via` is VIA_GROUP, so the second hop can be taken.
    owner_group: str = ""


@dataclass(frozen=True, slots=True)
class GroupReference:
    """A SECURITY RULE naming a profile group - the second hop of the reference walk.

    Collected in the same payload walk as the profile references, because a rule's
    `profile-setting` is a CHOICE node (`group` XOR `profiles`, never both) and a walk that reads
    only one arm calls a group-mediated profile unused.
    """
    name: str
    referrer: str
    shared_scope: bool


@dataclass(frozen=True, slots=True)
class NormalizedDataPatternObject:
    """A data pattern object, which has no model and no row: only the posture verdict needs it.

    `/config/.../profiles/data-objects` is the ONLY place the patterns themselves are defined -
    nothing is pushed or predefined at that path, measured on all four lab appliances - so the
    local read is the whole picture for this node.
    """
    name: str
    namespace_type: str
    #: Whether the object defines at least one pattern under whichever branch it chose.
    defines_pattern: bool
    #: `predefined` / `regex` / `file-properties`, or "" where it defines nothing.
    branch: str


@dataclass(slots=True)
class SecurityProfileBuild:
    profiles: list[NormalizedSecurityProfile] = field(default_factory=list)
    groups: list[NormalizedSecurityProfileGroup] = field(default_factory=list)
    references: list[ProfileReference] = field(default_factory=list)
    #: Profile groups named by a security rule. The second hop; see `GroupReference`.
    group_references: list[GroupReference] = field(default_factory=list)
    #: Data pattern objects visible from this point, for the data-filtering posture verdict.
    pattern_objects: list[NormalizedDataPatternObject] = field(default_factory=list)
    issues: list[PolicyObjectIssue] = field(default_factory=list)
    #: Whether every read the REFERENCE WALK needs was present for this point. False is the
    #: firing side and it is what `SecurityProfile.reference_reach_resolved` stores.
    reference_reads_complete: bool = False
    #: Whether a read of `profiles/ai-security` was present. NOTHING IN THIS PACKAGE ISSUES ONE,
    #: so it is False everywhere today - and it is a field rather than a literal because it is
    #: the one read that stands between a data-filtering profile and a resolved reference walk.
    #: Four of the ten fields that can point at the data-filtering collection are AI-security
    #: profile `data-leak-detection` member lists, and an audit reading security rules and
    #: profile groups alone calls such a profile unused.
    ai_security_read_present: bool = False
    #: {profile name: the four rule-facing decryption columns}. EMPTY for a point whose
    #: decryption rulebase was not readable, which is NOT the same as empty rulebases - the
    #: flag below is what separates them, and it is why the flag exists.
    decryption_facts: dict[str, dict[str, Any]] = field(default_factory=dict)
    #: Whether a decryption rulebase READ was issued for this point at all, INCLUDING one that
    #: came back empty. Stage 4 measured that an absent decryption rulebase is not
    #: distinguishable from one never collected, so this is the only thing that tells a referrer
    #: count of zero from a count nobody took. False is the firing side.
    decryption_rulebase_collected: bool = False
    #: The owning appliance's build, for resolving a ceiling stored as the literal `max`.
    software_version: str = ""
    #: Every category name the DEVICE reports, from its own operational catalogue. EMPTY where
    #: the read was not issued, which is what `url_category_catalogue_collected` says - and a
    #: denominator of zero would make every url-filtering verdict read "no category is
    #: unlogged", which is the most permissive profile in an estate passing every control.
    url_category_catalogue: tuple[str, ...] = ()
    #: Whether the catalogue read AND the custom-category reads both answered for this point.
    #: False is the firing side and it is what `SecurityProfile.category_catalogue_collected`
    #: stores.
    url_category_catalogue_collected: bool = False
    #: The custom URL categories visible from this point, at every scope. A second model, and
    #: the owner split is the same one the profiles use.
    custom_url_categories: list[NormalizedCustomUrlCategory] = field(default_factory=list)
    #: Things naming a custom URL category - the url-filtering profiles' eleven member lists and
    #: the security rulebase's `category` members.
    category_references: list[CategoryReference] = field(default_factory=list)


def profile_ml_models(entry: dict[str, Any]) -> dict[str, str]:
    """{model name: configured action} for the models this profile's config names.

    Only what the config holds. Which models EXIST is a content question answered by the
    predefined profile, and the catalog is applied at persist time - see
    `ml_model_catalogue`.
    """
    node = entry.get("mlav-engine-filebased-enabled")
    models = {}
    for model in ensure_list(node.get("entry") if isinstance(node, dict) else None):
        if isinstance(model, dict) and model.get("@name"):
            models[str(model["@name"])] = _text(model.get("mlav-policy-action"))
    return models


def ml_model_catalogue(profiles: list) -> list[str]:
    """Every WildFire Inline ML model the device knows about, from this build's own reads.

    The PREDEFINED profile carries all of them, which is what makes this possible without
    hardcoding names controls.json explicitly says come from the content release and must be
    enumerated per version. Every virus profile in the build contributes, so a model named only
    by a custom profile is still catalogued rather than dropped.
    """
    names: list[str] = []
    for normalized in profiles:
        if normalized.kind != SecurityProfile.KIND_VIRUS:
            continue
        for name in normalized.ml_models:
            if name not in names:
                names.append(name)
    return sorted(names)


def resolve_decoder_action(protocol: str, configured: str) -> str:
    """What a decoder action MEANS. Two different things look like "nothing here".

    `default` is a POINTER and resolves per protocol - reset-both on http/http2/ftp/smb, alert
    on smtp/imap/pop3. Every decoder of every unedited profile stores it, the shipped one
    included, so a consumer reading the configured value learns nothing.

    ABSENT IS NOT `default`. It is `allow`. Measured 2026-10-07: a profile with no decoder node,
    one with a decoder carrying no action, and one naming `default` on http alone all render
    `allow` on every protocol the config does not give a value for. Conflating the two reports a
    profile that allows malware as one that blocks it.
    """
    if configured == "":
        return SecurityProfileDecoder.ABSENT_ACTION
    if configured == "default":
        return SecurityProfileDecoder.DEFAULT_RESOLUTION.get(protocol, "")
    return configured


#: Where each kind keeps its inline cloud-analysis detectors. NOT `cloud-inline-analysis`,
#: which controls.json names and which the device refuses - see SecurityProfileInlineDetector.
#: What an absent `cloud-inline-analysis` key means. MEASURED rather than documented, which is
#: why it is `Implicit.measured`: on a committed profile storing no such key the Inline Cloud
#: Analysis tab's `Enable cloud inline analysis` box renders UNTICKED. It is a form checkbox with
#: a boxLabel, so `.checked` is readable and the class-based grid-boolean trap does not apply; the
#: positive control was paid (writing `yes` is accepted and reads back) and so was the sibling
#: move (relocating the five engine entries underneath it left the box unticked, so the tab's
#: enable is not derived from the engines).
#:
#: controls.json's set command and xpath BOTH point at a `/enabled` child that does not exist, and
#: the refusal is the misleading class - code=13 `set failed, may need to override template object
#: first` - which taken at face value sends a reader to Panorama for a node no appliance has.
CLOUD_INLINE_ANALYSIS_ABSENT = Implicit.measured(
    False,
    "measured 2026-10-25 on serial 691665AC334B458 (PA-VM 11.2.5): a committed anti-spyware "
    "profile storing no cloud-inline-analysis key renders the Inline Cloud Analysis tab's "
    "`Enable cloud inline analysis` checkbox UNTICKED; re-read 2026-10-29 off the same serial, "
    "where the key is absent on the keyless standing profile and on BOTH predefined profiles. "
    "stage4-anti-spyware.json anti-spyware-profile.fields['cloud-inline-analysis'].implicit")

#: WHAT AN ABSENT `cloud-inline-analysis` KEY MEANS ON A VULNERABILITY PROFILE, and it is an
#: INFERENCE rather than the measurement above. `Implicit.assumed`, so the provenance row records
#: `assumed_default` and never `pan_os_default`: presenting this as a vendor default would be a
#: fabricated fact about a customer's firewall.
#:
#: The spyware reading is of a DIFFERENT KIND'S ENTRY and is deliberately not borrowed, which is
#: what stage4-vulnerability-protection.json decided when it recorded `unmeasured` with
#: `consumer_disposition: assumed` and `may_materialise: false` for this key.
VULNERABILITY_CLOUD_INLINE_ABSENT = Implicit.assumed(
    False,
    "three readings agree and none of them is behavioural: the Inline Cloud Analysis tab's "
    "`Enable cloud inline analysis` box renders UNTICKED on a committed vulnerability profile "
    "storing no such key (DOM and screenshot), all nine pre-existing lab profiles omit the key "
    "with two of them carrying detector entries at reset-both, and the vendor describes the "
    "control as an Enable checkbox. WHAT WAS NOT PAID IS THE POSITIVE CONTROL on this kind: "
    "nothing was written to `yes` and re-read, so `renders the implicit value` cannot be told "
    "apart from `renders an unticked box for this field whatever the config says`. "
    "stage4-vulnerability-protection.json vulnerability-protection-profile."
    "fields['cloud-inline-analysis'].implicit, status unmeasured")


INLINE_DETECTOR_NODE = {
    SecurityProfile.KIND_SPYWARE: "mica-engine-spyware-enabled",
    SecurityProfile.KIND_VULNERABILITY: "mica-engine-vulnerability-enabled",
}


def exception_surfaces(entry: dict[str, Any]) -> dict[str, int]:
    """How many exceptions this profile holds, per SURFACE. PAN-SPY-005 and PAN-VLN-004.

    FOUR PLACES, not one. Measured 2026-10-10 on an anti-spyware profile:

        threat-exception                  signature exceptions
        botnet-domains/threat-exception   DNS signature exceptions
        botnet-domains/whitelist          a DNS allow-list
        inline-exception-ip-address       addresses exempt from inline cloud analysis
        inline-exception-edl-url          the EDL equivalent

    controls.json names only the first, and `threat_exception_count` counted only the first -
    so a profile exempting half an estate through `inline-exception-ip-address` counted ZERO
    exceptions. A hygiene control asking whether exceptions are minimal has to see all of
    them, which is the same reasoning that folded the application override into PAN-AVW-001.

    A vulnerability profile has no botnet tree, so two of these are always zero there. That
    is a real difference rather than a gap: the surfaces that exist are counted and the ones
    that cannot exist contribute nothing.
    """
    counts: dict[str, int] = {}

    def entries(node: Any) -> int:
        return len([e for e in ensure_list(
            node.get("entry") if isinstance(node, dict) else None) if isinstance(e, dict)])

    counts["threat-exception"] = entries(entry.get("threat-exception"))
    botnet = entry.get("botnet-domains")
    botnet = botnet if isinstance(botnet, dict) else {}
    counts["botnet-threat-exception"] = entries(botnet.get("threat-exception"))
    counts["botnet-whitelist"] = entries(botnet.get("whitelist"))
    for key in ("inline-exception-ip-address", "inline-exception-edl-url"):
        counts[key] = len([m for m in _members(entry.get(key)) if m])
    return {surface: n for surface, n in counts.items() if n}


#: The two surfaces of `exception_surfaces` that lift every detector on the profile for a whole
#: POPULATION. Named here rather than re-spelled inside the classification, because they are the
#: same two keys that function counts and a third spelling could drift from both.
INLINE_EXEMPTION_SURFACES = ("inline-exception-ip-address", "inline-exception-edl-url")


def widest_exemption_surface(surfaces: dict[str, int],
                             exceptions: list[tuple[str, str, int]]) -> str:
    """The WIDEST exemption shape this profile carries, or "" for none. PAN-VLN-004's grading.

    A SHAPE AND NOT A COUNT. One exemption nobody can justify is the finding and twenty
    documented ones are not worse in any way the configuration can show, so the severity turns
    on how wide the widest one is. The count is `threat_exception_count` and the map is
    `exception_surfaces`; this is the only stored place the WIDTH is a value.

    Taken from the two readings the profile already has rather than from the entry again, so it
    cannot disagree with the count beside it: `surfaces` is `exception_surfaces()`'s output and
    `exceptions` is `profile_threat_exceptions()`'s.

    THE WIDTH ORDER, widest last, is `SecurityProfile.EXEMPTION_WIDTH_ORDER`:

        ""                           no exemption on any surface - the PASSING state
        signature-scoped             a per-signature exception narrowed to named addresses
        signature-unscoped           a per-signature exception with NO address scope
        inline-analysis-population   an entry on either real-time-analysis exclusion list

    AN EXEMPTION IS WIDEST WHEN ITS `exempt-ip` IS ABSENT, measured - so the shape turns on an
    absence, and zero entries under the node is the same state as no node at all, which is why
    `profile_threat_exceptions` counts entries rather than testing presence.

    THE INLINE SURFACES OUTRANK AN UNSCOPED SIGNATURE EXCEPTION because they take a REFERENCE to
    an external dynamic list or an address group and refuse a literal: one entry can be any
    number of hosts and nothing in the configuration says how many, while an unscoped signature
    exception at least names the one signature it hands back.
    """
    if any(surfaces.get(key) for key in INLINE_EXEMPTION_SURFACES):
        return SecurityProfile.EXEMPTION_INLINE_POPULATION
    if not exceptions:
        return SecurityProfile.EXEMPTION_NONE
    if any(count == 0 for _threat_id, _action, count in exceptions):
        return SecurityProfile.EXEMPTION_SIGNATURE_UNSCOPED
    return SecurityProfile.EXEMPTION_SIGNATURE_SCOPED


def profile_inline_detectors(kind: str, entry: dict[str, Any]) -> dict[str, str]:
    """{detector name: configured inline-policy-action} for what the config names.

    Only what is present. Which detectors EXIST is a content question answered the same way
    the antivirus ML models answer it - catalogued across the build at persist time, so a
    detector a later content release adds is assessed without a code change.
    """
    return _detector_leaf(kind, entry, "inline-policy-action")


def _detector_leaf(kind: str, entry: dict[str, Any], leaf: str) -> dict[str, str]:
    """{detector name: that leaf's text} over the inline-detector collection of one profile.

    One walk shared by the two leaves the entry carries, so adding the second did not duplicate
    the collection reader. Absent and empty come back the same way - the empty string - and each
    caller says what that means for its own leaf.
    """
    node = entry.get(INLINE_DETECTOR_NODE.get(kind, ""))
    found = {}
    for detector in ensure_list(node.get("entry") if isinstance(node, dict) else None):
        if isinstance(detector, dict) and detector.get("@name"):
            found[str(detector["@name"])] = _text(detector.get(leaf))
    return found


def profile_inline_detector_ldl(kind: str, entry: dict[str, Any]) -> dict[str, str]:
    """{detector name: configured local-deep-learning} for what the config names.

    SEPARATE from `profile_inline_detectors` rather than folded into it: that function's
    `{name: action}` shape is asserted by the suite and read by the vulnerability-protection
    domain, whose entries have no such key at all. Both share `_detector_leaf`, so the collection
    is walked by one reader.

    NOTHING IS SYNTHESIZED and nothing is materialised. A name missing from this mapping means the
    profile stored no such key - which is every row the lab holds, and which is also what an 11.1
    appliance returns, because the key does not exist there. See the model column.
    """
    return {name: value for name, value
            in _detector_leaf(kind, entry, "local-deep-learning").items() if value}


def profile_threat_exceptions(entry: dict[str, Any]) -> list[tuple[str, str, int]]:
    """(threat_id, action, exempt_ip_count) per per-signature exception. PAN-SPY-005.

    NOTHING IS SYNTHESIZED - a profile with no `threat-exception` node has no rows, which is
    correct and is the OPPOSITE of the engine and category collections on the same object, where
    an absent entry still has an effective value. An exception that does not exist is not an
    exception at any action.

    An entry with no `action` is materialised to the POINTER `default`, which is what the device
    does: an absent action, like an absent entry, leaves the signature at its own content action.
    `action` is a CHOICE element here - `{"default": None}` - as it is on a profile rule, so it is
    read with `_choice` and not as text.

    `exempt-ip` is an ENTRY-KEYED collection and not a member list, settled by refusal
    (`<member>10.1.1.2</member>` rejected, `<entry name='10.1.1.1'/>` accepted), so it is counted
    the way the exception surfaces are counted. ZERO IS THE WIDEST FORM.
    """
    rows: list[tuple[str, str, int]] = []
    node = entry.get("threat-exception")
    for item in ensure_list(node.get("entry") if isinstance(node, dict) else None):
        if not isinstance(item, dict) or not item.get("@name"):
            continue
        action = _choice(item.get("action")) or SecurityProfileThreatException.IMPLICIT_ACTION
        exempt = item.get("exempt-ip")
        count = len([e for e in ensure_list(
            exempt.get("entry") if isinstance(exempt, dict) else None) if isinstance(e, dict)])
        rows.append((str(item["@name"]), action, count))
    return rows


def inline_detector_action(kind: str, configured: dict[str, str], detector: str) -> str:
    """What this engine's action IS on one profile, including where the profile is silent.

    THE MEASURED IMPLICIT IS MATERIALISED FOR SPYWARE AND FOR NO OTHER KIND. An engine a
    spyware profile does not mention renders ACTION `alert` on the device - measured on two
    appliances and two content releases, with `action=complete` returning @default='yes' on
    alert and Help p.287 agreeing - so storing `alert` says what the device does. It is also
    the baseline failing state of PAN-SPY-004, so the materialised value is on the FIRING side.

    THE VULNERABILITY ENGINE'S IMPLICIT IS NOT MEASURED, and is left blank rather than borrowed:
    the two engines have different action sets (`drop` is spyware-only) and nothing in this
    project has read what a vulnerability profile renders for a detector it omits. A blank
    sorts WEAKEST in `weakest_action`, which is the safe direction for a value nobody has.

    This replaced reading the configured string as the whole answer, which stored an EMPTY
    action for an engine that is running - stage5-anti-spyware.json declares `materialised`
    `alert` for exactly this column and said so of the shipped behavior.
    """
    action = configured.get(detector, "")
    if action:
        return action
    if kind == SecurityProfile.KIND_SPYWARE:
        return SecurityProfileInlineDetector.IMPLICIT_ACTION
    return ""


def inline_detector_catalogue(profiles: list, kind: str) -> list[str]:
    """Every detector of this kind seen anywhere in the build, plus the measured key space.

    UNLIKE the ML model catalog, this falls back to a measured constant when the build
    names none. The antivirus case could rely on the predefined profile carrying every model;
    a predefined spyware profile need not mention the inline engine at all, and an empty
    catalog would write no rows - which reads as "nothing is unprotected" and is the
    direction these controls must never fail in.

    The constant is the key SPACE, completed against a profile that does not exist, so it is
    schema rather than one device's membership. A content release that adds a detector is
    still picked up from the build.
    """
    names: list[str] = []
    for normalized in profiles:
        if normalized.kind != kind:
            continue
        for name in normalized.inline_detectors:
            if name not in names:
                names.append(name)
    for name in SecurityProfileInlineDetector.detectors_for(kind):
        if name not in names:
            names.append(name)
    return sorted(names)


def antivirus_posture_aggregates(
    decoders: list[tuple], application_overrides: list[tuple],
    ml_models: dict[str, str], ml_catalogue: list[str],
) -> dict[str, str]:
    """The three antivirus aggregates for one profile, as {column: token}. PAN-AVW-001 and 002.

    COMPUTED FROM THE ROWS AND NOT FROM THE PAYLOAD, which is the point: the arguments are the
    same tuples `replace_security_profiles` is about to write as satellite rows, so the aggregate
    on the profile and the detail beneath it cannot disagree. Re-walking the entry would be a
    second reading of the same question that could drift from the first.

    WHY AN AGGREGATE EXISTS AT ALL. The three satellite models are in no search registry, so no
    clause can name a column of theirs; the booleans on the profile - `has_non_blocking_decoder`
    and the rest - carry the assertion, and these carry the SEVERITY, because a grading places
    values and a boolean has only two.

    `ml_catalogue` is passed rather than taken from `ml_models` because the ML rows are
    SYNTHESIZED for every catalog member and an absent model means DISABLED - the weakest
    state. Reading only what the config names would miss exactly the profile that mentions no
    model at all.

    THE DECODER AGGREGATE READS `effective_action`, not the configured string: every decoder of
    an unedited profile says `default`, and on smtp, imap and pop3 that means alert. The
    APPLICATION-EXCEPTION aggregate reads the CONFIGURED one, because `default` on an exception
    resolves per signature and there is nothing to resolve it to - it comes back unranked.

    A BLANK IS AN EMPTY COLLECTION AND NOT A WEAK ONE. An antivirus profile naming no
    application exception is the compliant state, measured; grading it at the weakest token would
    report every clean profile at the worst severity on the strength of rows that do not exist.
    """
    # AN OVERRIDE WITH NO ACTION ELEMENT AT ALL STORES THE EMPTY STRING, and an absent action
    # means `allow` - measured, and what the row's own `blocks: False` already says. Mapping it
    # here keeps the blank token meaning ONE thing: the collection has no rows.
    override_actions = [configured or SecurityProfileDecoder.ABSENT_ACTION
                        for _application, configured, _blocks in application_overrides]
    # The ROWS' own view of an absent model, so this agrees with what is written beneath it.
    ml_states = [ml_models.get(name) or SecurityProfileMlModel.ABSENT_STATE
                 for name in ml_catalogue]
    return {
        "weakest_decoder_action": weakest_member(
            [row[2] for row in decoders], SecurityProfileDecoder.ACTION_STRENGTH_ORDER) or "",
        "weakest_application_override_action": weakest_member(
            override_actions, SecurityProfileDecoder.ACTION_STRENGTH_ORDER) or "",
        "weakest_ml_model_state": weakest_member(
            ml_states, SecurityProfileMlModel.STATE_STRENGTH_ORDER) or "",
    }


def wildfire_coverage_aggregates(wildfire_rules: list[tuple]) -> dict[str, Any]:
    """The three WildFire-analysis coverage aggregates for one profile. PAN-AVW-003.

    A UNION OVER THE RULES AND NOT A PROPERTY OF ANY ONE OF THEM. A profile can reach `any` file
    type through one rule and both directions through another, so no single rule satisfies the
    control - and TWO RULES CAN SUM TO `both`, one `upload` and one `download`, with neither row
    saying so.

    AN EMPTY RULE LIST IS A REAL ANSWER and is the commonest failing state: a profile with no
    `rules` node is valid committed configuration that submits nothing, measured. It yields
    False, False and a NULL direction, which is what a profile covering nothing should report -
    not an absence of information.

    The two booleans answer `some rule names any` and cannot answer more. The accepted file-type
    set moves with the content release and the application set is a content catalog of some
    1400 entries; neither is in any configuration read or in this store, so there is no
    denominator to compare a list of named members against.

    THE DIRECTION IS NULL RATHER THAN BLANK where no rule reaches either direction, because a
    grading places values and a null matches no placement - so such a row reports at the baseline
    severity, which is what stage 3 prescribes for a profile that loses both directions. A rule's
    own `direction` can be absent, and what the device then does was never established, so the
    union of nothing is a null and not a guess.
    """
    directions = {row[3] for row in wildfire_rules if row[3]}
    if "both" in directions or {"upload", "download"} <= directions:
        direction = "both"
    elif "download" in directions:
        direction = "download"
    elif "upload" in directions:
        direction = "upload"
    else:
        direction = None
    return {
        "submits_all_file_types": any(row[5] for row in wildfire_rules),
        "covers_all_applications": any(row[6] for row in wildfire_rules),
        "direction_coverage": direction,
    }


def profile_wildfire_rules(entry: dict[str, Any]) -> list[tuple]:
    """(name, applications, file_types, direction, analysis, all_ft, all_app, both) per rule.

    ONLY what the config names, and nothing synthesized. A WildFire analysis profile with no
    rules is valid configuration and submits nothing - measured 2026-10-09 by writing a
    profile with no `rules` node, one with an empty node, and a rule carrying only a name, all
    three accepted. So an empty list is a real answer meaning "analyses nothing", and inventing
    a permissive default row would hide exactly the profile the control exists to find.

    `direction`, `analysis` AND `covers_both_directions` ARE ALL None WHERE THE KEY IS ABSENT.
    The device stores nothing and no oracle establishes what it then does: the UI writes `both`
    and `public-cloud` when a rule is added through the form, so no instance of the absent case
    exists to read. Unestablished, not false - and not the empty string either, which is a value a
    query can match. Stage 5 declared both columns `stores: null`, `rests_on: not_assumed`.
    """
    node = entry.get("rules")
    rows = []
    for rule in ensure_list(node.get("entry") if isinstance(node, dict) else None):
        if not isinstance(rule, dict) or not rule.get("@name"):
            continue
        applications = _members(rule.get("application"))
        file_types = _members(rule.get("file-type"))
        direction = _text_or_none(rule.get("direction"))
        rows.append((
            str(rule["@name"]), applications, file_types, direction,
            _text_or_none(rule.get("analysis")),
            SecurityProfileWildfireRule.ANY in file_types,
            SecurityProfileWildfireRule.ANY in applications,
            None if not direction else direction == "both",
        ))
    return rows


def profile_application_overrides(entry: dict[str, Any]) -> list[tuple]:
    """(application, configured_action, blocks) per per-application override.

    UNLIKE `profile_decoders`, this walks ONLY what the config names and synthesizes nothing.
    A decoder is synthesized because PAN-OS evaluates all seven protocols whether the config
    mentions them or not; an override is an exception the operator added, so the absence of one
    is the absence of an override and not a silent default. Synthesizing 1454 rows per profile
    for the applications nobody overrode would be the same bug in the other direction.

    `blocks` is None for the literal `default`, whose resolution is not established here - an
    override is not per-protocol, so the decoder's resolution table cannot answer it. An entry
    with no action at all reads as `allow`, which is the same rule as an absent decoder action
    and which the device permits: it accepts an action-less entry and refuses an empty one.
    """
    node = entry.get("application")
    rows = []
    for override in ensure_list(node.get("entry") if isinstance(node, dict) else None):
        if not isinstance(override, dict) or not override.get("@name"):
            continue
        action = _text(override.get("action"))
        if action == "default":
            blocks = None
        else:
            # "" - no action element at all - falls here and resolves to ABSENT_ACTION, which
            # is `allow`, which does not block.
            effective = action or SecurityProfileDecoder.ABSENT_ACTION
            blocks = effective in SecurityProfileDecoder.BLOCKING_ACTIONS
        rows.append((str(override["@name"]), action, blocks))
    return rows


def profile_decoders(entry: dict[str, Any]) -> list[tuple]:
    """One tuple per protocol PAN-OS evaluates - ALL SEVEN, whatever the config names,
    carrying ALL THREE action columns.

    The config may name fewer decoders, or none at all, and the device still inspects every
    protocol: a profile with no decoder node renders seven rows of `allow` in the UI. Walking
    only the configured entries would leave those protocols unrepresented, and a control that
    sees no row cannot report a gap - which is how a profile that inspects nothing became
    invisible to PAN-AVW-001 in its first version.
    """
    node = entry.get("decoder")
    configured_by_protocol = {}
    for decoder in ensure_list(node.get("entry") if isinstance(node, dict) else None):
        if isinstance(decoder, dict) and decoder.get("@name"):
            configured_by_protocol[str(decoder["@name"])] = decoder

    rows = []
    for protocol in SecurityProfileDecoder.PROTOCOLS:
        decoder = configured_by_protocol.get(protocol, {})
        action = _text(decoder.get("action"))
        wildfire = _text(decoder.get("wildfire-action"))
        # The THIRD column, WILDFIRE INLINE ML ACTION. Same enum, same per-protocol
        # resolution of `default`, same absent-means-allow rule - measured 2026-10-07 from the
        # create form, which renders all three columns identically row for row.
        mlav = _text(decoder.get("mlav-action"))
        effective = resolve_decoder_action(protocol, action)
        wf_effective = resolve_decoder_action(protocol, wildfire)
        ml_effective = resolve_decoder_action(protocol, mlav)
        rows.append((
            protocol, action, effective,
            effective in SecurityProfileDecoder.BLOCKING_ACTIONS,
            wildfire, wf_effective,
            wf_effective in SecurityProfileDecoder.BLOCKING_ACTIONS,
            mlav, ml_effective,
            ml_effective in SecurityProfileDecoder.BLOCKING_ACTIONS,
        ))
    # A protocol PAN-OS adds in a later release: present in the config, unknown to PROTOCOLS.
    # Carried rather than dropped, so it is visible rather than silently unassessed.
    for protocol, decoder in configured_by_protocol.items():
        if protocol in SecurityProfileDecoder.PROTOCOLS:
            continue
        action = _text(decoder.get("action"))
        wildfire = _text(decoder.get("wildfire-action"))
        # The THIRD column, WILDFIRE INLINE ML ACTION. Same enum, same per-protocol
        # resolution of `default`, same absent-means-allow rule - measured 2026-10-07 from the
        # create form, which renders all three columns identically row for row.
        mlav = _text(decoder.get("mlav-action"))
        effective = resolve_decoder_action(protocol, action)
        wf_effective = resolve_decoder_action(protocol, wildfire)
        ml_effective = resolve_decoder_action(protocol, mlav)
        rows.append((
            protocol, action, effective,
            effective in SecurityProfileDecoder.BLOCKING_ACTIONS,
            wildfire, wf_effective,
            wf_effective in SecurityProfileDecoder.BLOCKING_ACTIONS,
            mlav, ml_effective,
            ml_effective in SecurityProfileDecoder.BLOCKING_ACTIONS,
        ))
    return rows


def normalize_security_profile(
    *, kind: str, source_snapshot: Snapshot, config_source: str, namespace_type: str,
    namespace_value: str, entry: dict[str, Any], software_version: str = "",
) -> NormalizedSecurityProfile:
    """One profile entry. `software_version` is the owning appliance's build and is read by the
    DECRYPTION kind alone, which stores a ceiling whose literal `max` is a pointer rather than a
    version. It defaults to the empty string so every other kind's call site is unchanged, and
    an empty build leaves the resolution blank, which keeps that verdict firing."""
    entry_rk, entry_rv = entry_provenance(entry)
    description, description_rk, description_rv = parse_text_field(
        entry.get("description"), implicit=DESCRIPTION_ABSENT)
    rules = profile_rules(entry)
    surfaces = exception_surfaces(entry)
    decoders = profile_decoders(entry) if kind == SecurityProfile.KIND_VIRUS else []
    ml_models = profile_ml_models(entry) if kind == SecurityProfile.KIND_VIRUS else {}
    overrides = (profile_application_overrides(entry)
                 if kind == SecurityProfile.KIND_VIRUS else [])
    wildfire = (profile_wildfire_rules(entry)
                if kind == SecurityProfile.KIND_WILDFIRE_ANALYSIS else [])
    detectors = (profile_inline_detectors(kind, entry)
                 if kind in INLINE_DETECTOR_NODE else {})
    detector_ldl = (profile_inline_detector_ldl(kind, entry)
                    if kind == SecurityProfile.KIND_SPYWARE else {})
    # BOTH THREAT-RULE KINDS carry `threat-exception`, and an exception's action set is the same
    # eight as a profile rule's on either - which is what makes one exception able to undo a
    # severity verdict the rule set satisfied. Antivirus and the rest have no such node.
    exceptions = (profile_threat_exceptions(entry)
                  if kind in SecurityProfile.THREAT_RULE_KINDS else [])
    cloud_inline, cloud_inline_rk, cloud_inline_rv = parse_yes_no_field(
        entry.get("cloud-inline-analysis"), implicit=CLOUD_INLINE_ANALYSIS_ABSENT)
    # THE SAME KEY, PARSED A SECOND TIME WITH A DIFFERENT DECLARATION OF WHAT AN ABSENCE MEANS.
    # Not a duplicate reading: the implicit above is MEASURED on an anti-spyware entry and the
    # one below is an INFERENCE on a vulnerability entry, so the two write different provenance
    # types for the same absent key, and `parse_yes_no_field` returns the declaration itself as
    # the provenance row's reason. One call with one implicit could only be honest about one kind.
    vln_cloud_inline, vln_cloud_rk, vln_cloud_rv = parse_yes_no_field(
        entry.get("cloud-inline-analysis"), implicit=VULNERABILITY_CLOUD_INLINE_ABSENT)
    # DECRYPTION ONLY. Twenty-one measured columns and five verdicts over them, all from this
    # entry; the four rule-facing columns need the rulebase and are applied at persist time.
    # Computed HERE rather than in the persist loop, unlike the antivirus aggregates, because
    # these are reads of the entry's own keys and carry PROVENANCE ROWS - a reader is owed the
    # difference between a value read and a value inferred on every one of them.
    decryption_values: dict[str, Any] = {}
    decryption_provenance: list[tuple[str, Any, str | None]] = []
    if kind in SecurityProfile.DECRYPTION_KINDS:
        decryption_values, decryption_provenance = decryption_profile_values(
            entry, software_version=software_version)
    # URL FILTERING ONLY. Eighteen measured columns off this entry, each carrying a provenance
    # row: two of the three request-header booleans rest on an ASSUMED default and the report
    # has to say so, and `local-inline-cat` stores NOTHING because its implicit value is a
    # relation to the appliance rather than a constant.
    #
    # `predefined` IS PASSED FROM THE NAMESPACE, because no payload key marks a vendor-shipped
    # entry and `classify_prov_type`'s fallthrough is `local` - so without it every leaf of the
    # shipped `default` profile would record "defined on this device" about a node no
    # administrator wrote and the dialog greys out. The predefined entry really does carry
    # keys: `local-inline-cat` reads {"@minver": "10.2.0", "#text": "yes"} on both PA-VMs.
    url_filtering_values: dict[str, Any] = {}
    url_filtering_provenance: list[tuple[str, Any, str | None]] = []
    if kind in SecurityProfile.URL_FILTERING_KINDS:
        url_filtering_values, url_filtering_provenance = url_filtering_profile_values(
            entry, predefined=namespace_type == PolicyObjectNamespace.PREDEFINED)
    # DOS PROTECTION ONLY. Two columns off this entry: the mandatory `type` key, which carries a
    # provenance row because the only way it can be absent is a candidate-only entry that never
    # passed commit validation; and the flood and resource structure, which is computed and
    # carries none.
    dos_values: dict[str, Any] = {}
    dos_provenance: list[tuple[str, Any, str | None]] = []
    if kind in SecurityProfile.DOS_PROTECTION_KINDS:
        dos_values, dos_provenance = dos_protection_profile_values(entry)
    return NormalizedSecurityProfile(
        source_snapshot=source_snapshot,
        config_source=config_source,
        kind=kind,
        name=str(entry.get("@name") or ""),
        namespace_type=namespace_type,
        namespace_value=namespace_value,
        precedence_rank=precedence_for(namespace_type),
        description=description,
        rule_count=len(rules),
        # Every surface, not just the top-level node - see `exception_surfaces`. The column
        # keeps its name because it is what every consumer already reads; what changed is
        # that it no longer under-counts a profile exempting things somewhere else.
        threat_exception_count=sum(surfaces.values()),
        exception_surfaces=surfaces,
        # EMPTY for a kind with no severity rules. severity_verdict() would return
        # (False, "no catch-all rule") for an antivirus profile - true of its rule list, which
        # does not exist, and read by a consumer as "critical threats are not blocked". A kind
        # that does not answer the question writes no rows at all.
        decoders=decoders,
        ml_models=ml_models,
        application_overrides=overrides,
        wildfire_rules=wildfire,
        inline_detectors=detectors,
        inline_detector_ldl=detector_ldl,
        threat_exceptions=exceptions,
        # ANTI-SPYWARE ONLY: no other kind has the key, and the model default (False) stands for
        # them - which is the firing side, kept off the wrong rows by the `kind` clause every
        # query over this model carries.
        cloud_inline_analysis=(cloud_inline if kind == SecurityProfile.KIND_SPYWARE else False),
        # VULNERABILITY ONLY, the mirror image of the line above and over the SAME DEVICE KEY.
        # Two columns over one node, recorded as a hazard on the model rather than merged here:
        # merging means widening a column another domain measured and tested for its own kind.
        inline_cloud_analysis_enabled=(
            vln_cloud_inline if kind == SecurityProfile.KIND_VULNERABILITY else False),
        # VULNERABILITY ONLY. The three shapes it ranks are that kind's three surfaces; an
        # anti-spyware profile has five, two of them in the botnet tree, and no member of this
        # vocabulary describes those - so the blank the model defaults to stands there, which the
        # `kind` clause keeps off the wrong rows.
        widest_exemption_surface=(widest_exemption_surface(surfaces, exceptions)
                                  if kind == SecurityProfile.KIND_VULNERABILITY else ""),
        verdicts=({severity: severity_verdict(kind, rules, severity)
                   for severity in ASSESSED_SEVERITIES}
                  if kind in SecurityProfile.THREAT_RULE_KINDS else {}),
        # BESIDE `verdicts` AND FROM THE SAME RULE LIST, for both threat-rule kinds: a blank here
        # states "no rule covers the band", which would be false of a spyware row where one does.
        # Only the vulnerability domain asserts it, and the computation is kind-generic.
        severity_weakest_actions=({severity: severity_weakest_action(kind, rules, severity)
                                   for severity in ASSESSED_SEVERITIES}
                                  if kind in SecurityProfile.THREAT_RULE_KINDS else {}),
        # VULNERABILITY ONLY, because `brute-force` is a member of the vulnerability rule's
        # category set and PAN-VLN-002 is the only control asking. A kind that does not answer
        # writes no row, the same rule as the severity verdict - so an antivirus profile is
        # absent here rather than recorded as failing to block brute force.
        # ANTI-SPYWARE ONLY. The DNS tree does not exist on any other kind, so no row and
        # no address rather than an empty one - a vulnerability profile makes no claim about
        # DNS sinkholing.
        dns_signature_sources=(dns_signature_sources(entry)
                               if kind == SecurityProfile.KIND_SPYWARE else []),
        dns_categories=(dns_security_categories(entry)
                        if kind == SecurityProfile.KIND_SPYWARE else []),
        dns_sinkhole_ipv4=(dns_sinkhole_address(entry)[0]
                           if kind == SecurityProfile.KIND_SPYWARE else ""),
        dns_sinkhole_ipv6=(dns_sinkhole_address(entry)[1]
                           if kind == SecurityProfile.KIND_SPYWARE else ""),
        has_rules=bool(rules),
        # EMPTY for a kind that does not answer these questions, the same rule the severity
        # verdicts follow - except that these are COLUMNS, so "makes no claim" cannot be the
        # absence of a row. What stands instead is the model default, which is the firing side,
        # and the `kind` clause on every query is what keeps the assertion off the wrong rows.
        file_blocking=(file_blocking_verdicts(entry)
                       if kind in SecurityProfile.FILE_BLOCKING_KINDS else {}),
        data_filtering=(data_filtering_verdicts(entry)
                        if kind in SecurityProfile.DATA_FILTERING_KINDS else {}),
        pattern_names=(data_filtering_rule_pattern_names(entry)
                       if kind in SecurityProfile.DATA_FILTERING_KINDS else []),
        category_verdicts=({SecurityProfileCategoryVerdict.BRUTE_FORCE:
                            category_verdict(kind, rules,
                                             SecurityProfileCategoryVerdict.BRUTE_FORCE)}
                           if kind == SecurityProfile.KIND_VULNERABILITY else {}),
        raw_profile=entry,
        decryption=decryption_values,
        url_filtering=url_filtering_values,
        dos_protection=dos_values,
        field_provenance_data=[
            ("__entry__", entry_rk, entry_rv),
            ("description", description_rk, description_rv),
        ] + ([("cloud_inline_analysis", cloud_inline_rk, cloud_inline_rv)]
             if kind == SecurityProfile.KIND_SPYWARE else [])
        # THE VULNERABILITY HALF OF THE SAME KEY, and the provenance row is the whole point of
        # storing it: on this kind an absent key writes `assumed_default`, so a reader is told
        # the difference between the value the device holds and the one this project infers.
        + ([("inline_cloud_analysis_enabled", vln_cloud_rk, vln_cloud_rv)]
           if kind == SecurityProfile.KIND_VULNERABILITY else []) + decryption_provenance
        + url_filtering_provenance + dos_provenance,
    )


def normalize_security_profile_group(
    *, source_snapshot: Snapshot, config_source: str, namespace_type: str, namespace_value: str,
    entry: dict[str, Any],
) -> NormalizedSecurityProfileGroup:
    entry_rk, entry_rv = entry_provenance(entry)
    return NormalizedSecurityProfileGroup(
        source_snapshot=source_snapshot,
        config_source=config_source,
        name=str(entry.get("@name") or ""),
        namespace_type=namespace_type,
        namespace_value=namespace_value,
        precedence_rank=precedence_for(namespace_type),
        members={kind: _members(entry.get(kind)) for kind in GROUP_MEMBER_TYPES
                 if entry.get(kind) is not None},
        raw_group=entry,
        field_provenance_data=[("__entry__", entry_rk, entry_rv)],
    )


# --------------------------------------------------------------------------- references


#: The collection path a PROFILE GROUP's entries sit under, and the one a SECURITY RULE's do.
#: `via` is decided from the path the member list was found at rather than by sniffing the
#: readable referrer string, because the referrer is for a human and its format is free.
#:
#: THE RULE SUFFIX STOPS AT `/rules/` ON PURPOSE. The rulebase key is `rulebase` locally and
#: `pre-rulebase` / `post-rulebase` in the pushed tree, so a suffix naming the rulebase matches
#: the local arm and silently misses every pushed rule - which is the half that decides whether
#: a pushed group is in the enforcement path.
_GROUP_COLLECTION_PATH = "/profile-group"
_RULE_PROFILE_SETTING_SUFFIX = "/rules/profile-setting"


def collect_profile_and_group_references(
    root: Any, *, where: str, shared_root: bool, pushed: bool,
) -> tuple[list[ProfileReference], list[GroupReference]]:
    """Every rule or group in `root` naming a profile, AND every rule naming a profile group.

    See the module docstring for why this walks the whole payload rather than enumerating paths.
    One walk for both, because a rule's `profile-setting` is a CHOICE node - `group` XOR
    `profiles`, never both - so the two arms have to be read together or a group-mediated profile
    looks unused.

    A pushed referrer's scope comes from its @loc, like a pushed object's: "shared" is Panorama
    Shared, anything else a device group, which is vsys-scoped on the firewall.
    """
    found: list[ProfileReference] = []
    groups: list[GroupReference] = []

    def walk(node: Any, path: str, owner: str, owner_name: str, owner_loc: str | None) -> None:
        if isinstance(node, list):
            for item in node:
                walk(item, path, owner, owner_name, owner_loc)
            return
        if not isinstance(node, dict):
            return
        for key, value in node.items():
            if key.startswith("@") or key == "#text":
                continue
            if key in PROFILE_KINDS and isinstance(value, dict) and "entry" not in value:
                shared = (owner_loc == "shared") if pushed else shared_root
                if path.endswith(_GROUP_COLLECTION_PATH):
                    via, owner_group = VIA_GROUP, owner_name
                elif path.endswith(_RULE_PROFILE_SETTING_SUFFIX + "/profiles"):
                    via, owner_group = VIA_RULE, ""
                else:
                    via, owner_group = VIA_OTHER, ""
                for name in _members(value):
                    found.append(ProfileReference(
                        kind=key, name=name, referrer=owner or f"{where}{path}",
                        shared_scope=shared, via=via, owner_group=owner_group))
                continue
            if key == "group" and path.endswith(_RULE_PROFILE_SETTING_SUFFIX):
                shared = (owner_loc == "shared") if pushed else shared_root
                for name in _members(value):
                    groups.append(GroupReference(
                        name=name, referrer=owner or f"{where}{path}", shared_scope=shared))
                continue
            if key == "entry":
                for entry in ensure_list(value):
                    if isinstance(entry, dict):
                        walk(entry, path, f"{where}{path.strip('/')}/{entry.get('@name')}",
                             str(entry.get("@name") or ""), entry.get("@loc", owner_loc))
                continue
            walk(value, f"{path}/{key}", owner, owner_name, owner_loc)

    walk(root, "", "", "", None)
    return found, groups


def collect_references(root: Any, *, where: str, shared_root: bool, pushed: bool) -> list[ProfileReference]:
    """The profile half of `collect_profile_and_group_references`. Kept because it is what every
    caller before the second hop existed asked for."""
    return collect_profile_and_group_references(
        root, where=where, shared_root=shared_root, pushed=pushed)[0]


def _profiles_by_scope(
    profiles: list[NormalizedSecurityProfile],
) -> dict[str, dict[tuple[str, str], NormalizedSecurityProfile]]:
    by_scope: dict[str, dict[tuple[str, str], NormalizedSecurityProfile]] = {
        PolicyObjectScope.VSYS: {}, PolicyObjectScope.SHARED: {}, PolicyObjectScope.VENDOR: {}}
    for profile in profiles:
        by_scope[scope_for(profile.namespace_type)].setdefault((profile.kind, profile.name), profile)
    return by_scope


def _resolve_reference(reference, by_scope, key):
    """The definition `key` resolves to for this referrer, in scope order, or None.

    A SHARED referrer cannot see vsys definitions, so it starts one rung in. Walk
    `PolicyObjectScope.ORDER` explicitly rather than sorting - the base model says why.
    """
    scopes = PolicyObjectScope.ORDER[1:] if reference.shared_scope else PolicyObjectScope.ORDER
    return next((by_scope[s][key] for s in scopes if key in by_scope[s]), None)


def attribute_references(
    references: list[ProfileReference], profiles: list[NormalizedSecurityProfile],
) -> tuple[dict[tuple[str, str, str, str], list[str]], list[ProfileReference]]:
    """Map each reference to the definition it resolves to: vsys, then shared, then predefined.
    Returns ({profile key: [referrer, ...]}, unresolved references)."""
    by_scope = _profiles_by_scope(profiles)
    attributed: dict[tuple[str, str, str, str], list[str]] = {}
    unresolved: list[ProfileReference] = []
    for reference in dict.fromkeys(references):
        target = _resolve_reference(reference, by_scope, (reference.kind, reference.name))
        if target is None:
            unresolved.append(reference)
            continue
        referrers = attributed.setdefault(target.key, [])
        if reference.referrer not in referrers:
            referrers.append(reference.referrer)
    return attributed, unresolved


def reference_reach_by_key(
    references: list[ProfileReference],
    group_references: list[GroupReference],
    profiles: list[NormalizedSecurityProfile],
    groups: list[NormalizedSecurityProfileGroup],
) -> dict[tuple[str, str, str, str], str]:
    """How far the TWO-HOP walk reaches each profile. {profile key: one of the REACH_* values}.

    A boolean cannot hold the answer and that is why this exists: `unreferenced` and
    `undetermined` have opposite consequences for a reader, and the shipped `is_used` /
    `referrer_count` pair collapses them.

    THE ONE-HOP PREDICATE IS MEASURED WRONG IN THIS LAB IN BOTH DIRECTIONS. It passes every
    profile that only a group names while no rule names the group - so nothing enforces them -
    and a rules-only audit calls a group-mediated profile unused, because a rule's
    `profile-setting` is `group` XOR `profiles` and never both.

    `undetermined` is NOT decided here. This function answers from the payload it was given;
    whether that payload was the whole picture is `reference_reads_complete`, and the caller
    overwrites the reach with `undetermined` where it was not.
    """
    by_scope = _profiles_by_scope(profiles)
    groups_by_scope: dict[str, dict[str, NormalizedSecurityProfileGroup]] = {
        PolicyObjectScope.VSYS: {}, PolicyObjectScope.SHARED: {}, PolicyObjectScope.VENDOR: {}}
    for group in groups:
        groups_by_scope[scope_for(group.namespace_type)].setdefault(group.name, group)

    # THE SECOND HOP, resolved and not assumed: a rule naming a group that resolves to nothing
    # puts no profile in the enforcement path, and a group that names no profile of this kind
    # does not either. Both states exist in the lab.
    reached_groups: set[tuple[str, str, str]] = set()
    for reference in dict.fromkeys(group_references):
        scopes = PolicyObjectScope.ORDER[1:] if reference.shared_scope else PolicyObjectScope.ORDER
        group = next((groups_by_scope[s][reference.name] for s in scopes
                      if reference.name in groups_by_scope[s]), None)
        if group is not None:
            reached_groups.add((group.name, str(group.namespace_type), group.namespace_value))

    reach: dict[tuple[str, str, str, str], str] = {
        profile.key: SecurityProfile.REACH_UNREFERENCED for profile in profiles}
    group_only: set[tuple[str, str, str, str]] = set()
    for reference in dict.fromkeys(references):
        target = _resolve_reference(by_scope=by_scope, reference=reference,
                                   key=(reference.kind, reference.name))
        if target is None:
            continue
        if reference.via == VIA_RULE:
            reach[target.key] = SecurityProfile.REACH_BY_RULE
            continue
        if reference.via == VIA_GROUP:
            owner = next((g for g in groups
                          if g.name == reference.owner_group
                          and (g.name, str(g.namespace_type), g.namespace_value) in reached_groups),
                         None)
            if owner is not None:
                reach[target.key] = SecurityProfile.REACH_BY_RULE
            else:
                group_only.add(target.key)
    for key in group_only:
        if reach.get(key) == SecurityProfile.REACH_UNREFERENCED:
            reach[key] = SecurityProfile.REACH_BY_GROUP_ONLY
    return reach


def collect_data_pattern_objects(
    root: Any, namespace_type: str,
) -> list[NormalizedDataPatternObject]:
    """The data pattern objects at one scope, with whether each defines anything."""
    profiles_root = root.get("profiles") if isinstance(root.get("profiles"), dict) else {}
    found = []
    for entry in _entries(profiles_root, "data-objects"):
        name = str(entry.get("@name") or "")
        if not name:
            continue
        defines, branch = data_pattern_defines_a_pattern(entry)
        found.append(NormalizedDataPatternObject(
            name=name, namespace_type=namespace_type, defines_pattern=defines, branch=branch))
    return found


# --------------------------------------------------------------------------- the build


def latest_predefined_profiles_snapshot(enforcement_point: EnforcementPoint) -> Snapshot | None:
    appliance = choose_local_appliance(enforcement_point)
    if appliance is None:
        return None
    return (Snapshot.objects.filter(appliance=appliance, source_type=PREDEFINED_PROFILES_SOURCE_TYPE)
            .order_by("-collected_at", "-pk").first())


def _predefined_root(payload: Any) -> dict[str, Any]:
    """The `profiles` node of a predefined-profiles snapshot, whichever way the read wrapped it."""
    if not isinstance(payload, dict):
        return {}
    for candidate in (payload, payload.get("result"), (payload.get("response") or {}).get("result")):
        if isinstance(candidate, dict) and isinstance(candidate.get("profiles"), dict):
            return candidate["profiles"]
    return {}


def _entries(root: dict[str, Any], key: str) -> list[dict[str, Any]]:
    node = root.get(key) if isinstance(root, dict) else None
    return [e for e in ensure_list(node.get("entry") if isinstance(node, dict) else None)
            if isinstance(e, dict)]


def build_normalized_security_profiles(enforcement_point: EnforcementPoint) -> SecurityProfileBuild:
    """Every profile, group and reference visible from this point. Raises only when a READ is
    unusable - a missing merged or pushed snapshot - as the address build does."""
    merged_snapshot = latest_merged_snapshot(enforcement_point)
    pushed_shared_snapshot = latest_pushed_shared_snapshot(enforcement_point)
    pushed_snapshot = latest_pushed_vsys_snapshot(enforcement_point)
    pushed_profiles_snapshot = latest_pushed_vsys_profiles_snapshot(enforcement_point)
    if merged_snapshot is None:
        raise ValueError(f"missing merged config snapshot for {enforcement_point}")
    if is_panorama_managed(enforcement_point) and pushed_shared_snapshot is None:
        raise ValueError(f"missing pushed shared policy snapshot for {enforcement_point}")
    if is_panorama_managed(enforcement_point) and pushed_snapshot is None:
        raise ValueError(f"missing pushed VSYS snapshot for {enforcement_point}")

    vsys = enforcement_point.vsys_name
    # THE BUILD, for the decryption kind's `max` ceiling alone. `choose_local_appliance` is the
    # one definition of which appliance's merged config speaks for a point and is already
    # imported here; a point with no resolvable appliance leaves this blank, which keeps the
    # ceiling verdict firing rather than passing on a guess.
    local_appliance = choose_local_appliance(enforcement_point)
    software_version = local_appliance.software_version if local_appliance else ""
    merged_root = merged_vsys_entry(merged_snapshot.payload, vsys)
    merged_shared_root = merged_shared(merged_snapshot.payload)
    pushed_shared_root = pushed_shared(pushed_shared_snapshot.payload) if pushed_shared_snapshot else {}
    pushed_root = pushed_vsys_panorama(pushed_snapshot.payload) if pushed_snapshot else {}

    build = SecurityProfileBuild()

    def collect(target, kind_label, node, source, entry, make, shared=False):
        name = str(entry.get("@name") or "")
        if not name:
            build.issues.append(PolicyObjectIssue(
                kind=kind_label, name="", severity=PolicyObjectIssue.ERROR, node=node, source=source,
                reason="entry has no @name, so it cannot be identified or referenced",
                raw_entry=entry, shared_scope=shared))
            return
        try:
            target.append(make())
        except Exception as exc:  # noqa: BLE001 - one bad entry must not take the rest
            build.issues.append(PolicyObjectIssue(
                kind=kind_label, name=name, severity=PolicyObjectIssue.ERROR, node=node, source=source,
                reason=f"{type(exc).__name__}: {exc}", raw_entry=entry, shared_scope=shared))

    local_sources = (
        (merged_root, PolicyObjectNamespace.LOCAL_VSYS, vsys, "merged vsys", False),
        (merged_shared_root, PolicyObjectNamespace.LOCAL_SHARED, "shared", "merged shared", True),
    )
    for root, namespace_type, namespace_value, source, shared in local_sources:
        profiles_root = root.get("profiles") if isinstance(root.get("profiles"), dict) else {}
        for kind in PROFILE_KINDS:
            for entry in _entries(profiles_root, kind):
                collect(build.profiles, "security profile", f"profiles/{kind}", source, entry,
                        lambda entry=entry, kind=kind, namespace_type=namespace_type,
                        namespace_value=namespace_value: normalize_security_profile(
                            kind=kind, source_snapshot=merged_snapshot, config_source=SecurityRule.SOURCE_LOCAL,
                            namespace_type=namespace_type, namespace_value=namespace_value, entry=entry,
                            software_version=software_version),
                        shared=shared)
        for entry in _entries(root, "profile-group"):
            collect(build.groups, "security profile group", "profile-group", source, entry,
                    lambda entry=entry, namespace_type=namespace_type, namespace_value=namespace_value:
                    normalize_security_profile_group(
                        source_snapshot=merged_snapshot, config_source=SecurityRule.SOURCE_LOCAL,
                        namespace_type=namespace_type, namespace_value=namespace_value, entry=entry),
                    shared=shared)

    # THE THIRD PUSHED READ, and the only one that carries the pushed file-blocking and
    # data-filtering profiles on every platform: the op read above is 57,809 bytes with zero
    # occurrences of either name on the PA-5220 pair, while this config get returns both on all
    # four appliances. It is merged in beside the other two rather than replacing them, because
    # `merge_pushed_entries` is what reconciles reads that disagree about one entry.
    pushed_profiles_root = (pushed_vsys_profiles(pushed_profiles_snapshot.payload)
                            if pushed_profiles_snapshot else {})

    pushed_reads = [(pushed_shared_root, pushed_shared_snapshot), (pushed_root, pushed_snapshot),
                    (pushed_profiles_root, pushed_profiles_snapshot)]
    pushed_profile_reads = [(r.get("profiles") if isinstance(r.get("profiles"), dict) else {}, s)
                            for r, s in pushed_reads]
    for kind, reads, kind_label, node in (
        [(k, pushed_profile_reads, "security profile", f"profiles/{k}") for k in PROFILE_KINDS]
        + [("profile-group", pushed_reads, "security profile group", "profile-group")]
    ):
        entries, notes = merge_pushed_entries(reads, kind, vsys_name=vsys, label=str(enforcement_point))
        for severity, reason, entry in notes:
            build.issues.append(PolicyObjectIssue(
                kind=kind_label, name=str(entry.get("@name") or ""), severity=severity, node=node,
                source="pushed", reason=reason, raw_entry=entry, disposition=PolicyObjectIssue.KEPT,
                shared_scope=is_shared_scope(pushed_entry_scope(entry, vsys)[0])))
        for entry, snapshot, namespace_type, namespace_value in entries:
            shared = is_shared_scope(namespace_type)
            if kind == "profile-group":
                make = (lambda entry=entry, snapshot=snapshot, namespace_type=namespace_type,
                        namespace_value=namespace_value: normalize_security_profile_group(
                            source_snapshot=snapshot, config_source=SecurityRule.SOURCE_PUSHED_PRE,
                            namespace_type=namespace_type, namespace_value=namespace_value, entry=entry))
                collect(build.groups, kind_label, node, "pushed", entry, make, shared=shared)
            else:
                make = (lambda entry=entry, snapshot=snapshot, kind=kind, namespace_type=namespace_type,
                        namespace_value=namespace_value: normalize_security_profile(
                            kind=kind, source_snapshot=snapshot, config_source=SecurityRule.SOURCE_PUSHED_PRE,
                            namespace_type=namespace_type, namespace_value=namespace_value, entry=entry,
                            software_version=software_version))
                collect(build.profiles, kind_label, node, "pushed", entry, make, shared=shared)

    predefined_snapshot = latest_predefined_profiles_snapshot(enforcement_point)
    if predefined_snapshot is None:
        build.issues.append(PolicyObjectIssue(
            kind="security profile", name="", severity=PolicyObjectIssue.WARNING, node="predefined",
            source="predefined", disposition=PolicyObjectIssue.KEPT,
            reason=("predefined security profiles were not collected for this appliance, so a rule "
                    "or group naming 'default' or 'strict' cannot be assessed"),
            raw_entry={}))
    else:
        predefined_root = _predefined_root(predefined_snapshot.payload)
        for kind in PROFILE_KINDS:
            for entry in _entries(predefined_root, kind):
                collect(build.profiles, "security profile", f"predefined/profiles/{kind}", "predefined",
                        entry, lambda entry=entry, kind=kind: normalize_security_profile(
                            kind=kind, source_snapshot=predefined_snapshot,
                            config_source=SecurityRule.SOURCE_LOCAL,
                            namespace_type=PolicyObjectNamespace.PREDEFINED,
                            namespace_value="predefined", entry=entry,
                            software_version=software_version))

    # THE CUSTOM URL CATEGORIES, a second model out of the same payloads. NO PREDEFINED ARM:
    # there is no predefined custom-category namespace - the predefined CATALOGUE is a
    # different collection reached by an op command - so a vendor-scoped row cannot arise here.
    #
    # ALL 22 OF THIS LAB'S CATEGORIES ARRIVE THROUGH THE PUSHED READ and the firewall's own
    # containers are mostly ABSENT: measured 2026-10-29, `action=get` answers `null` at vsys1
    # of serial 6A9C0A9904E7D6E and at vsys1 of 013201001475, an EMPTY committed container
    # ({"custom-url-category": null}) at vsys3 of 013201001475, and five entries at vsys1 of
    # 691665AC334B458. So a collector reading only the merged view reports no custom categories
    # at all on an estate holding 22, and every custom-category member of every profile list
    # would point at no row.
    for root, namespace_type, namespace_value, source, shared in local_sources:
        profiles_root = root.get("profiles") if isinstance(root.get("profiles"), dict) else {}
        for entry in _entries(profiles_root, CATEGORY_COLLECTION):
            collect(build.custom_url_categories, "custom url category",
                    f"profiles/{CATEGORY_COLLECTION}", source, entry,
                    lambda entry=entry, namespace_type=namespace_type,
                    namespace_value=namespace_value: normalize_custom_url_category(
                        source_snapshot=merged_snapshot,
                        config_source=SecurityRule.SOURCE_LOCAL,
                        namespace_type=namespace_type, namespace_value=namespace_value,
                        entry=entry),
                    shared=shared)
    category_entries, category_notes = merge_pushed_entries(
        pushed_profile_reads, CATEGORY_COLLECTION, vsys_name=vsys,
        label=str(enforcement_point))
    for severity, reason, entry in category_notes:
        build.issues.append(PolicyObjectIssue(
            kind="custom url category", name=str(entry.get("@name") or ""), severity=severity,
            node=f"profiles/{CATEGORY_COLLECTION}", source="pushed", reason=reason,
            raw_entry=entry, disposition=PolicyObjectIssue.KEPT,
            shared_scope=is_shared_scope(pushed_entry_scope(entry, vsys)[0])))
    for entry, snapshot, namespace_type, namespace_value in category_entries:
        collect(build.custom_url_categories, "custom url category",
                f"profiles/{CATEGORY_COLLECTION}", "pushed", entry,
                lambda entry=entry, snapshot=snapshot, namespace_type=namespace_type,
                namespace_value=namespace_value: normalize_custom_url_category(
                    source_snapshot=snapshot,
                    config_source=SecurityRule.SOURCE_PUSHED_PRE,
                    namespace_type=namespace_type, namespace_value=namespace_value,
                    entry=entry),
                shared=is_shared_scope(namespace_type))

    for root, where, shared_root, pushed in (
        (merged_root, f"{vsys} ", False, False),
        (merged_shared_root, "shared ", True, False),
        (pushed_shared_root, "pushed ", False, True),
        (pushed_root, "pushed ", False, True),
        (pushed_profiles_root, "pushed ", False, True),
    ):
        profile_refs, group_refs = collect_profile_and_group_references(
            root, where=where, shared_root=shared_root, pushed=pushed)
        build.references.extend(profile_refs)
        build.group_references.extend(group_refs)
        # THE DOS RULEBASE'S TWO PROFILE SLOTS, the surface the walk above cannot see. Both
        # slots, at the vsys-local rulebase and at both pushed ones: they are sibling nodes
        # with no exclusivity the grammar expresses, so a walk that reads one of them calls
        # every classified-only profile unreferenced - and PAN-ZON-008's remediation is a
        # DELETION, which is the worst direction for a hygiene control to be wrong in.
        #
        # The references are built as ordinary `ProfileReference`s with `via=VIA_RULE`, so
        # `attribute_references`, `reference_reach_by_key` and `_reach_for_build` fill
        # `referrer_count`, `is_used`, `referrers`, `reference_reach` and
        # `reference_reach_resolved` for this kind with no change of their own.
        for dos_name, dos_referrer, dos_loc in dos_profile_references(root):
            build.references.append(ProfileReference(
                kind=SecurityProfile.KIND_DOS_PROTECTION, name=dos_name,
                referrer=f"{where}{dos_referrer}",
                shared_scope=(dos_loc == SHARED_LOC) if pushed else shared_root,
                via=VIA_RULE))
        # THE SECURITY RULEBASE'S TWO HIP SLOTS, the surface the walk above cannot see either.
        # Both slots, at the vsys-local rulebase and at both pushed ones - and the pushed ones
        # are the point: measured 2026-12-13, a HIP profile pushed from a Panorama device group
        # arrives in `pre-rulebase` while the firewall's own merged payload carries no
        # `pre-rulebase` node at all, so a centrally managed estate's posture rules are not in
        # the payload the shipped PAN-GPG-005 reader looks at. PAN-AUTH-025's remediation is a
        # DELETION and so is this kind's, which is the worst direction to be wrong in.
        for hip_name, hip_referrer, hip_loc in hip_profile_references(root):
            build.references.append(ProfileReference(
                kind=SecurityProfile.KIND_HIP_PROFILE, name=hip_name,
                referrer=f"{where}{hip_referrer}",
                shared_scope=(hip_loc == SHARED_LOC) if pushed else shared_root,
                via=VIA_RULE))
        # THE RULE SURFACE for a custom URL category. The profile surfaces are read off the
        # normalized profiles below rather than walked again, because their eleven member lists
        # have already been read through the one reader that survives a pushed member.
        build.category_references.extend(rule_category_references(
            root, where=where, shared_root=shared_root, pushed=pushed))
    build.category_references.extend(profile_category_references(build.profiles))

    # THE DEVICE'S OWN CATEGORY CATALOGUE, which is the DENOMINATOR for every per-category
    # verdict and is NEVER the numerator: it reports the catalogue, not the effective action.
    # An absent snapshot is reported as an issue and leaves the catalogue empty, which routes
    # every url-filtering row of this point into the undetermined group through
    # `category_catalogue_collected` rather than letting a denominator of zero report an estate
    # with nothing unlogged.
    catalogue_snapshot = latest_url_category_catalogue_snapshot(enforcement_point)
    if catalogue_snapshot is None:
        if any(p.kind == SecurityProfile.KIND_URL_FILTERING for p in build.profiles):
            build.issues.append(PolicyObjectIssue(
                kind="custom url category", name="", severity=PolicyObjectIssue.WARNING,
                node="predefined/pan-url-categories", source="predefined",
                disposition=PolicyObjectIssue.KEPT, raw_entry={},
                reason=("the URL category catalog was not collected for this appliance, so "
                        "no url-filtering profile of this point can be shown to restrict or "
                        "log every category the device offers")))
    else:
        build.url_category_catalogue = tuple(
            url_category_catalogue(catalogue_snapshot.payload))
    # THE CUSTOM CATEGORIES ARE PART OF THE SAME ANSWER for a vsys-scoped profile, so the
    # catalogue is only `collected` when the reads behind both halves answered. For a
    # Panorama-managed point the pushed shared read is already required above, so this is an
    # explicit statement of what the flag means rather than a second gate.
    build.url_category_catalogue_collected = bool(
        build.url_category_catalogue
        and (not is_panorama_managed(enforcement_point)
             or pushed_shared_snapshot is not None))

    # The pattern objects behind the data-filtering posture verdict. NO MODEL AND NO ROW: the
    # only thing that needs them is the verdict, and `/config/.../profiles/data-objects` is the
    # only place the patterns themselves are defined - measured absent in the predefined branch
    # and empty in the pushed tree on all four lab appliances.
    for root, namespace_type in (
        (merged_root, PolicyObjectNamespace.LOCAL_VSYS),
        (merged_shared_root, PolicyObjectNamespace.LOCAL_SHARED),
    ):
        build.pattern_objects.extend(collect_data_pattern_objects(root, namespace_type))

    # WHETHER THE WALK HAD THE WHOLE PICTURE, which is a statement about the READS and not about
    # any profile. For a Panorama-managed point the two pushed reads are already required above,
    # so what is left to check is the pushed-profiles read and the predefined namespace.
    managed = is_panorama_managed(enforcement_point)
    build.reference_reads_complete = bool(
        predefined_snapshot is not None
        and (not managed or pushed_profiles_snapshot is not None))
    # NOTHING IN THIS PACKAGE ISSUES `profiles/ai-security`, so this is False everywhere. It is
    # set from a name rather than written as a literal so that adding that collector is the only
    # change needed here.
    build.ai_security_read_present = False

    # THE DECRYPTION REFERRER WALK, over the rulebases in the payloads the profiles came from.
    # `local_decryption_rules` returns a STATE as well as the entries and the state is what
    # settles the companion flag: a readable rulebase that is empty is not the same answer as a
    # rulebase nobody read, and stage 4 measured that the config read cannot tell them apart on
    # its own. Reaching the merged payload at all is what `collected` records.
    build.software_version = software_version
    decryption_rules: list[dict[str, Any]] = []
    _state, local_rules = local_decryption_rules(merged_snapshot, enforcement_point)
    decryption_rules.extend(local_rules)
    collected = True
    # THE PUSHED RULEBASES ARE UNEXERCISED IN THIS LAB and the accessor raises on a shape nobody
    # has seen. A raise here would take down an enforcement point's whole profile build over a
    # referrer count, so it is caught, recorded as an issue, and the flag goes FALSE - which
    # routes every profile of this point into the undetermined group instead of reporting them
    # as unused. Failure proportionate to what is unknown, which is this repo's first principle.
    for snapshot in (pushed_shared_snapshot, pushed_snapshot):
        if snapshot is None:
            continue
        try:
            pre, post = pushed_decryption_rules(snapshot)
        except Exception as exc:  # noqa: BLE001 - one unreadable rulebase must not take the point
            collected = False
            build.issues.append(PolicyObjectIssue(
                kind="security profile reference", name="", severity=PolicyObjectIssue.WARNING,
                node="pushed rulebase/decryption", source="pushed",
                disposition=PolicyObjectIssue.KEPT, raw_entry={},
                reason=(f"pushed decryption rulebase unreadable ({type(exc).__name__}: {exc}), "
                        "so no decryption profile of this point can be shown to be in use")))
            continue
        decryption_rules.extend(pre)
        decryption_rules.extend(post)
    build.decryption_rulebase_collected = collected
    build.decryption_facts = decryption_rule_facts(
        decryption_rule_references(decryption_rules), collected=collected)
    return build


# --------------------------------------------------------------------------- writing


def _decryption_rule_columns(
    normalized: NormalizedSecurityProfile,
    facts: dict[str, dict[str, Any]] | None,
    collected: bool,
) -> dict[str, Any]:
    """The four rule-facing decryption columns for one profile row.

    A PROFILE NO RULE NAMES IS NOT ABSENT FROM THIS ANSWER, it is present with zeroes: the
    referrer map only holds names some rule used, and a profile missing from it has genuinely
    been looked for. So `collected` is still written through, because that is what separates
    "we read the rulebase and nothing names this" from "nobody read the rulebase" - and those
    two must not land on the same row.
    """
    found = (facts or {}).get(normalized.name)
    if found is not None:
        return dict(found)
    return {
        "referrer_count": 0,
        "is_used": False,
        "rule_destination_unrestricted": True,
        "decryption_rulebase_collected": collected,
    }


def replace_security_profiles(
    owner: EnforcementPoint | ApplianceGroup,
    profiles: list[NormalizedSecurityProfile],
    groups: list[NormalizedSecurityProfileGroup],
    referrers: dict[tuple[str, str, str, str], list[str]],
    reach: dict[tuple[str, str, str, str], str] | None = None,
    reach_resolved: dict[tuple[str, str, str, str], bool] | None = None,
    decryption_facts: dict[str, dict[str, Any]] | None = None,
    decryption_rulebase_collected: bool = False,
    url_filtering: UrlFilteringContext | None = None,
) -> tuple[list[SecurityProfile], list[SecurityProfileGroup]]:
    """Write the definitions `owner` owns, replacing what it holds. As replace_addresses: the
    caller passes everything and this keeps its own share."""
    keep_here = ((lambda n: not is_shared_scope(n.namespace_type)) if isinstance(owner, EnforcementPoint)
                 else (lambda n: is_shared_scope(n.namespace_type)))
    owner_kwargs = ({"enforcement_point": owner} if isinstance(owner, EnforcementPoint)
                    else {"appliance_group": owner})
    owner.security_profiles.all().delete()
    owner.security_profile_groups.all().delete()

    def provenance(content_type, row, data):
        rows = [FieldProvenance(content_type=content_type, object_id=row.pk, field_name=name,
                                provenance_type=classify_prov_type(rk), raw_key=provenance_raw_key(rk), raw_value=provenance_value(rk, rv))
                for name, rk, rv in data if rk is not ABSENT]
        if rows:
            FieldProvenance.objects.bulk_create(rows)

    # DEFAULTED, and the default is the firing side on every one of the twenty-seven columns:
    # an empty catalogue that was not collected. A caller that cannot say what the device's
    # category catalogue holds must not leave a row saying every category is restricted.
    url_filtering = url_filtering or UrlFilteringContext()

    profile_ct = ContentType.objects.get_for_model(SecurityProfile)
    group_ct = ContentType.objects.get_for_model(SecurityProfileGroup)
    created_profiles: list[SecurityProfile] = []
    # From this build's own reads, before any row is written: the predefined profile carries
    # every model the content release knows about.
    catalogue = ml_model_catalogue(profiles)
    # One catalogue per kind: the two engines have different detectors, and a vulnerability
    # profile must not be given the spyware ones.
    inline_catalogues = {
        kind: inline_detector_catalogue(profiles, kind) for kind in INLINE_DETECTOR_NODE
    }
    for normalized in (p for p in profiles if keep_here(p)):
        used_by = referrers.get(normalized.key, [])
        verdict = normalized.verdicts
        # WHO NAMES THIS DEFINITION, and for the decryption kind that is a DIFFERENT WALK.
        # Decided here rather than splatted over the `create()` call, because two sources
        # writing one column through `**` is a TypeError rather than an override - which is how
        # this was caught.
        #
        # `used_by` is the shipped two-hop walk over SECURITY rules and profile GROUPS. Neither
        # can ever name a decryption profile: a decryption RULE names it at its own `profile`
        # key, and `GROUP_MEMBER_TYPES` correctly omits `decryption` because a profile group
        # cannot hold one. So for that kind `used_by` is always empty, and using it would report
        # every decryption profile in the estate as unreferenced with a deletion remediation.
        reference_columns = {
            "referrer_count": len(used_by), "is_used": bool(used_by), "referrers": used_by,
        }
        if normalized.kind in SecurityProfile.DECRYPTION_KINDS:
            reference_columns = {
                **reference_columns,
                **_decryption_rule_columns(
                    normalized, decryption_facts, decryption_rulebase_collected),
            }
        row = SecurityProfile.objects.create(
            management_station=owner.management_station, **owner_kwargs,
            source_snapshot=normalized.source_snapshot, config_source=normalized.config_source,
            name=normalized.name, namespace_type=normalized.namespace_type,
            namespace_value=normalized.namespace_value, precedence_rank=normalized.precedence_rank,
            kind=normalized.kind, description=normalized.description,
            is_predefined=normalized.is_predefined, rule_count=normalized.rule_count,
            threat_exception_count=normalized.threat_exception_count,
            exception_surfaces=normalized.exception_surfaces,
            dns_sinkhole_ipv4=normalized.dns_sinkhole_ipv4,
            dns_sinkhole_ipv6=normalized.dns_sinkhole_ipv6,
            cloud_inline_analysis=normalized.cloud_inline_analysis,
            inline_cloud_analysis_enabled=normalized.inline_cloud_analysis_enabled,
            widest_exemption_surface=normalized.widest_exemption_surface,
            **reference_columns,
            has_rules=normalized.has_rules,
            # DEFAULTED where the caller passed no reach: `undetermined` and False, which are
            # both the firing side. A caller that cannot say how far the walk got must not leave
            # a row saying the walk found nothing.
            reference_reach=(reach or {}).get(
                normalized.key, SecurityProfile.REACH_UNDETERMINED),
            reference_reach_resolved=(reach_resolved or {}).get(normalized.key, False),
            **normalized.file_blocking,
            **normalized.data_filtering,
            # THE AGGREGATES OVER THE SATELLITE ROWS THIS LOOP IS ABOUT TO WRITE, computed from
            # the same tuples so the summary and the detail cannot disagree. EMPTY for a kind
            # that does not answer the question, so the model's own defaults stand - which are
            # the firing side, kept off the wrong rows by the `kind` clause every query over
            # this model carries. Same convention as `file_blocking` above.
            **(antivirus_posture_aggregates(
                normalized.decoders, normalized.application_overrides,
                normalized.ml_models,
                catalogue if normalized.kind == SecurityProfile.KIND_VIRUS else [])
               if normalized.kind == SecurityProfile.KIND_VIRUS else {}),
            **(wildfire_coverage_aggregates(normalized.wildfire_rules)
               if normalized.kind == SecurityProfile.KIND_WILDFIRE_ANALYSIS else {}),
            # THE DECRYPTION COLUMNS read off the entry - 21 measured and 5 verdicts over them.
            # EMPTY for every other kind, so the model's own defaults stand, which are the
            # firing side. The four rule-facing ones are in `reference_columns` above, because
            # two of them are the same columns every other kind writes from `used_by`.
            **normalized.decryption,
            # THE URL-FILTERING COLUMNS: the eighteen read off the entry, and the twenty-seven
            # derived over them, the device's own category catalogue and the custom-category
            # rows. EMPTY for every other kind, so the model's own defaults stand - which are
            # the firing side, kept off the wrong rows by the `kind` clause every query over
            # this model carries. Same convention as `file_blocking` and `decryption` above.
            # THE TWO DOS-PROTECTION COLUMNS. EMPTY for every other kind, so the model's own
            # defaults stand - a blank `profile_type` and a null `flood_and_resource_settings`,
            # neither of which any clause on another kind reads. Same convention as the three
            # families above.
            **normalized.dos_protection,
            **normalized.url_filtering,
            **(url_filtering_verdicts(
                normalized.url_filtering, namespace_type=normalized.namespace_type,
                context=url_filtering)
               if normalized.kind in SecurityProfile.URL_FILTERING_KINDS else {}),
            raw_profile=normalized.raw_profile, last_synced_at=normalized.source_snapshot.collected_at,
        )
        # One row per severity the profile actually answers for. A kind with no threat rules
        # writes none, so "makes no claim" is the absence of a row rather than a `False`.
        SecurityProfileMlModel.objects.bulk_create([
            SecurityProfileMlModel(
                security_profile=row, name=model,
                configured_action=normalized.ml_models.get(model, ""),
                # Absent means DISABLED, the same way an absent decoder action means allow.
                # `enable(alert-only)` RUNS but does not BLOCK - enumerated from the device
                # 2026-10-08, and the reason these are two flags rather than one.
                enabled=normalized.ml_models.get(model, "") in SecurityProfileMlModel.RUNS,
                blocks=normalized.ml_models.get(model, "") == SecurityProfileMlModel.BLOCKS)
            for model in (catalogue if normalized.kind == SecurityProfile.KIND_VIRUS else [])
        ])
        SecurityProfileDecoder.objects.bulk_create([
            SecurityProfileDecoder(
                security_profile=row, protocol=protocol, configured_action=configured,
                effective_action=effective, blocks=blocks,
                configured_wildfire_action=wf_configured,
                effective_wildfire_action=wf_effective, wildfire_blocks=wf_blocks,
                configured_mlav_action=ml_configured,
                effective_mlav_action=ml_effective, mlav_blocks=ml_blocks)
            for (protocol, configured, effective, blocks,
                 wf_configured, wf_effective, wf_blocks,
                 ml_configured, ml_effective, ml_blocks) in normalized.decoders
        ])
        # ONE ROW PER OVERRIDE THE CONFIG NAMES, and none otherwise - unlike the decoders
        # above, where all seven are synthesized. An override is an operator-added exception,
        # so no rows is the normal and correct state for almost every profile.
        SecurityProfileApplicationOverride.objects.bulk_create([
            SecurityProfileApplicationOverride(
                security_profile=row, application=application,
                configured_action=configured, blocks=blocks)
            for application, configured, blocks in normalized.application_overrides
        ])
        SecurityProfileInlineDetector.objects.bulk_create([
            SecurityProfileInlineDetector(
                security_profile=row, name=detector,
                # THE EFFECTIVE ACTION, with the spyware implicit materialised - see
                # `inline_detector_action`. This stored an empty string for an engine that is
                # running at `alert` until 2026-10-29.
                configured_action=inline_detector_action(
                    normalized.kind, normalized.inline_detectors, detector),
                # WHETHER THE PROFILE MENTIONS THE ENGINE AT ALL, which is what this column
                # holds and is now read from the ENTRY rather than from the action string - the
                # string is no longer empty for an unmentioned spyware engine. It also fixes a
                # second shape: an entry present with no `inline-policy-action` leaf read as
                # unmentioned, and such an engine is configured and running.
                enabled=detector in normalized.inline_detectors,
                blocks=inline_detector_action(
                    normalized.kind, normalized.inline_detectors, detector)
                in SecurityProfileInlineDetector.BLOCKING_ACTIONS,
                # BLANK for a synthesized row and for an entry that stores no such key, which is
                # every row the lab holds. Nothing is materialised - see the model column.
                local_deep_learning=normalized.inline_detector_ldl.get(detector, ""))
            for detector in inline_catalogues.get(normalized.kind, [])
        ])
        # ONE ROW PER EXCEPTION THE CONFIG NAMES, and none otherwise - unlike the detectors
        # above, where every catalogue member is synthesized. An exception is an operator-added
        # override, so no rows is the normal and correct state for almost every profile, and
        # synthesizing one would assert an override nobody wrote.
        SecurityProfileThreatException.objects.bulk_create([
            SecurityProfileThreatException(
                security_profile=row, threat_id=threat_id, action=action,
                exempt_ip_count=exempt_ip_count)
            for threat_id, action, exempt_ip_count in normalized.threat_exceptions
        ])
        SecurityProfileWildfireRule.objects.bulk_create([
            SecurityProfileWildfireRule(
                security_profile=row, name=name, applications=applications,
                file_types=file_types, direction=direction, analysis=analysis,
                covers_all_file_types=all_ft, covers_all_applications=all_app,
                covers_both_directions=both)
            for (name, applications, file_types, direction, analysis,
                 all_ft, all_app, both) in normalized.wildfire_rules
        ])
        SecurityProfileSeverityVerdict.objects.bulk_create([
            SecurityProfileSeverityVerdict(
                security_profile=row, severity=severity, blocked=blocked, detail=detail,
                # THE GRADING AXIS BESIDE THE VERDICT, from the same walk - see
                # `severity_weakest_actions`. `.get` and not `[severity]` so a caller that built
                # a NormalizedSecurityProfile without it writes a blank rather than raising:
                # blank is "no rule covers the band", which is the firing side of its own axis.
                weakest_action=normalized.severity_weakest_actions.get(severity, ""))
            for severity, (blocked, detail) in verdict.items()
        ])
        SecurityProfileDnsSignatureSource.objects.bulk_create([
            SecurityProfileDnsSignatureSource(
                security_profile=row, name=name, is_paloalto_content=is_content,
                source_type=source_type, configured_action=configured,
                effective_action=effective, sinkholes=sinkholes, enforces=enforces,
                action_is_implicit=implicit)
            for name, is_content, source_type, configured, effective, sinkholes, enforces,
            implicit in (normalized.dns_signature_sources + normalized.dns_categories)
        ])
        SecurityProfileCategoryVerdict.objects.bulk_create([
            SecurityProfileCategoryVerdict(
                security_profile=row, category=category, blocks_source=blocks,
                weakest_action=weakest, track_by=track_by, duration=duration, detail=detail)
            for category, (blocks, weakest, track_by, duration, detail)
            in normalized.category_verdicts.items()
        ])
        provenance(profile_ct, row, normalized.field_provenance_data)
        created_profiles.append(row)

    created_groups: list[SecurityProfileGroup] = []
    for normalized in (g for g in groups if keep_here(g)):
        row = SecurityProfileGroup.objects.create(
            management_station=owner.management_station, **owner_kwargs,
            source_snapshot=normalized.source_snapshot, config_source=normalized.config_source,
            name=normalized.name, namespace_type=normalized.namespace_type,
            namespace_value=normalized.namespace_value, precedence_rank=normalized.precedence_rank,
            spyware_profile=", ".join(normalized.members.get("spyware", [])),
            vulnerability_profile=", ".join(normalized.members.get("vulnerability", [])),
            members=normalized.members, raw_group=normalized.raw_group,
            last_synced_at=normalized.source_snapshot.collected_at,
        )
        provenance(group_ct, row, normalized.field_provenance_data)
        created_groups.append(row)
    return created_profiles, created_groups


# --------------------------------------------------------------------------- the posture verdict


def _patterns_by_scope(
    pattern_objects: list[NormalizedDataPatternObject],
) -> dict[str, dict[str, NormalizedDataPatternObject]]:
    by_scope: dict[str, dict[str, NormalizedDataPatternObject]] = {
        PolicyObjectScope.VSYS: {}, PolicyObjectScope.SHARED: {}, PolicyObjectScope.VENDOR: {}}
    for obj in pattern_objects:
        by_scope[scope_for(obj.namespace_type)].setdefault(obj.name, obj)
    return by_scope


def data_filtering_posture_values(
    build: SecurityProfileBuild, reach: dict[tuple[str, str, str, str], str],
) -> dict[str, Any]:
    """The four posture columns for one enforcement point.

    WHY THE RULE-BEARING TEST IS PART OF `data_filtering_in_force` rather than a column of its
    own: the only data-filtering profile anything in the lab estate references is a pushed one
    carrying NO RULES, so a bare "is it referenced" predicate finds exactly one profile in force
    across four appliances and it scans nothing - which would report the estate as watched.

    `named_patterns_defined` IS FALSE WITH NOTHING IN FORCE, and that is a decision rather than a
    reading. Vacuous truth is available - there are no named patterns to fail - and it would make
    the column say "every pattern this point relies on is defined" about a point that relies on
    none. Nothing was established, so the column holds the firing side; the verdict beside it is
    a conjunction, so the choice changes no finding and only what this column says on its own.
    """
    profiles = [p for p in build.profiles
                if p.kind in SecurityProfile.DATA_FILTERING_KINDS]
    by_scope = _patterns_by_scope(build.pattern_objects)

    def resolve(profile, name):
        scopes = (PolicyObjectScope.ORDER[1:] if is_shared_scope(profile.namespace_type)
                  else PolicyObjectScope.ORDER)
        return next((by_scope[s][name] for s in scopes if name in by_scope[s]), None)

    evidence = []
    in_force = []
    for profile in profiles:
        route = reach.get(profile.key, SecurityProfile.REACH_UNDETERMINED)
        patterns = []
        for name in profile.pattern_names:
            target = resolve(profile, name)
            patterns.append({
                "name": name,
                "resolved": target is not None,
                "defines_pattern": bool(target and target.defines_pattern),
                "branch": target.branch if target else "",
            })
        evidence.append({
            "name": profile.name,
            "namespace_type": str(profile.namespace_type),
            "namespace_value": profile.namespace_value,
            "has_rules": profile.has_rules,
            "reference_reach": route,
            "patterns": patterns,
        })
        if route == SecurityProfile.REACH_BY_RULE and profile.has_rules:
            in_force.append((profile, patterns))

    named_defined = bool(in_force) and all(
        pattern["resolved"] and pattern["defines_pattern"]
        for _, patterns in in_force for pattern in patterns)
    # A rule with no `data-object` at all names no pattern, so an in-force profile whose rules
    # name nothing has nothing defined either. `all()` over an empty list is True, so this is
    # checked rather than left to it.
    if bool(in_force) and not any(patterns for _, patterns in in_force):
        named_defined = False
    return {
        "data_filtering_in_force": bool(in_force),
        "named_patterns_defined": named_defined,
        "outward_data_filtering_effective": bool(in_force) and named_defined,
        "profiles_in_force": evidence,
    }


def replace_data_filtering_posture(
    enforcement_point: EnforcementPoint,
    build: SecurityProfileBuild,
    reach: dict[tuple[str, str, str, str], str],
) -> int:
    """Write this point's one posture row. Returns how many rows were written, which is 0 or 1.

    A ROW EXISTS WHETHER OR NOT ANY PROFILE WAS FOUND, and that is the whole reason the subject
    exists: a pass that wrote a row only where a profile exists would report nothing on exactly
    the appliances with no data filtering at all, which is three of the four in the lab.
    """
    appliance = choose_local_appliance(enforcement_point)
    snapshot = latest_merged_snapshot(enforcement_point)
    if appliance is None or snapshot is None:
        return 0
    write_node_row(
        DataFilteringPosture, appliance, snapshot,
        data_filtering_posture_values(build, reach),
        lookup={"appliance": appliance, "enforcement_point": enforcement_point})
    return 1


def _unresolved_issues(unresolved: list[ProfileReference]) -> list[PolicyObjectIssue]:
    return [PolicyObjectIssue(
        kind="security profile reference", name=ref.name, severity=PolicyObjectIssue.WARNING,
        node=ref.kind, source="reference", disposition=PolicyObjectIssue.KEPT,
        reason=(f"{ref.referrer} names {ref.kind} profile {ref.name!r}, which resolves to no "
                f"collected definition. PAN-OS refuses a commit naming a missing profile, so "
                f"this is a collection gap, not a configuration fault."),
        raw_entry={}, shared_scope=ref.shared_scope) for ref in unresolved]


def _unresolved_category_issues(
    unresolved: list[CategoryReference],
) -> list[PolicyObjectIssue]:
    """One WARNING per thing naming a custom URL category that resolves to no row.

    A WARNING AND NOT AN ERROR, because the measured cause in this lab is not a collection
    fault: both PA-5220s hold a security rule whose `category` names `Camera`, and the nearest
    thing that exists is the pushed category `Camera-access`. Somebody wrote that rule before
    this pipeline existed. Recorded rather than raised, and recorded rather than dropped - the
    reference is the only evidence that a name a rule depends on resolves to nothing.
    """
    return [PolicyObjectIssue(
        kind="custom url category", name=reference.name,
        severity=PolicyObjectIssue.WARNING, node=reference.surface,
        source=reference.referrer, disposition=PolicyObjectIssue.KEPT, raw_entry={},
        shared_scope=reference.shared_scope,
        reason=(f"{reference.referrer} names custom URL category {reference.name!r} at "
                f"{reference.surface}, and no collected definition answers to that name in "
                f"any scope it can see"))
        for reference in unresolved]


def _own_issues(owner, issues: list[PolicyObjectIssue]) -> list[PolicyObjectIssue]:
    # replace_normalization_issues filters by scope only for the address kinds, so do it here:
    # both passes see every issue, and without this each is stored twice.
    want_shared = not isinstance(owner, EnforcementPoint)
    return [i for i in issues if getattr(i, "shared_scope", False) == want_shared]


def _reach_for_build(build: SecurityProfileBuild) -> tuple[dict, dict]:
    """({profile key: reach}, {profile key: resolved}) for one build.

    TWO THINGS DECIDE THE REACH and they are different in kind. The first is the payload walk,
    which `reference_reach_by_key` answers. The second is whether the payload WAS the whole
    picture, which is a statement about the READS and is what `reference_reach_resolved` stores.

    AN INCOMPLETE SET OF READS ONLY DOWNGRADES `unreferenced`, and nothing else. A read nobody
    issued can only hide a REFERRER, so it can turn "nothing names this" into a wrong answer and
    can never turn "a rule names this" into one: positive evidence stays positive whatever else
    went uncollected. Overwriting every reach with `undetermined` instead was the first version
    of this function, and it destroyed the only two-hop answer in the lab - the profile a rule
    reaches through a group - and with it the enforcement point's whole posture verdict.

    A DATA-FILTERING PROFILE IS THEREFORE NEVER `resolved` TODAY while still getting a real
    reach where the walk found one. Four of the ten fields that can point at that collection are
    AI-security profile `data-leak-detection` member lists and nothing in this package reads
    `profiles/ai-security`, so the companion column is False on every data-filtering row in every
    estate - which fires, and says "we could not establish whether anything points at this
    profile" where the walk found nothing to point at it.
    """
    walked = reference_reach_by_key(
        build.references, build.group_references, build.profiles, build.groups)
    reach: dict[tuple[str, str, str, str], str] = {}
    resolved: dict[tuple[str, str, str, str], bool] = {}
    for profile in build.profiles:
        complete = build.reference_reads_complete
        if profile.kind in SecurityProfile.DATA_FILTERING_KINDS:
            complete = complete and build.ai_security_read_present
        resolved[profile.key] = complete
        value = walked.get(profile.key, SecurityProfile.REACH_UNREFERENCED)
        if value == SecurityProfile.REACH_UNREFERENCED and not complete:
            value = SecurityProfile.REACH_UNDETERMINED
        reach[profile.key] = value
    return reach, resolved


def normalize_security_profiles(enforcement_point: EnforcementPoint) -> dict[str, int]:
    """The point's own definitions: vsys scope and predefined. Shared scope is written by the
    appliance-group pass, which must run first for the same reason the address one does."""
    with transaction.atomic():
        build = build_normalized_security_profiles(enforcement_point)
        referrers, unresolved = attribute_references(build.references, build.profiles)
        reach, resolved = _reach_for_build(build)
        issues = build.issues + _unresolved_issues(unresolved)
        category_referrers, unresolved_categories = attribute_category_references(
            build.category_references, build.custom_url_categories)
        profiles, groups = replace_security_profiles(
            enforcement_point, build.profiles, build.groups, referrers, reach, resolved,
            build.decryption_facts, build.decryption_rulebase_collected,
            UrlFilteringContext(
                catalogue=build.url_category_catalogue,
                collected=build.url_category_catalogue_collected,
                categories=build.custom_url_categories))
        categories = replace_custom_url_categories(
            enforcement_point, build.custom_url_categories, category_referrers)
        issues = issues + _unresolved_category_issues(unresolved_categories)
        replace_normalization_issues(enforcement_point, _own_issues(enforcement_point, issues), kinds=ISSUE_KINDS)
        postures = replace_data_filtering_posture(enforcement_point, build, reach)
    return {"security_profiles": len(profiles), "security_profile_groups": len(groups),
            "custom_url_categories": len(categories),
            "data_filtering_postures": postures, "issues": len(issues)}


def normalize_appliance_group_security_profiles(appliance_group: ApplianceGroup) -> dict[str, int]:
    """The group's shared-scope definitions, unioned across its in-scope points as the address
    group pass does - Panorama pushes only what each device group references, so no single point
    is guaranteed to see every shared definition. A shared profile's referrers are likewise
    gathered from every point, since a rule in any vsys can name it."""
    points = list(appliance_group.enforcement_points.filter(in_scope=True).order_by("vsys_name", "pk"))
    shared_profiles: dict[tuple[str, str, str, str], NormalizedSecurityProfile] = {}
    shared_groups: dict[tuple[str, str, str], NormalizedSecurityProfileGroup] = {}
    referrers: dict[tuple[str, str, str, str], list[str]] = {}
    # THE STRONGEST ANSWER ANY POINT GAVE, because a shared definition is one namespace and a
    # rule in ANY vsys can name it: a profile reached from one point's rulebase is in force,
    # whatever the other points' rulebases say. `undetermined` is the weakest and never
    # displaces a real answer; `resolved` is an AND, because a walk that was incomplete anywhere
    # did not establish the shared row.
    reach: dict[tuple[str, str, str, str], str] = {}
    resolved: dict[tuple[str, str, str, str], bool] = {}
    reach_strength = {SecurityProfile.REACH_UNDETERMINED: 0,
                      SecurityProfile.REACH_UNREFERENCED: 1,
                      SecurityProfile.REACH_BY_GROUP_ONLY: 2,
                      SecurityProfile.REACH_BY_RULE: 3}
    issues: list[PolicyObjectIssue] = []
    # THE DECRYPTION REFERRER FACTS, unioned across the points for the same reason `reach` is: a
    # SHARED decryption profile is one namespace and a decryption rule in ANY vsys can name it,
    # so a profile reached from one point's rulebase is in force whatever the others say. The
    # count SUMS, the narrowing is an OR over the rules that named it anywhere, and `collected`
    # is an AND - a rulebase unreadable at any point means the shared row's referrer answer was
    # not established, which has to route the row into the undetermined group.
    decryption_facts: dict[str, dict[str, Any]] = {}
    decryption_collected = True
    # THE SHARED CUSTOM URL CATEGORIES, and their referrers, unioned for the same reason the
    # shared profiles are: Panorama pushes only what each device group references, so no single
    # point is guaranteed to see every shared definition, and a profile list in ANY vsys can
    # name one.
    shared_categories: dict[tuple[str, str, str], NormalizedCustomUrlCategory] = {}
    category_referrers: dict[tuple[str, str, str], list[str]] = {}
    unresolved_categories: list[CategoryReference] = []
    # THE CATALOGUE IS PER APPLIANCE and this pass spans a group, so the names are UNIONED and
    # `collected` is an AND. Union rather than intersection deliberately: a category any
    # appliance of the group reports is one a shared profile has to decide about, and the larger
    # denominator is the direction that FIRES - an intersection would shrink the set a shared
    # profile is graded against and could report it as leaving nothing unlogged. The AND is the
    # same rule the decryption flag follows: a read that failed anywhere did not establish the
    # shared row.
    catalogue: list[str] = []
    catalogue_collected = True
    with transaction.atomic():
        for point in points:
            build = build_normalized_security_profiles(point)
            issues.extend(build.issues)
            catalogue_collected = catalogue_collected and build.url_category_catalogue_collected
            for name in build.url_category_catalogue:
                if name not in catalogue:
                    catalogue.append(name)
            point_category_referrers, point_unresolved = attribute_category_references(
                build.category_references, build.custom_url_categories)
            unresolved_categories.extend(point_unresolved)
            for category in build.custom_url_categories:
                if not is_shared_scope(category.namespace_type):
                    continue
                existing = shared_categories.setdefault(category.key, category)
                if existing.raw_category != category.raw_category:
                    raise ValueError(
                        f"conflicting shared custom URL category definitions for "
                        f"{category.name!r} across the enforcement points of "
                        f"{appliance_group}: shared scope is one namespace")
                for referrer in point_category_referrers.get(category.key, []):
                    if referrer not in category_referrers.setdefault(category.key, []):
                        category_referrers[category.key].append(referrer)
            decryption_collected = decryption_collected and build.decryption_rulebase_collected
            for name, fact in build.decryption_facts.items():
                merged = decryption_facts.setdefault(
                    name, {"referrer_count": 0, "is_used": False,
                           "rule_destination_unrestricted": True,
                           "decryption_rulebase_collected": True})
                merged["referrer_count"] += fact["referrer_count"]
                merged["is_used"] = merged["is_used"] or fact["is_used"]
                merged["rule_destination_unrestricted"] = (
                    merged["rule_destination_unrestricted"]
                    and fact["rule_destination_unrestricted"])
            point_referrers, _ = attribute_references(build.references, build.profiles)
            point_reach, point_resolved = _reach_for_build(build)
            for key, value in point_reach.items():
                if reach_strength[value] > reach_strength.get(reach.get(key, SecurityProfile.REACH_UNDETERMINED), 0):
                    reach[key] = value
            for key, value in point_resolved.items():
                resolved[key] = resolved.get(key, True) and value
            for profile in build.profiles:
                if not is_shared_scope(profile.namespace_type):
                    continue
                existing = shared_profiles.setdefault(profile.key, profile)
                if existing.raw_profile != profile.raw_profile:
                    raise ValueError(
                        f"conflicting shared {profile.kind} profile definitions for {profile.name!r} across "
                        f"the enforcement points of {appliance_group}: shared scope is one namespace")
                for referrer in point_referrers.get(profile.key, []):
                    if referrer not in referrers.setdefault(profile.key, []):
                        referrers[profile.key].append(referrer)
            for group in build.groups:
                if is_shared_scope(group.namespace_type):
                    shared_groups.setdefault((group.name, str(group.namespace_type), group.namespace_value), group)
        for fact in decryption_facts.values():
            fact["decryption_rulebase_collected"] = decryption_collected
        profiles, groups = replace_security_profiles(
            appliance_group, list(shared_profiles.values()), list(shared_groups.values()),
            referrers, reach, resolved, decryption_facts, decryption_collected,
            # A SHARED-SCOPED PROFILE HAS NO CUSTOM CATEGORY IN SCOPE - measured, its
            # Categories grid carries none - so the category list is passed for completeness
            # and `categories_in_scope` returns {} for every row this pass writes.
            UrlFilteringContext(
                catalogue=tuple(catalogue), collected=catalogue_collected,
                categories=list(shared_categories.values())))
        categories = replace_custom_url_categories(
            appliance_group, list(shared_categories.values()), category_referrers)
        issues = issues + _unresolved_category_issues(unresolved_categories)
        replace_normalization_issues(appliance_group, _own_issues(appliance_group, issues), kinds=ISSUE_KINDS)
    return {"security_profiles": len(profiles), "security_profile_groups": len(groups),
            "custom_url_categories": len(categories), "issues": len(issues)}


# --------------------------------------------------------------------------------------------
# Which threat profiles actually reach a rule
# --------------------------------------------------------------------------------------------

#: The config element names for the three types PAN-POL-008 asserts, mapped to the columns they
#: set. These are PAN-OS's own names, the same vocabulary `profile-setting/profiles` uses and the
#: same keys `SecurityProfileGroup.members` is keyed by, so no translation table is needed.
PROFILE_COVERAGE_COLUMNS = {
    "virus": "has_antivirus_profile",
    "spyware": "has_spyware_profile",
    "vulnerability": "has_vulnerability_profile",
    # THE FOURTH KIND, added for PAN-POL-020 (security-policy). The resolver already computed it
    # - `profile_types_in_force` reads every element the rule's own `profile-setting/profiles`
    # names and every key of the group's `members` - and this dict was what stopped it reaching a
    # column. PAN-POL-008 excludes URL filtering BY NAME and PAN-POL-020 asserts it, so the
    # fourth column belongs to that control and to no other.
    "url-filtering": "has_url_filtering_profile",
}

#: The three kinds `threat_profile_kinds_in_force` counts, and URL filtering is NOT one of them:
#: PAN-POL-008 names antivirus, anti-spyware and vulnerability protection and excludes site
#: inspection, which PAN-POL-020 asserts separately. A tuple rather than a slice of the dict
#: above, so adding a fifth coverage column cannot silently change what the count means.
THREAT_PROFILE_KIND_COLUMNS = (
    "has_antivirus_profile", "has_spyware_profile", "has_vulnerability_profile")


def url_inspection_posture(rule, *, has_url_filtering: bool) -> str:
    """Which of three site-inspection states one rule is in - PAN-POL-020's severity axis.

    `none` where no URL filtering profile is in force by either route. Otherwise the rule's OWN
    `category` list decides: a rule that names categories is matching on a subset and is
    therefore excusing everything outside it from the profile that is bound, which is the middle
    state the control grades at its own rank.

    WHAT THIS CANNOT TELL APART, and it is the control's own open question rather than a defect
    here: an unrecorded exception from a DELIBERATE, bounded one. PAN-OS holds a profile binding
    and a category list and no field for a reason, an owner or an expiry date.

    Returns one of the three literals and never the empty string: empty means NO PASS HAS RUN,
    and this function having run is the opposite of that.
    """
    if not has_url_filtering:
        return SecurityRule.URL_POSTURE_NONE
    if any(str(row.value or "").strip() for row in rule.securityrulecategorys.all()):
        return SecurityRule.URL_POSTURE_EXCEPTION_UNRECORDED
    return SecurityRule.URL_POSTURE_IN_FORCE


def profile_types_in_force(rule, groups_by_name: dict[str, list]) -> set[str]:
    """Every profile type protecting `rule`, from its own profiles AND through its group.

    A rule names either individual profiles or one profile group. The group has to be RESOLVED -
    looked up by name, by scope, and read for what it actually contains - because a group that
    names nothing protects nothing. The lab's `default` group is exactly that, and 113 rules
    point at it.
    """
    types: set[str] = set()
    for direct in rule.securityruleprofiles.all():
        if direct.profile_type:
            types.add(direct.profile_type)
    for reference in rule.securityruleprofilegroups.all():
        group = effective_in_scope_order(
            reference.value, groups_by_name, "security profile group")
        if group is not None:
            types.update(group.members or {})
    return types


def profile_names_in_force(rule, groups_by_name: dict[str, list]) -> dict[str, str]:
    """{profile type: name} for `rule`, from its own profiles AND through its group.

    The sibling of `profile_types_in_force`, which answers only WHETHER a type is covered.
    PAN-AVW-003 needs the profile ITSELF - a rule can name a WildFire analysis profile that
    sends nothing, which is indistinguishable from a good one until you read its rules.

    A direct profile beats the group: PAN-OS takes one or the other per rule, and a rule that
    names both is resolved toward what it names explicitly.
    """
    names: dict[str, str] = {}
    for reference in rule.securityruleprofilegroups.all():
        group = effective_in_scope_order(
            reference.value, groups_by_name, "security profile group")
        if group is None:
            continue
        for profile_type, members in (group.members or {}).items():
            if members:
                names[profile_type] = members[0]
    for direct in rule.securityruleprofiles.all():
        if direct.profile_type and direct.value:
            names[direct.profile_type] = direct.value
    return names


def wildfire_analysis_verdict(rule, groups_by_name, profiles_by_name) -> tuple:
    """(submits_all, detail) for one rule. PAN-AVW-003's whole question.

    THREE OUTCOMES, and keeping them apart is the point - they have different fixes:

        None   no WildFire analysis profile reaches this rule at all. Attach one.
        False  one does and it does not send every file type. Fix the profile.
        True   one does and it does.

    The profile is RESOLVED by name and scope, not merely named: a rule pointing at a group
    that names a profile which does not exist in scope is protected by nothing, and so is a
    rule whose group names no WildFire profile at all. The lab's `default` group is that
    second case for every profile type, which is why this is resolved rather than assumed.
    """
    name = profile_names_in_force(rule, groups_by_name).get(
        SecurityProfile.KIND_WILDFIRE_ANALYSIS)
    if not name:
        return None, "no WildFire analysis profile is in force on this rule"
    profile = effective_in_scope_order(
        name, profiles_by_name, "wildfire analysis profile")
    if profile is None:
        return None, f"names WildFire analysis profile {name!r}, which resolves to nothing"
    gaps = profile.wildfire_coverage_gaps
    if not gaps:
        return True, ""
    return False, f"{name}: {'; '.join(gaps)}"[:255]


def _severity_verdict_for_rule(profile) -> tuple[bool, str]:
    """Does this profile block critical AND high? PAN-SPY-001 / PAN-VLN-001, per rule.

    AN EXCEPTION CAN UNDO A RULE SET THAT PASSED, which is why this reads the per-signature
    exceptions as well as the severity verdicts: the exception's action set is the SAME EIGHT as a
    profile rule's, measured at the field's own position, so one entry at `allow` or `alert` hands
    a signature back after every rule of the profile has stopped it.

    ONLY THE TWO VALUES THAT ARE KNOWN TO DELIVER THE SESSION count here. An exception at the
    literal `default` does NOT fail the verdict: `default` is a POINTER to the signature's own
    content action, its resolution is content-supplied and rendered only by the device's own
    dialog, and no read a collector issues carries it - so failing on it would assert something
    nothing read. Those rows are findable through
    `SecurityProfileThreatException.undecided_without_resolution`, and PAN-SPY-005 reports the
    exception's EXISTENCE regardless.

    BOTH THREAT-RULE KINDS, deliberately, rather than a `kind` switch: a vulnerability profile
    with an `alert` exception leaves the signature un-stopped for exactly the same reason. The
    direction is stricter than the previous reading, which is the firing direction.
    """
    gaps = [f"{severity}: {detail}" for severity, blocked, detail in (
        ("critical", profile.critical_blocked, profile.critical_detail),
        ("high", profile.high_blocked, profile.high_detail)) if blocked is False]
    handed_back = profile.exceptions_handing_signatures_back
    if handed_back:
        gaps.append("exception hands a signature back on threat "
                    f"{', '.join(handed_back)}")
    return (not gaps), "; ".join(gaps)


def _exceptions_verdict_for_rule(profile) -> tuple[bool, str]:
    """PAN-SPY-005 / PAN-VLN-004, per rule. Counts EVERY exception surface, as the column does."""
    count = profile.threat_exception_count
    if not count:
        return True, ""
    return False, f"{count} exception(s): {profile.exception_detail}"


def _inline_verdict_for_rule(profile) -> tuple[bool, str]:
    """PAN-SPY-004 / PAN-VLN-003, per rule."""
    not_blocking = profile.inline_detectors_not_blocking
    if not not_blocking:
        return True, ""
    return False, f"inline detectors not blocking: {', '.join(not_blocking)}"


def _inline_switch_verdict_for_rule(profile) -> tuple[bool, str]:
    """PAN-VLN-003's FIRST HALF, per rule: is the real-time analysis switched on at all?

    SEPARATE FROM `_inline_verdict_for_rule` AND NOT A STRICTER VERSION OF IT. That one reads the
    per-detector actions under `mica-engine-vulnerability-enabled`; this reads the profile's own
    `cloud-inline-analysis` switch, which is what decides whether those actions are in effect or
    merely stored. A profile with every detector at reset-both and the switch off satisfies the
    detector assertion and inspects nothing in real time, which is why stage 3 splits the control
    in two and why this is a twelfth assertion rather than a condition folded into the eleventh.
    """
    if profile.inline_cloud_analysis_enabled:
        return True, ""
    return False, ("the profile-wide real-time cloud analysis switch is off, so the per-detector "
                   "actions are stored and not in effect")


def _dns_sinkhole_verdict_for_rule(profile) -> tuple[bool, str]:
    """PAN-SPY-002, per rule."""
    if profile.dns_sinkholes_malicious_queries:
        return True, ""
    return False, profile.dns_sinkhole_detail


def _dns_categories_verdict_for_rule(profile) -> tuple[bool, str]:
    """PAN-SPY-003, per rule."""
    if profile.dns_security_categories_enforced:
        return True, ""
    return False, profile.dns_security_category_detail


def _antivirus_malware_verdict_for_rule(profile) -> tuple[bool, str]:
    """PAN-AVW-001, per rule. FOUR independent ways an antivirus profile lets malware through.

    The decoder has three action columns that resolve independently - Signature, WildFire
    Signature, WildFire Inline ML - and the profile's `application` node overrides all three
    per application. A profile hardened in one column delivers everything the others catch,
    which is what made this control's first version wrong.
    """
    gaps = []
    if profile.non_blocking_decoders:
        gaps.append(f"signature action allows on {', '.join(profile.non_blocking_decoders)}")
    if profile.non_blocking_wildfire_decoders:
        gaps.append("WildFire signature action allows on "
                    f"{', '.join(profile.non_blocking_wildfire_decoders)}")
    if profile.non_blocking_mlav_decoders:
        gaps.append("WildFire inline ML action allows on "
                    f"{', '.join(profile.non_blocking_mlav_decoders)}")
    if profile.non_blocking_application_overrides:
        gaps.append("application exceptions override the decoder for "
                    f"{', '.join(profile.non_blocking_application_overrides)}")
    return (not gaps), "; ".join(gaps)


def _antivirus_ml_verdict_for_rule(profile) -> tuple[bool, str]:
    """PAN-AVW-002, per rule. `enable(alert-only)` RUNS a model and lets the file through."""
    not_blocking = profile.non_blocking_ml_models
    if not not_blocking:
        return True, ""
    return False, f"inline ML models not blocking: {', '.join(not_blocking)}"


#: assertion -> (profile kind, verdict function). The ONE place an assertion is tied to what
#: it reads, so adding a tenth is a row here plus a constant on the model.
_V = SecurityRuleProfileVerdict
RULE_PROFILE_ASSERTIONS = {
    _V.ANTIVIRUS_BLOCKS_MALWARE: (SecurityProfile.KIND_VIRUS,
                                  _antivirus_malware_verdict_for_rule),
    _V.ANTIVIRUS_INLINE_ML: (SecurityProfile.KIND_VIRUS, _antivirus_ml_verdict_for_rule),
    _V.SPYWARE_SEVERITIES: (SecurityProfile.KIND_SPYWARE, _severity_verdict_for_rule),
    _V.SPYWARE_DNS_SINKHOLE: (SecurityProfile.KIND_SPYWARE, _dns_sinkhole_verdict_for_rule),
    _V.SPYWARE_DNS_CATEGORIES: (SecurityProfile.KIND_SPYWARE, _dns_categories_verdict_for_rule),
    _V.SPYWARE_INLINE: (SecurityProfile.KIND_SPYWARE, _inline_verdict_for_rule),
    _V.SPYWARE_EXCEPTIONS: (SecurityProfile.KIND_SPYWARE, _exceptions_verdict_for_rule),
    _V.VULNERABILITY_SEVERITIES: (SecurityProfile.KIND_VULNERABILITY, _severity_verdict_for_rule),
    _V.VULNERABILITY_BRUTE_FORCE: (
        SecurityProfile.KIND_VULNERABILITY,
        lambda profile: (True, "") if profile.brute_force_blocked_by_source
        else (False, profile.brute_force_detail)),
    _V.VULNERABILITY_INLINE: (SecurityProfile.KIND_VULNERABILITY, _inline_verdict_for_rule),
    _V.VULNERABILITY_EXCEPTIONS: (
        SecurityProfile.KIND_VULNERABILITY, _exceptions_verdict_for_rule),
    _V.VULNERABILITY_INLINE_ENABLED: (
        SecurityProfile.KIND_VULNERABILITY, _inline_switch_verdict_for_rule),
}


#: assertion -> the profile property holding the value that assertion's SEVERITY GRADING varies
#: with. Separate from the table above rather than a third element of it, because only three of
#: the eleven assertions have a grading and a sentinel on the other eight would read as a value
#: nobody declared.
#:
#: Each property is a computation over rows the profile already stores - the per-severity verdicts,
#: the DNS source collection, the engine collection - so none of them costs a read or a column.
RULE_PROFILE_GRADINGS = {
    _V.SPYWARE_SEVERITIES: lambda profile: profile.worst_unstopped_severity,
    _V.SPYWARE_DNS_SINKHOLE: lambda profile: profile.dns_content_list_action,
    _V.SPYWARE_INLINE: lambda profile: profile.worst_inline_detector_action,
    # THE THREE VULNERABILITY AXES stage 3 grades PAN-VLN-001, -003 and -004 on. Each reads a
    # property or column the profile already holds - the per-band verdicts' own weakest action,
    # the engine rows, and the exemption classification - so none of them costs a read, a column
    # on the rule, or a second walk.
    #
    # THE SEVERITY AXIS IS AN ACTION AND THE SPYWARE ONE IS A BAND, over the same satellite and
    # the same control shape. Not a mistake in either: PAN-SPY-001 grades on WHICH BAND is left
    # un-stopped and PAN-VLN-001 on WHAT THE PROFILE DOES about critical and high, and the two
    # stage 3 records say so in those words.
    _V.VULNERABILITY_SEVERITIES: lambda profile: profile.weakest_assessed_severity_action,
    _V.VULNERABILITY_INLINE: lambda profile: profile.worst_inline_detector_action,
    _V.VULNERABILITY_EXCEPTIONS: lambda profile: profile.widest_exemption_surface,
}


def profile_is_resolved(rule, groups_by_name, profiles_by_kind_and_name, kind: str) -> bool:
    """Did this rule's binding of one profile KIND resolve to a definition the store holds?

    THE THIRD ATTACHMENT STATE - see `SecurityRule.spyware_profile_resolved`, whose comment is
    the argument. A rule binding a name through a group whose key for this kind names a profile
    that does not exist in scope answers False here and True on `has_<kind>_profile`, and the two
    together are what separate "repair the profile" from "attach one".

    Resolution is by name AND scope, exactly as the verdict pass resolves it, so this cannot
    disagree with the verdict rows written beside it.

    KIND-PARAMETERISED SINCE 2026-10-30, when the vulnerability domain needed the same question.
    It was spyware-only and a copy for the second kind would have been a second resolution free
    to drift from the first - which is the whole hazard this column exists to close.
    """
    name = profile_names_in_force(rule, groups_by_name).get(kind)
    if not name:
        return False
    return effective_in_scope_order(
        name, profiles_by_kind_and_name.get(kind, {}), f"{kind} profile") is not None


def spyware_profile_is_resolved(rule, groups_by_name, profiles_by_kind_and_name) -> bool:
    """The anti-spyware case of `profile_is_resolved`. PAN-SPY-001 to -005.

    Kept as its own name because the suite and the coverage pass already call it; the body moved
    to the generic above rather than being duplicated for the vulnerability kind.
    """
    return profile_is_resolved(rule, groups_by_name, profiles_by_kind_and_name,
                               SecurityProfile.KIND_SPYWARE)


def vulnerability_profile_is_resolved(rule, groups_by_name, profiles_by_kind_and_name) -> bool:
    """The vulnerability case of `profile_is_resolved`. PAN-VLN-004's applicability test.

    THE POLARITY OF ITS USE IS THE OPPOSITE OF THE SPYWARE COLUMN'S and the difference matters:
    PAN-VLN-004 clauses `equals true`, so a False here EXCLUDES the rule from that control rather
    than reporting it. What keeps that safe is `SecurityRule.vulnerability_verdict_written`, which
    carries no applicability clause - see both columns' comments.
    """
    return profile_is_resolved(rule, groups_by_name, profiles_by_kind_and_name,
                               SecurityProfile.KIND_VULNERABILITY)


def rule_profile_verdicts(rule, groups_by_name, profiles_by_kind_and_name) -> list[tuple]:
    """(assertion, profile_name, satisfied, detail, grading_value) for every assertion, ONE rule.

    A row is written for every assertion even when no profile reaches the rule, with
    `satisfied` NULL - so "this rule makes no claim" is a stored fact with a reason rather
    than a missing row that could equally mean nobody has normalized yet.

    The profile is RESOLVED by name and scope, exactly as PAN-AVW-003 resolves its own: a rule
    whose group names a profile that does not exist in scope is protected by nothing, and so is
    a rule whose group names no profile of that kind. The lab's `default` group is the second
    case for every kind.
    """
    names = profile_names_in_force(rule, groups_by_name)
    resolved: dict[str, object] = {}
    reasons: dict[str, str] = {}
    for kind in (SecurityProfile.KIND_VIRUS, SecurityProfile.KIND_SPYWARE,
                 SecurityProfile.KIND_VULNERABILITY):
        name = names.get(kind)
        if not name:
            reasons[kind] = f"no {kind} profile is in force on this rule"
            continue
        profile = effective_in_scope_order(
            name, profiles_by_kind_and_name.get(kind, {}), f"{kind} profile")
        if profile is None:
            reasons[kind] = f"names {kind} profile {name!r}, which resolves to nothing"
            continue
        resolved[kind] = profile

    rows = []
    for assertion, (kind, verdict) in RULE_PROFILE_ASSERTIONS.items():
        profile = resolved.get(kind)
        grading = RULE_PROFILE_GRADINGS.get(assertion)
        if profile is None:
            # NO GRADED VALUE on a verdict whose profile did not resolve. There is nothing to
            # name, and naming one would hand the grading a severity it has not earned; the
            # finding is still raised, because a NULL `satisfied` fires.
            rows.append((assertion, names.get(kind, ""), None, reasons.get(kind, "")[:255], ""))
            continue
        satisfied, detail = verdict(profile)
        rows.append((assertion, profile.name, satisfied,
                     (detail if not satisfied else "")[:255],
                     (grading(profile) if grading else "")[:32]))
    return rows


def normalize_security_rule_profile_coverage(enforcement_point: EnforcementPoint) -> dict:
    """Set each rule's profile-coverage columns. Runs AFTER the profile groups are normalized.

    A separate pass rather than part of rule normalization, because the groups it reads are
    written later in the refresh - rules at flows.py normalize before profiles do. Computing
    this inline would read the PREVIOUS run's groups, or none at all on a first collection,
    and be wrong in a way nothing would report.
    """
    groups_by_name: dict[str, list] = {}
    owner = Q(enforcement_point=enforcement_point)
    if enforcement_point.appliance_group_id:
        owner = owner | Q(appliance_group_id=enforcement_point.appliance_group_id)
    for group in SecurityProfileGroup.objects.filter(owner):
        groups_by_name.setdefault(group.name, []).append(group)

    # The WildFire analysis profiles reachable from here, by name, for the same scope
    # resolution the groups get. Prefetched because the verdict reads each one's rules.
    profiles_by_name: dict[str, list] = {}
    for profile in SecurityProfile.objects.filter(
            owner, kind=SecurityProfile.KIND_WILDFIRE_ANALYSIS).prefetch_related(
            "wildfire_rules"):
        profiles_by_name.setdefault(profile.name, []).append(profile)

    # The anti-spyware and vulnerability profiles, same resolution, for the nine per-rule
    # assertions. Every satellite a verdict reads is prefetched here rather than per rule:
    # without this the pass issues a handful of queries for each of a thousand rules.
    profiles_by_kind_and_name: dict[str, dict[str, list]] = {}
    for profile in SecurityProfile.objects.filter(
            owner, kind__in=(SecurityProfile.KIND_VIRUS,
                             SecurityProfile.KIND_SPYWARE,
                             SecurityProfile.KIND_VULNERABILITY)).prefetch_related(
            "severity_verdicts", "category_verdicts", "inline_detectors",
            "dns_signature_sources", "decoders", "ml_models", "application_overrides",
            # The per-signature exceptions the severity verdict and the engine grading read. Not
            # prefetching one of these turns a handful of queries into a handful per rule.
            "threat_exceptions"):
        profiles_by_kind_and_name.setdefault(profile.kind, {}).setdefault(
            profile.name, []).append(profile)

    updated = 0
    counts = {column: 0 for column in PROFILE_COVERAGE_COLUMNS.values()}
    counts["wildfire_analysis_gap"] = 0
    counts["profile_verdict_failures"] = 0
    counts["spyware_profile_unresolved"] = 0
    counts["vulnerability_profile_unresolved"] = 0
    counts["threat_profile_kinds_missing"] = 0
    verdict_rows: list[SecurityRuleProfileVerdict] = []
    # `securityrulecategorys` is prefetched for `url_inspection_posture`: without it the posture
    # costs one query per rule, which on this lab is a thousand.
    rules = (SecurityRule.objects.filter(enforcement_point=enforcement_point)
             .prefetch_related("securityruleprofiles", "securityruleprofilegroups",
                               "securityrulecategorys"))
    for rule in rules:
        types = profile_types_in_force(rule, groups_by_name)
        changed = []
        for element, column in PROFILE_COVERAGE_COLUMNS.items():
            value = element in types
            if value:
                counts[column] += 1
            if getattr(rule, column) != value:
                setattr(rule, column, value)
                changed.append(column)
        # AFTER the coverage loop above, which has just set the four booleans on `rule` in
        # memory - so these two read this run's answer and not the previous pass's.
        kinds = sum(1 for column in THREAT_PROFILE_KIND_COLUMNS if getattr(rule, column))
        if rule.threat_profile_kinds_in_force != kinds:
            rule.threat_profile_kinds_in_force = kinds
            changed.append("threat_profile_kinds_in_force")
        posture = url_inspection_posture(
            rule, has_url_filtering=rule.has_url_filtering_profile)
        if rule.url_inspection_posture != posture:
            rule.url_inspection_posture = posture
            changed.append("url_inspection_posture")
        counts["threat_profile_kinds_missing"] += 3 - kinds

        resolved_spyware = spyware_profile_is_resolved(
            rule, groups_by_name, profiles_by_kind_and_name)
        if rule.spyware_profile_resolved != resolved_spyware:
            rule.spyware_profile_resolved = resolved_spyware
            changed.append("spyware_profile_resolved")
        if not resolved_spyware:
            counts["spyware_profile_unresolved"] += 1
        resolved_vulnerability = vulnerability_profile_is_resolved(
            rule, groups_by_name, profiles_by_kind_and_name)
        if rule.vulnerability_profile_resolved != resolved_vulnerability:
            rule.vulnerability_profile_resolved = resolved_vulnerability
            changed.append("vulnerability_profile_resolved")
        if not resolved_vulnerability:
            counts["vulnerability_profile_unresolved"] += 1
        # SET UNCONDITIONALLY TRUE FOR EVERY RULE THIS PASS REACHES, because the verdict rows are
        # written below for every assertion including the no-profile case. It is not "a profile
        # resolved" and not "the verdict passed" - it is "somebody looked", and the only thing it
        # can be False on is a rule the pass has never run over: one collected before the column
        # existed, or a refresh that failed between rule normalization and this pass.
        if not rule.vulnerability_verdict_written:
            rule.vulnerability_verdict_written = True
            changed.append("vulnerability_verdict_written")
        submits_all, detail = wildfire_analysis_verdict(
            rule, groups_by_name, profiles_by_name)
        if submits_all is not True:
            counts["wildfire_analysis_gap"] += 1
        if rule.wildfire_analysis_submits_all != submits_all:
            rule.wildfire_analysis_submits_all = submits_all
            changed.append("wildfire_analysis_submits_all")
        if rule.wildfire_analysis_detail != detail:
            rule.wildfire_analysis_detail = detail
            changed.append("wildfire_analysis_detail")
        if changed:
            rule.save(update_fields=changed)
            updated += 1
        for assertion, profile_name, satisfied, detail, grading in rule_profile_verdicts(
                rule, groups_by_name, profiles_by_kind_and_name):
            verdict_rows.append(SecurityRuleProfileVerdict(
                security_rule=rule, assertion=assertion, profile_name=profile_name,
                satisfied=satisfied, detail=detail, grading_value=grading))
            if satisfied is False:
                counts["profile_verdict_failures"] += 1

    # REPLACED WHOLESALE, not updated in place: a verdict is derived from the profile set as
    # it is now, and a rule whose profile was detached must lose its rows rather than keep a
    # stale True. Same reasoning as the profile satellites being rebuilt on each collection.
    SecurityRuleProfileVerdict.objects.filter(
        security_rule__enforcement_point=enforcement_point).delete()
    SecurityRuleProfileVerdict.objects.bulk_create(verdict_rows, batch_size=2000)
    counts["profile_verdicts"] = len(verdict_rows)
    return {"rules": rules.count(), "updated": updated, **counts}
