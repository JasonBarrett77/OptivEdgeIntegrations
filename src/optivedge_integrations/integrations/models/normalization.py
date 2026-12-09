"""Current normalization health.

Distinct from `IntegrationEvent`, and deliberately so. The event log records **what
happened** and is append-only; this records **what is currently wrong**, and is replaced
on every run exactly like the objects it describes.

That difference is the whole point. A health indicator has to clear itself when a clean
run happens — with an append-only log it never would, and answering "is anything wrong
right now?" would mean joining to the latest run per point, a query that gets slower as
history accumulates and runs on every page load. Replacing the rows per owner makes the
question an EXISTS.

Both are worth having. The event log answers "what happened during that sync"; this
answers "can I trust the data I am looking at".
"""

from __future__ import annotations

from django.core.exceptions import ValidationError
from django.db import models

from .base import TimestampedModel
from .collected import Appliance, ApplianceGroup, EnforcementPoint, ManagementStation


class NormalizationIssue(TimestampedModel):
    """One thing a normalization run could not establish about one object.

    IT OPENED "one object that could not be normalized cleanly", AND THAT IS NOW TOO NARROW —
    widened 2026-12-09. Every row written before that date was about a malformed or unreadable
    payload entry, and a reader who assumes that of every row will misread the newest kind:
    `pan_os/normalization/name_coverage.py` writes a row when an object's NAME appears in the
    merged configuration at a path the referrer walk does not account for. Those objects
    normalized perfectly — they exist downstream with every column populated — and what is
    incomplete is OUR ACCOUNTING for who references them. The payload is fine; our reader of it
    has a gap.

    So the invariant is the first line above and not the stronger one it replaced: a row says a
    run could not establish something, and `disposition` is what separates "the object is not
    there" from "the object is there and something about it is unverified". The second case was
    already the commoner one — `management_tls.py` and `server_profiles.py` both wrote
    `warning`/`kept` before this — so the opening line had been describing a subset of its own
    rows for some time.

    THE DISTINCTION MATTERS BECAUSE THE REMEDIATION DIFFERS COMPLETELY. A malformed entry is the
    customer's payload, or a reader that cannot parse it. A reference-accounting gap is fixed in
    THIS repository, by extending a referrer key set, and the row then disappears on the next
    renormalization of that appliance — which works only because these rows are replaced per
    owner rather than accumulated. `source` is what tells a consumer which kind of row it holds;
    see `name_coverage.COVERAGE_SOURCE`, which is also the clause the assessment control uses.

    Owned the same way the objects themselves are, so a run can replace an owner's issues
    in the same pass that replaces its objects and neither can go stale relative to the
    other. That means three owners, because the objects have three scopes:

        enforcement point   vsys-scoped work — rules, zones, address objects
        appliance group     shared-scoped work
        appliance           device-scoped work — interfaces, device configuration

    `appliance` was added last, when interfaces began normalizing for both members of an HA
    pair. Owning those issues by group would have had the second peer's run delete the
    first's, silently — and silence is the one outcome an issue record cannot afford.
    """

    class Severity(models.TextChoices):
        ERROR = "error", "Error"
        WARNING = "warning", "Warning"

    class Disposition(models.TextChoices):
        SKIPPED = "skipped", "Skipped"
        KEPT = "kept", "Kept"

    management_station = models.ForeignKey(
        ManagementStation,
        on_delete=models.CASCADE,
        related_name="normalization_issues",
    )
    enforcement_point = models.ForeignKey(
        EnforcementPoint,
        on_delete=models.CASCADE,
        related_name="normalization_issues",
        null=True,
        blank=True,
    )
    appliance_group = models.ForeignKey(
        ApplianceGroup,
        on_delete=models.CASCADE,
        related_name="normalization_issues",
        null=True,
        blank=True,
    )
    appliance = models.ForeignKey(
        Appliance,
        on_delete=models.CASCADE,
        related_name="normalization_issues",
        null=True,
        blank=True,
    )

    #: What kind of object - "address object", "address group", "region".
    #: "address object", "address group", "region", "security rule".
    kind = models.CharField(max_length=64)
    #: Empty when the entry had no @name; that is itself the problem.
    name = models.CharField(max_length=255, blank=True)

    #: Whether the state should be possible. See PolicyObjectIssue for why this is
    #: independent of disposition: a duplicate is an error that is nonetheless kept.
    severity = models.CharField(max_length=16, choices=Severity.choices)
    #: What was actually done - whether the object exists downstream or not.
    disposition = models.CharField(max_length=16, choices=Disposition.choices)

    reason = models.TextField()

    #: For a rule failure: the object name it could not resolve. Empty otherwise.
    related_object_name = models.CharField(max_length=255, blank=True)
    #: True when this issue is a CONSEQUENCE of another issue in the same run - a rule
    #: failing because an object it references failed to normalize.
    #:
    #: Computed at write time, when both sets are in hand, and safe to store because these
    #: rows are replaced every run rather than accumulated. Without it a report counts
    #: 1,301 errors where there is one cause and 1,300 symptoms, and points at the
    #: symptoms - which is exactly how a one-object fault took several rounds to find.
    is_consequent = models.BooleanField(default=False)
    #: Which payload node and which read it came from, for locating it by hand.
    node = models.CharField(max_length=64, blank=True)
    source = models.CharField(max_length=64, blank=True)
    #: The offending entry, because a name and a reason rarely explain a payload problem.
    raw_entry = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ["severity", "kind", "name", "id"]
        indexes = [
            # The health indicator asks only "does a row exist"; these keep that cheap.
            models.Index(fields=["management_station", "severity"]),
            models.Index(fields=["management_station", "severity", "is_consequent"]),
            models.Index(fields=["enforcement_point", "severity"]),
            models.Index(fields=["appliance_group", "severity"]),
            models.Index(fields=["appliance", "severity"]),
        ]

    def __str__(self) -> str:
        return f"{self.severity}: {self.kind} {self.name or '(unnamed)'}"

    @property
    def owner(self):
        return self.enforcement_point or self.appliance_group or self.appliance

    def clean(self) -> None:
        owner_count = (
            int(self.enforcement_point_id is not None)
            + int(self.appliance_group_id is not None)
            + int(self.appliance_id is not None)
        )
        if owner_count != 1:
            raise ValidationError(
                "A normalization issue belongs to exactly one owner: the enforcement point "
                "whose vsys-scoped work produced it, the appliance group whose shared-scoped "
                "work did, or the appliance whose device-scoped work did."
            )
