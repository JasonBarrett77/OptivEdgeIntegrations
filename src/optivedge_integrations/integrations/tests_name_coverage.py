"""The name-coverage cross-check: does a name appear where the referrer walk never looks?

A THIRD TEST MODULE, beside `tests.py` and `tests_security_profiles.py`, for the reason the
second one exists: this subject's tests are about one small module and about a defect in another
that they must NOT fix, and that argument reads badly buried at line 9,000 of a 20,000-line file.

THE CENTRAL TEST HERE USED TO PROVE A BUG WAS STILL PRESENT, and the bug is now fixed.
`authentication._referenced_names` called `str(m)` on each member of a member list, so a member
pushed from a Panorama template arrived as `{"#text": "oep-prof-ldap", "@loc": "tpl-core"}` and
was filed under the dict's repr; the profile then reported `referrer_count = 0` while an
authentication sequence named it, and PAN-AUTH-025's remediation is "delete the profile". The
reader was left alone on purpose so that the coverage check could be proved against a live
instance. Jason took the fix on 2026-12-10 (P641a) and it covers all fourteen readers of the
member shape, so there is no shape the reader still gets wrong to swap in.

So this module took the SECOND of the two courses its own note offered - "retire the assertion
and keep the rest". Three tests changed:

  - `test_a_template_pushed_sequence_member_is_reported` became
    `test_a_template_pushed_sequence_member_is_now_fully_accounted_for`. It asserts the
    OPPOSITE of what it used to: the pushed member resolves, the profile reports its referrer,
    and NO coverage row is raised. It is now a regression test for the fix, and it fails if
    either reader regresses - which is the same protection, pointed the other way.
  - `test_the_rows_are_replaced_rather_than_accumulated` and
    `test_it_changes_no_column_any_control_reads` moved to the unaccounted-leaf fixture that
    `test_an_unexpected_leaf_holding_the_name_is_reported` already uses, because a fixture that
    no longer fires would have left both of them passing vacuously.

THE CHECK'S CONTRACT NEVER DEPENDED ON THAT BUG, which is why this was a fixture swap and not a
redesign: it reports a name appearing where the referrer walk does not look, whatever the reason
it does not look there. `some-future-feature/login-profile` - a key no referrer set knows -
exercises exactly that, and does not have to be wrong about anything to do it.
"""

from __future__ import annotations

from django.test import TestCase
from django.utils import timezone

from optivedge_integrations.integrations.models import (
    Appliance, ApplianceGroup, AuthenticationProfile, ManagementStation, NormalizationIssue,
    Snapshot)
from optivedge_integrations.integrations.platforms.pan_os.normalization.authentication import (
    find_references, normalize_authentication_profiles)
from optivedge_integrations.integrations.platforms.pan_os.normalization.authentication_sequences import (
    normalize_authentication_sequences)
from optivedge_integrations.integrations.platforms.pan_os.normalization.name_coverage import (
    COVERAGE_SOURCE, name_paths, normalize_name_coverage)
from optivedge_integrations.integrations.platforms.pan_os.normalization.server_profiles import (
    normalize_server_profiles)


PROFILE = "oep-prof-ldap"
SEQUENCE = "oep-seq-admin"


class NameCoverageTests(TestCase):
    def setUp(self):
        self.station = ManagementStation.objects.create(
            station_type=ManagementStation.StationType.PAN_PANORAMA, hostname="pano.cov")
        self.group = ApplianceGroup.objects.create(
            management_station=self.station, name="g-cov",
            group_type=ApplianceGroup.TYPE_STANDALONE)
        self.appliance = Appliance.objects.create(
            management_station=self.station, appliance_group=self.group,
            serial_number="S-COV", hostname="fw-cov")

    def _normalize(self, *, shared=None, device=None):
        """Write a merged snapshot and run the four normalizers in the order flows declares.

        Name coverage LAST, because it builds its name set from the rows the other three write.
        """
        config = {
            "shared": dict(shared or {}),
            "devices": {"entry": [{"@name": "localhost.localdomain", **(device or {})}]},
        }
        Snapshot.objects.create(
            management_station=self.station, appliance=self.appliance,
            source_type="show_merged_config", collected_at=timezone.now(),
            payload={"config": config})
        normalize_authentication_profiles(self.appliance)
        normalize_authentication_sequences(self.appliance)
        normalize_server_profiles(self.appliance)
        return normalize_name_coverage(self.appliance)

    def _issues(self):
        return list(NormalizationIssue.objects.filter(
            appliance=self.appliance, source=COVERAGE_SOURCE).order_by("kind", "name"))

    @staticmethod
    def _unaccounted_leaf():
        """A profile named under a key NO referrer set knows about.

        The fixture for every test here that needs a coverage row to exist. It fires for the
        check's actual reason - a name at a path the referrer walk does not visit - rather than
        because some reader is wrong, so it keeps firing after a reader is fixed. Not a real
        PAN-OS key, deliberately: the check must not depend on knowing the key.
        """
        return {
            "authentication-profile": {"entry": [{"@name": PROFILE}]},
            "some-future-feature": {"login-profile": PROFILE},
        }

    @staticmethod
    def _sequence_with(member):
        """A shared authentication profile named by a shared sequence, `member` as given."""
        return {
            "authentication-profile": {"entry": [{"@name": PROFILE,
                                                  "method": {"ldap": {"server-profile": "s"}}}]},
            "authentication-sequence": {"entry": [{"@name": SEQUENCE,
                                                   "authentication-profiles": {
                                                       "member": [member]}}]},
        }

    # ---------------------------------------------------------------- the acceptance test

    def test_a_template_pushed_sequence_member_is_now_fully_accounted_for(self):
        """WHAT THIS CHECK WAS BUILT TO DETECT, AFTER THE FIX - the same payload, asserted the
        other way round.

        Until 2026-12-10 this payload under-counted: `str()` of a pushed member is the dict's
        repr, so the reference was filed under a name no object has, the profile reported
        `referrer_count = 0` on a profile a sequence names, and this check raised a row saying
        where to look. P641a fixed every reader of the member shape, so now the reference
        resolves, the profile reports its referrer, and there is NOTHING unaccounted.

        Kept rather than deleted because it is the regression test for that fix at this level:
        it fails if either reader - the referrer walk or the coverage walk - stops agreeing
        about a pushed member. `tests.py::MemberReaderDecoratedShapeTests` covers the readers
        one by one; this covers the two of them meeting.
        """
        self._normalize(shared=self._sequence_with({"#text": PROFILE, "@loc": "tpl-core"}))

        profile = AuthenticationProfile.objects.get(appliance=self.appliance, name=PROFILE)
        self.assertEqual(profile.referrer_count, 1,
                         "a pushed member must resolve to the profile's name, not to the "
                         "repr of the dict carrying it")
        self.assertEqual(
            profile.referrer_paths,
            [f"/shared/authentication-sequence/entry[{SEQUENCE}]/authentication-profiles/member"])
        self.assertEqual(self._issues(), [],
                         "the path is accounted for now, so there is nothing to report")

    def test_the_two_walks_agree_about_a_pushed_member(self):
        """The subtraction is set difference over strings, so the two walks have to read a
        pushed member into the SAME name as well as the same path. Reading it two different
        ways would make the path look unaccounted and fire on a correctly-read reference."""
        config = {"shared": self._sequence_with({"#text": PROFILE, "@loc": "tpl-core"})}
        referrer_paths = {where for _vsys, name, where in find_references(config)
                          if name == PROFILE}
        self.assertEqual(referrer_paths, {
            f"/shared/authentication-sequence/entry[{SEQUENCE}]/authentication-profiles/member"})
        self.assertTrue(referrer_paths <= name_paths(config, {PROFILE})[PROFILE])

    def test_a_locally_defined_member_is_accounted_for(self):
        """The same configuration with a plain-string member, which the reader handles.

        Without this the acceptance test above proves only that the check fires, not that it
        fires on the right thing - a check that reported every member list would pass it.
        """
        self._normalize(shared=self._sequence_with(PROFILE))

        profile = AuthenticationProfile.objects.get(appliance=self.appliance, name=PROFILE)
        self.assertEqual(profile.referrer_count, 1)
        self.assertEqual(self._issues(), [])

    # ---------------------------------------------------------------- the walk itself

    def test_the_walk_spells_a_path_the_way_the_referrer_walk_does(self):
        """The subtraction is set difference over STRINGS, so one spelling difference would make
        every path look unaccounted and the check would fire on everything it saw.

        Asserted against `find_references` directly rather than through the normalizers, over
        both shapes it reports: a scalar binding leaf and a member list.
        """
        config = {
            "shared": {"authentication-profile": {"entry": [{"@name": PROFILE}]},
                       "authentication-sequence": {"entry": [{"@name": SEQUENCE,
                                                              "authentication-profiles": {
                                                                  "member": [PROFILE]}}]}},
            "mgt-config": {"users": {"entry": [{"@name": "admin",
                                                "authentication-profile": PROFILE}]}},
        }
        referrer_paths = {where for _vsys, name, where in find_references(config)
                          if name == PROFILE}
        walked = name_paths(config, {PROFILE})[PROFILE]

        self.assertEqual(referrer_paths, {
            "/mgt-config/users/entry[admin]/authentication-profile",
            f"/shared/authentication-sequence/entry[{SEQUENCE}]/authentication-profiles/member",
        })
        self.assertTrue(referrer_paths <= walked,
                        f"the walk must spell every referrer path identically; missing "
                        f"{sorted(referrer_paths - walked)}")

    def test_an_objects_own_definition_is_not_a_reference(self):
        """Being named where you are defined says nothing about who uses you.

        Measured on the lab 2026-12-09: a definition path built from the row's scope and vsys
        name instead of matched was wrong for every shape - the vsys prefix hangs off the device
        entry rather than being `/vsys/entry[...]`, and a server profile nests a kind segment -
        and 44 of pan-fw-111's 61 objects fired on their own definitions.
        """
        self._normalize(
            shared={"authentication-profile": {"entry": [{"@name": PROFILE}]}},
            device={"vsys": {"entry": [{"@name": "vsys1", "server-profile": {
                "ldap": {"entry": [{"@name": "oep-srv-ldap"}]}}}]}})
        self.assertEqual(self._issues(), [])

    def test_a_free_text_leaf_holding_the_name_is_suppressed(self):
        """An LDAP bind DN is somebody else's directory string and can never name a firewall
        object, so no referrer key set would ever account for it. The lab's only firing object on
        2026-12-09 was the authentication profile `asdf` on pan-fw-111, six paths, four of them
        exactly this."""
        self._normalize(shared={
            "authentication-profile": {"entry": [{"@name": PROFILE}]},
            "server-profile": {"ldap": {"entry": [{"@name": "dir", "bind-dn": PROFILE}]}},
        })
        self.assertEqual(self._issues(), [])

    def test_a_leaf_that_appears_twice_is_read_as_two_values(self):
        """A repeated leaf arrives as a BARE LIST of strings, and `scalar_value` of a list
        returns the list's repr - the same shape of blind spot `_referenced_names` has for a
        template-pushed member, which is the one this check must not inherit."""
        self._normalize(shared={
            "authentication-profile": {"entry": [{"@name": PROFILE}]},
            "some-future-feature": {"login-profile": [PROFILE, "other"]},
        })
        issues = self._issues()
        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0].raw_entry["unaccounted_paths"],
                         ["/shared/some-future-feature/login-profile"])

    def test_an_unexpected_leaf_holding_the_name_is_reported(self):
        """The general case, and the counterpart to the suppression above: a key nothing in the
        referrer set knows about, carrying the name as its value."""
        self._normalize(shared={
            "authentication-profile": {"entry": [{"@name": PROFILE}]},
            # Not a real PAN-OS key, deliberately: the check must not depend on knowing the key.
            "some-future-feature": {"login-profile": PROFILE},
        })
        issues = self._issues()
        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0].raw_entry["unaccounted_paths"],
                         ["/shared/some-future-feature/login-profile"])

    # ---------------------------------------------------------------- the record's own contract

    def test_the_rows_are_replaced_rather_than_accumulated(self):
        """Jason's loop depends on it, 2026-12-09: *"then I can update the normalization and
        derivation code accordingly, removing the COV finding before the artifacts are
        finalized."* A row that survived a renormalization could not be removed by fixing
        anything."""
        # ON THE UNACCOUNTED-LEAF FIXTURE, not on the pushed member this used to use: that
        # payload is accounted for since P641a, so this test would have passed with nothing
        # to replace.
        shared = self._unaccounted_leaf()
        self._normalize(shared=shared)
        self._normalize(shared=shared)
        self.assertEqual(len(self._issues()), 1)

        # And a clean payload clears them, which is what "removing the finding" means - the
        # same leaf, now named in the referrer set's reach, stands in for having fixed a walk.
        self._normalize(shared={"authentication-profile": {"entry": [{"@name": PROFILE}]}})
        self.assertEqual(self._issues(), [])

    def test_an_appliance_with_no_snapshot_clears_its_rows_and_reports_nothing(self):
        """The rows are deleted before the snapshot is looked for, so a row cannot outlive the
        configuration it was computed from."""
        counts = normalize_name_coverage(self.appliance)
        self.assertEqual(counts, {"name_coverage_issues": 0})
        self.assertEqual(self._issues(), [])

    def test_it_changes_no_column_any_control_reads(self):
        """A parallel signal, not a gate. Jason, 2026-12-09: an object with a coverage finding
        still gets its unused verdict presented."""
        self._normalize(shared=self._unaccounted_leaf())
        self.assertEqual(len(self._issues()), 1, "a row must exist, or this proves nothing")
        before = AuthenticationProfile.objects.get(appliance=self.appliance, name=PROFILE)
        fields = {f: getattr(before, f) for f in
                  ("referrer_count", "referrer_paths", "is_administrative")}
        normalize_name_coverage(self.appliance)
        after = AuthenticationProfile.objects.get(appliance=self.appliance, name=PROFILE)
        self.assertEqual({f: getattr(after, f) for f in fields}, fields)
