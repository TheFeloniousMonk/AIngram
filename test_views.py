"""Run: python -m unittest test_views -v

Step 5: decay in the read path, salience ranking, and the boot budget on a seeded log.
"""

import random
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import aingram_admin as admin
import aingram_core as core
import aingram_service as svc
from aingram_policy import load_policy

HERE = Path(__file__).parent
NOW = datetime(2026, 11, 1, 12, 0, tzinfo=timezone.utc)
DAY = timedelta(days=1)


class Views(unittest.TestCase):
    def setUp(self):
        self.conn = core.connect(":memory:")
        self.addCleanup(self.conn.close)
        self.policy = load_policy(HERE / "policy.example.yaml")
        core.add_key(self.conn, key_id="k_brain", voice="brain")
        core.add_key(self.conn, key_id="k_code", voice="code")

    def write(self, key="k_brain", when=NOW, **kw):
        kw.setdefault("subject", "misc")
        kw.setdefault("kind", "fact")
        kw.setdefault("excerpt", "x")
        kw.setdefault("body", "the memory")
        return svc.write(self.conn, self.policy, key, now=when, **kw)["id"]

    def boot(self, voice="brain", when=NOW):
        return svc.boot(self.conn, self.policy, voice, now=when)


class Decay(Views):
    def test_faded_entries_leave_the_tail(self):
        # Breadcrumbs have a 30-day half-life; fade_below 0.25 is two half-lives.
        old = self.write(kind="breadcrumb", excerpt="old thread", when=NOW - 61 * DAY)
        fresh = self.write(kind="breadcrumb", excerpt="new thread", when=NOW - 59 * DAY)
        tail = [h["id"] for h in self.boot()["recent"]]
        self.assertIn(fresh, tail)
        self.assertNotIn(old, tail)

    def test_pinned_entries_never_fade(self):
        core_id = self.write(subject="self/name", excerpt="who I am", pinned=True, when=NOW - 3000 * DAY)
        self.assertEqual([c["id"] for c in self.boot()["core"]], [core_id])

    def test_reading_brings_a_faded_entry_back(self):
        old = self.write(kind="breadcrumb", excerpt="old thread", when=NOW - 100 * DAY)
        self.assertNotIn(old, [h["id"] for h in self.boot()["recent"]])
        got = svc.read(self.conn, self.policy, "brain", old, now=NOW)
        self.assertLess(got["salience"], self.policy.fade_below)  # as it stood before this read
        self.assertIn(old, [h["id"] for h in self.boot()["recent"]])
        self.assertEqual(svc.read(self.conn, self.policy, "brain", old, now=NOW)["salience"], 1.0)

    def test_citing_an_entry_reinforces_it(self):
        old = self.write(kind="breadcrumb", excerpt="old thread", when=NOW - 100 * DAY)
        self.write(excerpt="builds on it", refs=[old])
        self.assertIn(old, [h["id"] for h in self.boot()["recent"]])

    def test_recall_query_ranks_by_relevance_times_salience(self):
        stale = self.write(subject="a", kind="breadcrumb", excerpt="lisbon trip notes", when=NOW - 200 * DAY)
        fresh = self.write(subject="b", kind="breadcrumb", excerpt="lisbon trip notes", when=NOW - DAY)
        hits = svc.recall(self.conn, self.policy, "brain", query="lisbon", now=NOW)["hits"]
        self.assertEqual([h["id"] for h in hits], [fresh, stale])
        self.assertTrue(hits[1]["faded"])  # faded entries sink, but are still found
        self.assertNotIn("faded", hits[0])

    def fillers(self, n=6):
        for i in range(n):  # unrelated entries, so word rarity means something
            self.write(subject=f"filler/{i}", excerpt=f"unrelated note {i}", body="nothing to see")

    def test_recall_query_finds_partial_matches(self):
        self.fillers()
        most = self.write(excerpt="cairn boot budget tuning", body="the tail was trimmed")
        every = self.write(excerpt="cairn boot budget tuning", body="the tail was trimmed for lisbon")
        hits = svc.recall(self.conn, self.policy, "brain", query="cairn boot budget lisbon", now=NOW)["hits"]
        # Missing one word no longer drops an entry; matching every word still ranks first.
        self.assertEqual([h["id"] for h in hits], [every[:12], most[:12]])

    def test_recall_query_weighs_keywords_above_body(self):
        self.fillers()
        # Without weights the short body would win: one word, all of it a match.
        in_body = self.write(subject="a", excerpt="a trip", keywords=["travel", "spring", "flights", "hotel"],
                             body="lisbon")
        in_keywords = self.write(subject="b", excerpt="a trip", keywords=["travel", "spring", "flights", "lisbon"],
                                 body="we flew there in may and stayed a week")
        hits = svc.recall(self.conn, self.policy, "brain", query="lisbon", now=NOW)["hits"]
        self.assertEqual([h["id"] for h in hits], [in_keywords[:12], in_body[:12]])

    def test_subject_fold_keeps_faded_entries(self):
        old = self.write(subject="people/ada", excerpt="moved to Lisbon", when=NOW - 900 * DAY)
        hits = svc.recall(self.conn, self.policy, "brain", subject="people/ada", now=NOW)["hits"]
        self.assertEqual([h["id"] for h in hits], [old])
        self.assertTrue(hits[0]["faded"])

    def test_admin_sees_what_faded_and_when(self):
        self.write(kind="breadcrumb", excerpt="faded long ago", when=NOW - 300 * DAY)
        recent = self.write(kind="breadcrumb", excerpt="faded this week", when=NOW - 63 * DAY)
        self.write(kind="breadcrumb", excerpt="still fresh", when=NOW - DAY)
        f = admin.faded(self.conn, self.policy, now=NOW)
        self.assertEqual((f["total"], f["this_week"]), (2, 1))
        self.assertEqual(f["entries"][0]["id"], recent[:12])
        self.assertEqual(f["entries"][0]["faded_at"], (NOW - 3 * DAY).strftime("%Y-%m-%dT%H:%M:%SZ"))


class Budget(Views):
    def seed(self, pinned=15, core_chars=150, breadcrumbs=300, code=100):
        """A log shaped like the planned migration: a modest core, a long breadcrumb
        history, other facts, and Code's build notes across several projects."""
        rng = random.Random(7)
        text = lambda n: ("word " * (n // 5 + 1))[:n].strip()
        for i in range(pinned):
            self.write(subject=f"self/core{i}", excerpt=text(core_chars), pinned=True, when=NOW - (900 - i) * DAY)
        for i in range(breadcrumbs):
            self.write(kind="breadcrumb", subject="breadcrumbs", excerpt=text(rng.randint(120, 300)),
                       when=NOW - (breadcrumbs - i) * DAY)
        for i in range(code):
            self.write("k_code", subject=f"aingram/n{i % 3}" if i % 2 else f"project-a/n{i % 4}",
                       kind="decision", excerpt=text(200), when=NOW - (code - i) * DAY / 4)

    def test_core_and_full_tail_under_budget_carry_no_shed_or_warning(self):
        # About 1.7k estimated tokens (core ~890, tail ~750), inside the example policy's 2k.
        self.seed()
        out = self.boot()
        self.assertLessEqual(svc.estimate_tokens(out), self.policy.boot["token_budget"])
        self.assertNotIn("shed", out)
        self.assertNotIn("warnings", out)
        self.assertEqual(len(out["core"]), 15)
        self.assertEqual(len(out["recent"]), self.policy.boot["recent_tail"])
        self.assertIn("Code logged 100 entries", out["code_digest"])

    def test_tail_sheds_oldest_first_and_newest_survive(self):
        self.seed()
        full = [t["id"] for t in svc.boot(self.conn, self.policy, "brain", now=NOW)["recent"]]
        self.conn.execute("UPDATE voice_state SET last_boot_seq = 0")  # same digest as the first boot
        object.__setattr__(self.policy, "boot", {**self.policy.boot, "token_budget": 1500})
        out = self.boot()
        kept = [t["id"] for t in out["recent"]]
        self.assertLessEqual(svc.estimate_tokens(out), 1500)
        self.assertEqual(kept, full[:len(kept)])  # a prefix of newest-first: the oldest went
        self.assertEqual(out["shed"], {"tail_dropped": len(full) - len(kept)})  # counts what was dropped
        self.assertGreater(out["shed"]["tail_dropped"], 0)
        self.assertTrue(all(c["excerpt"] for c in out["core"]))
        self.assertNotIn("warnings", out)

    def test_core_over_budget_comes_back_whole_with_a_warning(self):
        self.seed(pinned=40, core_chars=300, breadcrumbs=20, code=0)
        out = self.boot()
        self.assertEqual(len(out["core"]), 40)
        written = ("word " * (300 // 5 + 1))[:300].strip()  # what seed() wrote for each core entry
        self.assertTrue(all(c["excerpt"] == written for c in out["core"]))  # never truncated
        self.assertEqual(out["recent"], [])
        self.assertEqual(out["shed"], {"tail_dropped": self.policy.boot["recent_tail"]})
        self.assertIn("code_digest", out)  # notices always stay
        (warning,) = out["warnings"]
        self.assertEqual(warning["code"], "core_over_budget")
        self.assertEqual(warning["core_entries"], 40)
        self.assertEqual(warning["budget"], self.policy.boot["token_budget"])
        self.assertGreater(warning["core_tokens"], warning["budget"])
        self.assertGreater(svc.estimate_tokens(out), warning["budget"])  # allowed to exceed, by design

    def test_shed_count_matches_what_was_dropped(self):
        out = {"core": [{"id": "c", "subject": "s", "excerpt": "e" * 300}],
               "recent": [{"id": str(i), "excerpt": "r" * 300} for i in range(8)]}
        svc.fit_budget(out, 300)
        self.assertEqual(out["core"][0]["excerpt"], "e" * 300)
        self.assertEqual(out["shed"]["tail_dropped"], 8 - len(out["recent"]))
        self.assertEqual([t["id"] for t in out["recent"]], [str(i) for i in range(len(out["recent"]))])


if __name__ == "__main__":
    unittest.main()


class Nearby(Views):
    """Nearer is richer: recall by query lists entries linked to the strongest hits."""

    def setUp(self):
        super().setUp()
        for i in range(6):  # unrelated entries, so word and keyword rarity mean something
            self.write(subject=f"filler/f{i}", excerpt=f"unrelated note {i}", body="nothing to see",
                       keywords=[f"filler{i}"])

    def recall(self, query, voice="brain", policy=None, **kw):
        return svc.recall(self.conn, policy or self.policy, voice, query=query, now=NOW, **kw)

    def nearby(self, query, **kw):
        return {n["id"]: n for n in self.recall(query, **kw)["nearby"]}

    def test_refs_bring_a_linked_entry_without_the_words(self):
        hit = self.write(subject="meadow/rme", excerpt="relay economics settled")
        linked = self.write(subject="other/x", excerpt="the fee schedule", refs=[hit])
        near = self.nearby("relay economics")
        self.assertEqual(near[linked[:12]]["via"], "refs")
        self.assertEqual(near[linked[:12]]["near"], hit[:12])
        self.assertEqual(near[linked[:12]]["distance"], 1)

    def test_same_subject_is_near_and_refs_outrank_it(self):
        hit = self.write(subject="meadow/rme", excerpt="relay economics settled")
        sibling = self.write(subject="meadow/rme", excerpt="a different point")
        linked = self.write(subject="other/x", excerpt="the fee schedule", refs=[hit])
        out = self.recall("relay economics")["nearby"]
        self.assertEqual([n["id"] for n in out[:2]], [linked[:12], sibling[:12]])
        self.assertEqual((out[1]["via"], out[1]["distance"]), ("subject", 2))

    def test_tree_distance(self):
        self.assertEqual(svc._tree_distance("a/b", "a/b"), 2)
        self.assertEqual(svc._tree_distance("a/b", "a/b/c"), 3)
        self.assertEqual(svc._tree_distance("a/b", "a/c"), 4)
        self.assertIsNone(svc._tree_distance("a/b/c", "a/d"))
        self.assertIsNone(svc._tree_distance("a/b", "z/b"))

    def test_breadcrumbs_and_one_level_subjects_are_not_near_by_subject(self):
        hit = self.write(subject="log/day", kind="breadcrumb", excerpt="relay economics settled")
        self.write(subject="log/day", kind="breadcrumb", excerpt="another day")
        flat_hit = self.write(subject="misc", excerpt="lantern repair notes")
        self.write(subject="misc", excerpt="something else")
        self.assertEqual(self.nearby("relay economics"), {})
        self.assertEqual(self.nearby("lantern repair"), {})
        linked = self.write(subject="log/day", kind="breadcrumb", excerpt="later", refs=[hit])
        self.assertEqual(self.nearby("relay economics")[linked[:12]]["via"], "refs")
        self.assertTrue(flat_hit)

    def test_different_top_level_is_not_near_by_subject(self):
        self.write(subject="meadow/rme", excerpt="relay economics settled")
        self.write(subject="molequle/rme", excerpt="a different point")
        self.assertEqual(self.nearby("relay economics"), {})

    def test_shared_keywords_cross_branches(self):
        # Related entries in different top-level branches, with no refs between them.
        friend = self.write(subject="people/ada", excerpt="lives up north, a long way off",
                            keywords=["ada", "road trip", "dated:2026-10-14"])
        ride = self.write(subject="hobbies/cycling", excerpt="practicing longer rides",
                          keywords=["Road Trip", "ada", "dated:2026-10-14"])
        hits = self.recall("north long way")
        self.assertEqual(hits["hits"][0]["id"], friend[:12])
        near = {n["id"]: n for n in hits["nearby"]}
        self.assertEqual(near[ride[:12]]["via"], "keywords")
        self.assertEqual(near[ride[:12]]["shared"], ["ada", "road trip"])  # no case, no machine keywords

    def test_rare_keywords_pull_harder_than_common_ones(self):
        hit = self.write(subject="a/x", excerpt="relay economics settled", keywords=["rare", "common"])
        rare = self.write(subject="b/x", excerpt="one", keywords=["rare"])
        common = self.write(subject="c/x", excerpt="two", keywords=["common"])
        for i in range(10):
            self.write(subject=f"d/x{i}", excerpt=f"other {i}", keywords=["common"])
        out = self.recall("relay economics")["nearby"]
        self.assertEqual(out[0]["id"], rare[:12])
        self.assertTrue(hit and common)

    def test_machine_keywords_link_nothing(self):
        self.write(subject="a/x", excerpt="relay economics settled", keywords=["migrated-from:/x.md"])
        self.write(subject="b/x", excerpt="one", keywords=["migrated-from:/x.md"])
        self.assertEqual(self.nearby("relay economics"), {})

    def test_breadcrumbs_can_be_near_by_keywords(self):
        self.write(subject="a/x", excerpt="relay economics settled", keywords=["lisbon"])
        crumb = self.write(subject="breadcrumbs", kind="breadcrumb", excerpt="morning pass",
                           keywords=["lisbon"])
        self.assertEqual(self.nearby("relay economics")[crumb[:12]]["via"], "keywords")

    def test_weak_hits_pull_nothing(self):
        self.write(subject="a/x", excerpt="relay economics settled tightly", keywords=["relay", "economics"])
        weak = self.write(subject="b/x", excerpt="something about tightly", body="x")
        near_weak = self.write(subject="c/x", excerpt="linked to the weak one", refs=[weak])
        out = self.recall("relay economics tightly")
        self.assertIn(weak[:12], [h["id"] for h in out["hits"]])
        self.assertNotIn(near_weak[:12], [n["id"] for n in out["nearby"]])

    def test_near_several_seeds_ranks_higher_but_capped(self):
        a = self.write(subject="a/x", excerpt="lantern repair")
        b = self.write(subject="b/x", excerpt="lantern repair")
        both = self.write(subject="c/x", excerpt="one", refs=[a, b])
        one = self.write(subject="d/x", excerpt="two", refs=[a])
        out = self.recall("lantern repair")["nearby"]
        self.assertEqual([n["id"] for n in out[:2]], [both[:12], one[:12]])

    def test_at_most_three_never_repeating_hits(self):
        hit = self.write(subject="a/x", excerpt="lantern repair")
        also_hit = self.write(subject="b/x", excerpt="lantern repair too", refs=[hit])
        for i in range(5):
            self.write(subject=f"c/x{i}", excerpt=f"note {i}", refs=[hit])
        out = self.recall("lantern repair")
        self.assertEqual(len(out["nearby"]), 3)
        self.assertNotIn(also_hit[:12], [n["id"] for n in out["nearby"]])

    def test_code_never_gets_unreadable_entries_as_nearby(self):
        text = (HERE / "policy.example.yaml").read_text(encoding="utf-8")
        narrowed = text.replace('    # Narrow this to keep a leaked code key from reading the brain\'s private memory.\n'
                                '    may_read_subjects: ["**"]', '    may_read_subjects: ["aingram/**"]')
        self.assertNotEqual(text, narrowed)
        policy = svc.parse_policy(narrowed.encode("utf-8"))
        hit = self.write(subject="aingram/x", excerpt="lantern repair", keywords=["lamp"])
        private = self.write(subject="people/ada", excerpt="private", keywords=["lamp"], refs=[hit])
        out = self.recall("lantern repair", voice="code", policy=policy)
        self.assertEqual([h["id"] for h in out["hits"]], [hit[:12]])
        self.assertNotIn(private[:12], [n["id"] for n in out["nearby"]])

    def test_redacted_and_superseded_are_never_nearby(self):
        hit = self.write(subject="a/x", excerpt="lantern repair")
        gone = self.write(subject="a/x", excerpt="forgotten", refs=[hit])
        old = self.write(subject="a/x", excerpt="old version", refs=[hit])
        new = self.write(subject="a/x", excerpt="new version", supersedes=old)
        svc.redact(self.conn, self.policy, "k_brain", gone, "test")
        ids = [n["id"] for n in self.recall("lantern repair")["nearby"]]
        self.assertNotIn(gone[:12], ids)
        self.assertNotIn(old[:12], ids)
        self.assertIn(new[:12], ids)

    def test_being_listed_never_reinforces(self):
        hit = self.write(subject="a/x", excerpt="lantern repair")
        linked = self.write(subject="b/x", excerpt="one", refs=[hit])
        before = self.conn.execute("SELECT * FROM salience ORDER BY entry_id").fetchall()
        self.assertIn(linked[:12], self.nearby("lantern repair"))
        after = self.conn.execute("SELECT * FROM salience ORDER BY entry_id").fetchall()
        self.assertEqual([tuple(r) for r in before], [tuple(r) for r in after])

    def test_nearby_is_always_present_in_query_mode_only(self):
        self.write(subject="a/x", excerpt="lantern repair")
        self.assertEqual(self.recall("lantern repair")["nearby"], [])
        self.assertNotIn("nearby", svc.recall(self.conn, self.policy, "brain", subject="a/x", now=NOW))

    def test_nearby_entries_never_join_hits(self):
        a = self.write(subject="a/x", excerpt="lantern repair notes")
        b = self.write(subject="b/x", excerpt="lantern repair")
        linked = self.write(subject="c/x", excerpt="one", refs=[a, b])
        out = self.recall("lantern repair", limit=10)
        self.assertEqual([h["id"] for h in out["hits"]], [b[:12], a[:12]])
        self.assertEqual([n["id"] for n in out["nearby"]], [linked[:12]])


class TimeProximity(Nearby):
    """Linked entries written close together pull harder; time alone links nothing."""

    def test_written_close_together_outranks_fresher(self):
        seed = self.write(subject="a/x", excerpt="lantern repair", when=NOW - 15 * DAY)
        same_day = self.write(subject="b/x", excerpt="one", refs=[seed], when=NOW - 15 * DAY)
        later = self.write(subject="c/x", excerpt="two", refs=[seed], when=NOW)
        # The later entry is fresher (higher salience); being written the same day as the hit wins.
        out = self.recall("lantern repair")["nearby"]
        self.assertEqual([n["id"] for n in out], [same_day[:12], later[:12]])
        self.assertEqual((out[0]["days_apart"], out[1]["days_apart"]), (0, 15))

    def test_time_alone_links_nothing(self):
        self.write(subject="a/x", excerpt="lantern repair")
        self.write(subject="b/x", excerpt="written the same minute, unrelated")
        self.assertEqual(self.recall("lantern repair")["nearby"], [])

    def test_imported_entries_use_their_original_date(self):
        imported = {"ts": "2026-11-02T00:00:00.000000Z", "dated": "2026-10-14"}
        native = {"ts": "2026-10-15T09:00:00.000000Z", "dated": None}
        self.assertEqual(svc._days_apart(imported, native), 1)
        self.assertAlmostEqual(svc._time_factor(imported, imported), 1 + svc.TIME_BOOST)


class Related(Views):
    """write points out recent entries elsewhere sharing rare keywords it doesn't cite."""

    def setUp(self):
        super().setUp()
        for i in range(6):
            self.write(subject=f"filler/f{i}", excerpt=f"unrelated {i}", keywords=["common", f"filler{i}"])

    def written(self, **kw):
        kw.setdefault("kind", "fact")
        kw.setdefault("body", "the memory")
        when = kw.pop("when", NOW)
        return svc.write(self.conn, self.policy, kw.pop("key", "k_brain"), now=when, **kw)

    def test_recent_entry_sharing_a_rare_keyword_is_suggested(self):
        trip = self.write(subject="people/ada", excerpt="lives up north", keywords=["ada", "road trip"],
                          when=NOW - 2 * DAY)
        out = self.written(subject="hobbies/cycling", excerpt="longer rides", keywords=["Road Trip", "dated:x"])
        self.assertEqual([(r["id"], r["shared"], r["days_apart"]) for r in out["related"]],
                         [(trip[:12], ["road trip"], 2)])
        self.assertEqual(out["related_hint"], svc.RELATED_HINT)

    def test_nothing_to_suggest_leaves_no_trace(self):
        out = self.written(subject="hobbies/cycling", excerpt="longer rides", keywords=["unique"])
        self.assertNotIn("related", out)
        self.assertNotIn("related_hint", out)

    # Each case below shares one keyword with exactly one other entry: rare enough to be
    # suggested, so only the rule being tested keeps it out.
    def test_rare_enough_control(self):
        self.write(subject="people/ada", excerpt="a", keywords=["lisbon"])
        self.assertIn("related", self.written(subject="hobbies/cycling", excerpt="b", keywords=["lisbon"]))

    def test_cited_entries_are_not_suggested(self):
        cited = self.write(subject="people/ada", excerpt="cited", keywords=["lisbon"])
        self.assertNotIn("related", self.written(subject="hobbies/cycling", excerpt="b", keywords=["lisbon"],
                                                 refs=[cited]))

    def test_same_subject_is_not_suggested(self):
        self.write(subject="hobbies/cycling", excerpt="same subject", keywords=["lisbon"])
        self.assertNotIn("related", self.written(subject="hobbies/cycling", excerpt="b", keywords=["lisbon"]))

    def test_older_than_two_weeks_is_not_suggested(self):
        self.write(subject="people/ada", excerpt="too old", keywords=["lisbon"], when=NOW - 20 * DAY)
        self.assertNotIn("related", self.written(subject="hobbies/cycling", excerpt="b", keywords=["lisbon"]))

    def test_common_keywords_are_not_suggested(self):
        self.write(subject="people/ada", excerpt="only common", keywords=["common"])
        self.assertNotIn("related", self.written(subject="hobbies/cycling", excerpt="b", keywords=["common"]))

    def test_machine_keywords_suggest_nothing(self):
        self.write(subject="people/ada", excerpt="imported", keywords=["migrated-from:/a.md"])
        out = self.written(subject="hobbies/cycling", excerpt="imported too", keywords=["migrated-from:/a.md"])
        self.assertNotIn("related", out)

    def test_suggestions_respect_read_policy(self):
        text = (HERE / "policy.example.yaml").read_text(encoding="utf-8")
        policy = svc.parse_policy(text.replace(
            '    # Narrow this to keep a leaked code key from reading the brain\'s private memory.\n'
            '    may_read_subjects: ["**"]', '    may_read_subjects: ["aingram/**"]').encode("utf-8"))
        self.write(subject="people/ada", excerpt="private", keywords=["lantern"])
        out = svc.write(self.conn, policy, "k_code", subject="aingram/x", kind="decision", excerpt="fix",
                        body="the fix", keywords=["lantern"], now=NOW)
        self.assertNotIn("related", out)

    def test_suggesting_never_reinforces(self):
        self.write(subject="people/ada", excerpt="lives up north", keywords=["road trip"])
        before = [tuple(r) for r in self.conn.execute("SELECT * FROM salience ORDER BY entry_id")]
        out = self.written(subject="hobbies/cycling", excerpt="longer rides", keywords=["road trip"])
        self.assertIn("related", out)
        after = [tuple(r) for r in self.conn.execute("SELECT * FROM salience WHERE entry_id != "
                                                     "(SELECT id FROM entries ORDER BY seq DESC LIMIT 1) "
                                                     "ORDER BY entry_id")]
        self.assertEqual(before, after)
