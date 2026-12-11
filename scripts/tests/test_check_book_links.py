"""Offline tests of the mdBook link checker fixtures, not the live book."""

import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_book_links as checker

GOOD_SUMMARY = """\
# Summary

[Introduction](intro.md)

- [Chapter](chapter.md)
"""

GOOD_INTRO = """\
# Introduction

Same-file [anchor](#introduction), cross-file [setup](chapter.md#setup),
blob [lib](https://github.com/gosuda/bitcoin-rs/blob/main/crates/foo/src/lib.rs#L10-L20),
tree [dir](https://github.com/gosuda/bitcoin-rs/tree/main/crates/foo),
inline code `[ghost](ghost.md)` stays text.

[labelled][ref] uses the definition below.

[ref]: chapter.md#setup "labelled chapter"

```sh
[fenced](ghost.md)
```
"""

GOOD_CHAPTER = """\
# Chapter

## Setup

Raw anchor <a id="custom"></a> exists.
"""

# (heading body, expected mdBook id) pairs verified against a real
# `mdbook build` id attributes on 0.5.4.
SLUG_PROBES = (
    ("Hello, World!", "hello-world"),
    ("Two  spaces", "two--spaces"),
    ("Foo_bar baz", "foo_bar-baz"),
    ("Quo's \"typed\" list", "quos-typed-list"),
    ("The `utxo` index", "the-utxo-index"),
    ("Bold **and** *ital*", "bold-and-ital"),
    ("Dot.dot", "dotdot"),
    ("CAPS ARG MAX", "caps-arg-max"),
    ("Trailing hash #", "trailing-hash"),
    ("Multi   -  dash", "multi------dash"),
)


class FixtureBook:
    """Temporary docs/book layout with the good baseline chapters."""

    def __init__(self, temp_dir: Path) -> None:
        self.root = temp_dir / "repo"
        self.book = self.root / "docs/book"
        self.src = self.book / "src"
        self.src.mkdir(parents=True)
        self.write("SUMMARY.md", GOOD_SUMMARY + "\n- [Build](contribute/build-and-test.md)\n")
        self.write("intro.md", GOOD_INTRO)
        self.write("chapter.md", GOOD_CHAPTER)
        self.write(
            "contribute/build-and-test.md",
            "The clippy profiles are not one command. They can be run as a whole "
            "or split into lanes: `services` and `node-runtime`. The `services` "
            "lane runs clippy over the workspace except `excluded`, and the "
            "`node-runtime` lane checks `foo`.\n",
        )
        self.tracked("crates/foo/src/lib.rs")
        self.repo_write("Cargo.toml", '[workspace]\nmembers = ["crates/foo", "crates/excluded"]\n')
        self.repo_write("crates/foo/Cargo.toml", '[package]\nname = "foo"\nversion = "0.1.0"\n')
        self.repo_write("crates/excluded/Cargo.toml", '[package]\nname = "excluded"\nversion = "0.1.0"\n')
        self.repo_write(
            "docs/contracts/evidence-index.md",
            "10 clauses, 8 with proof artifacts, 2 gaps.\n",
        )
        self.repo_write(
            "scripts/ci-pr.sh",
            "clippy_lane_services() {\n"
            "  cargo clippy --locked --workspace --exclude excluded -- -D warnings\n"
            "}\n"
            "clippy_lane_node_runtime() {\n"
            "  cargo clippy --locked -p foo --all-targets -- -D warnings\n"
            "}\n",
        )
        self.repo_write("CONTRIBUTING.md", "# Contributing\n")
        self.repo_write(".github/workflows/ci.yml", "name: ci\n")
        self.repo_write(".depot/workflows/ci.yml", "name: ci\n")

    def repo_write(self, rel: str, text: str) -> Path:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def write(self, rel: str, text: str) -> Path:
        path = self.src / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def tracked(self, rel: str) -> Path:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("fixture\n", encoding="utf-8")
        return path

    def replace_summary(self, text: str) -> None:
        self.write("SUMMARY.md", text)

    def lines(self) -> list[str]:
        findings = checker.check(str(self.book))
        return [f"{f.path.removeprefix(str(self.book))}:{f.line}: {f.message}" for f in findings]


class CheckBookLinksTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.book = FixtureBook(Path(temporary.name))

    def test_good_book_is_clean(self) -> None:
        self.assertEqual(self.book.lines(), [])

    def test_missing_target(self) -> None:
        self.book.write(
            "intro.md",
            "# Introduction\n\n[ghost](ghost.md)\n",
        )
        self.assertEqual(
            self.book.lines(),
            [f"/src/intro.md:3: link target not found: ghost.md"],
        )

    def test_bad_anchor(self) -> None:
        self.book.write(
            "intro.md",
            "# Introduction\n\n[nope](chapter.md#missing) and [self](#nope)\n",
        )
        self.assertEqual(
            self.book.lines(),
            [
                f"/src/intro.md:3: anchor not found: #nope",
                f"/src/intro.md:3: anchor not found: chapter.md#missing",
            ],
        )

    def test_unlisted_chapter(self) -> None:
        self.book.write("extra.md", "# Extra\n")
        self.assertEqual(
            self.book.lines(),
            [f"/src/extra.md:1: chapter not listed in SUMMARY.md"],
        )

    def test_missing_summary_entry(self) -> None:
        self.book.replace_summary(
            "# Summary\n\n[Introduction](intro.md)\n\n- [Chapter](chapter.md)\n"
            "- [Missing](missing.md)\n"
        )
        self.assertEqual(
            self.book.lines(),
            [
                "/src/SUMMARY.md:6: link target not found: missing.md",
                "/src/contribute/build-and-test.md:1: chapter not listed in SUMMARY.md",
            ],
        )

    def test_dead_blob_path(self) -> None:
        self.book.write(
            "intro.md",
            "# Introduction\n\n[dead](https://github.com/gosuda/bitcoin-rs"
            "/blob/main/crates/nope/src/lib.rs)\n",
        )
        self.assertEqual(
            self.book.lines(),
            ["/src/intro.md:3: github link is not a tracked path: crates/nope/src/lib.rs"],
        )

    def test_leaked_temp_path(self) -> None:
        self.book.write(
            "intro.md",
            "# Introduction\n\n$ bitcoin-rs --data-dir /tmp/worktree_Other/run\n",
        )
        self.assertEqual(
            self.book.lines(),
            ["/src/intro.md:3: throwaway path leaked: /tmp/worktree_"],
        )

    def test_em_dash(self) -> None:
        self.book.write("intro.md", "# Introduction\n\nfirst \u2014 second\n")
        self.assertEqual(
            self.book.lines(),
            ["/src/intro.md:3: em dash (U+2014) not allowed"],
        )

    def test_curly_quote(self) -> None:
        self.book.write("intro.md", "# Introduction\n\n\u201cquoted\u201d\n")
        self.assertEqual(
            self.book.lines(),
            [
                "/src/intro.md:3: curly quote (U+201C) not allowed",
                "/src/intro.md:3: curly quote (U+201D) not allowed",
            ],
        )

    def test_fenced_link_is_ignored(self) -> None:
        self.book.write(
            "intro.md",
            "# Introduction\n\n```sh\n[fenced](ghost.md)\n```\n",
        )
        self.assertEqual(self.book.lines(), [])

    def test_undefined_reference(self) -> None:
        self.book.write("intro.md", "# Introduction\n\n[orphan][nolabel]\n")
        self.assertEqual(
            self.book.lines(),
            ["/src/intro.md:3: reference label not defined: nolabel"],
        )

    def test_main_exit_codes(self) -> None:
        argv = ["check_book_links.py", str(self.book.book)]
        with patch.object(sys, "argv", argv):
            self.assertEqual(checker.main(), 0)
        self.book.write("intro.md", GOOD_INTRO + "\n[ghost](ghost.md)\n")
        with (
            patch.object(sys, "argv", argv),
            contextlib.redirect_stdout(io.StringIO()) as captured,
        ):
            self.assertEqual(checker.main(), 1)
        self.assertIn(
            "/src/intro.md:16: link target not found: ghost.md", captured.getvalue()
        )


class SlugTests(unittest.TestCase):
    def test_slugs_match_real_mdbook_build(self) -> None:
        for body, slug in SLUG_PROBES:
            with self.subTest(body=body):
                self.assertEqual(checker.heading_slug(body), slug)

    def test_duplicate_headings_are_numbered(self) -> None:
        page = checker.visible_lines("# Setup\n\ntext\n\n## Setup\n\nmore")[1]
        self.assertEqual(checker.page_anchors(page), {"setup", "setup-1"})

    def test_raw_html_anchor_counts(self) -> None:
        page = checker.visible_lines('# Setup\n\n<a id="custom"></a>\n')[1]
        self.assertEqual(checker.page_anchors(page), {"setup", "custom"})


EVIDENCE_STUB = """\
# Contract evidence index

Generated by `contract-index`.

271 clauses, 230 with proof artifacts, 41 gaps.
"""

STALE_TRIPLE_PAGE = """\
# Chapter

The index records 204 clauses, 157 with proof artifacts, and 47 gap clauses.
"""

STALE_TAGGED_PAGE = """\
# Chapter

The index records 204 clauses, 157 with tagged proof artifacts, and 47 gap clauses.
"""

STALE_GAP_PAGE = """\
# Chapter

The 47 gap clauses stay gaps until an artifact lands.
"""

FRESH_PAGE = """\
# Chapter

The index records the current clause, proof artifact, and gap counts.
"""

OLD_LANE_BLOCK = """\
The clippy profiles are not one command. They can be run as a whole or split into lanes: `services` (storage, projection, serving, mempool, tools) and `node-runtime` (bitcoin-rs, e2e, wire, consensus, execution, node). The script checks consensus, execution, and node with their respective native/feature combinations, and adds a production check of the bitcoin-rs binary.\
"""

NEW_LANE_BLOCK = """\
The clippy profiles are not one command. They can be run as a whole or split into lanes: `services` and `node-runtime`. The `services` lane runs clippy over the workspace except `bitcoin-rs`, `bitcoin-rs-node`, `bitcoin-rs-consensus`, `bitcoin-rs-chain`, `bitcoin-rs-e2e`, and `bitcoin-rs-p2p`, with the `silent-payments` and `zmq` features of `bitcoin-rs-wire` enabled. The `node-runtime` lane checks `bitcoin-rs`, `bitcoin-rs-e2e`, and `bitcoin-rs-p2p` directly, runs the `bitcoin-rs` process suite with default features, checks `bitcoin-rs-consensus` with native and `p2mr-pqsig` features, checks `bitcoin-rs-chain` natively, checks `bitcoin-rs-node` with `zmq`, `silent-payments`, and `p2mr-pqsig`, and adds a production check of the `bitcoin-rs` binary.\
"""

LANE_FULL_NAMES = frozenset({
    "bitcoin-rs",
    "bitcoin-rs-consensus",
    "bitcoin-rs-storage",
    "bitcoin-rs-chain",
    "bitcoin-rs-index",
    "bitcoin-rs-mempool",
    "bitcoin-rs-p2p",
    "bitcoin-rs-wire",
    "bitcoin-rs-node",
    "bitcoin-rs-e2e",
})

LANE_FEATURES = frozenset({"silent-payments", "zmq", "p2mr-pqsig", "test-seam"})

SERVICES_BODY = (
    "cargo clippy --locked --workspace --all-targets"
    " --features bitcoin-rs-wire/silent-payments,bitcoin-rs-wire/zmq"
    " --exclude bitcoin-rs --exclude bitcoin-rs-node"
    " --exclude bitcoin-rs-consensus --exclude bitcoin-rs-chain"
    " --exclude bitcoin-rs-e2e --exclude bitcoin-rs-p2p"
    " -- -D warnings"
)

NODE_BODY = (
    "cargo clippy --locked -p bitcoin-rs -p bitcoin-rs-e2e -p bitcoin-rs-p2p"
    " --features bitcoin-rs/silent-payments,bitcoin-rs/p2mr-pqsig,bitcoin-rs-p2p/test-seam"
    " --all-targets -- -D warnings\n"
    "cargo clippy --locked -p bitcoin-rs-consensus --no-default-features --all-targets -- -D warnings\n"
    "cargo clippy --locked -p bitcoin-rs-chain --all-targets -- -D warnings\n"
    "cargo clippy --locked -p bitcoin-rs-node --no-default-features"
    " --features zmq,silent-payments,p2mr-pqsig --all-targets -- -D warnings"
)


class EvidenceCountTests(unittest.TestCase):
    def visible(self, text: str):
        return checker.visible_lines(text)[1]

    def test_parse_evidence_counts(self) -> None:
        self.assertEqual(checker.parse_evidence_counts(EVIDENCE_STUB), (271, 230, 41))

    def test_parse_missing_counts_is_none(self) -> None:
        self.assertIsNone(checker.parse_evidence_counts("no counts here\n"))

    def test_stale_triple_is_reported(self) -> None:
        findings = checker.stale_count_findings(self.visible(STALE_TRIPLE_PAGE), (271, 230, 41))
        self.assertEqual(len(findings), 1)
        self.assertIn("204/157/47", findings[0][1])

    def test_stale_tagged_triple_is_reported(self) -> None:
        findings = checker.stale_count_findings(self.visible(STALE_TAGGED_PAGE), (271, 230, 41))
        self.assertEqual(len(findings), 1)

    def test_stale_lone_gap_is_reported(self) -> None:
        findings = checker.stale_count_findings(self.visible(STALE_GAP_PAGE), (271, 230, 41))
        self.assertEqual(len(findings), 1)
        self.assertIn("47", findings[0][1])

    def test_matching_counts_are_clean(self) -> None:
        page = "# Chapter\n\nrecords 271 clauses, 230 with proof artifacts, and 41 gap clauses.\n"
        self.assertEqual(checker.stale_count_findings(self.visible(page), (271, 230, 41)), [])

    def test_denumered_prose_is_clean(self) -> None:
        self.assertEqual(checker.stale_count_findings(self.visible(FRESH_PAGE), (271, 230, 41)), [])

    def test_code_span_counts_are_ignored(self) -> None:
        page = "# Chapter\n\n`204 clauses, 157 with proof artifacts, 47 gap clauses`\n"
        self.assertEqual(checker.stale_count_findings(self.visible(page), (271, 230, 41)), [])

    def test_count_wrapped_across_a_soft_break_is_checked(self) -> None:
        page = "# Chapter\n\nThe index records 204 clauses, 157 with proof artifacts,\nand 41 gap clauses.\n"
        findings = checker.stale_count_findings(checker.visible_lines(page)[1], (271, 230, 41))
        self.assertEqual(findings, [(3, "stale contract counts 204/157/41; evidence index records 271/230/41")])

    def test_matching_count_wrapped_across_a_soft_break_is_clean(self) -> None:
        page = "# Chapter\n\nThe index records 271 clauses, 230 with proof artifacts,\nand 41 gap clauses.\n"
        self.assertEqual(checker.stale_count_findings(checker.visible_lines(page)[1], (271, 230, 41)), [])


class ClippyLaneTests(unittest.TestCase):
    def test_old_block_fails_on_unknown_and_misplaced_names(self) -> None:
        findings = checker.clippy_lane_findings(
            OLD_LANE_BLOCK, LANE_FULL_NAMES, LANE_FEATURES, SERVICES_BODY, NODE_BODY
        )
        joined = " ".join(findings)
        self.assertIn("projection", joined)
        self.assertIn("serving", joined)
        self.assertIn("execution", joined)
        self.assertIn("wire", joined)
        self.assertGreaterEqual(len(findings), 4)

    def test_rewritten_block_passes(self) -> None:
        self.assertEqual(
            checker.clippy_lane_findings(
                NEW_LANE_BLOCK, LANE_FULL_NAMES, LANE_FEATURES, SERVICES_BODY, NODE_BODY
            ),
            [],
        )

    def test_wire_under_node_runtime_is_reported(self) -> None:
        block = "split into lanes: `services` and `node-runtime` checks `wire`."
        findings = checker.clippy_lane_findings(
            block, LANE_FULL_NAMES, LANE_FEATURES, SERVICES_BODY, NODE_BODY
        )
        self.assertEqual(len(findings), 1)
        self.assertIn("wire", findings[0])

    def test_deleted_lane_label_is_reported(self) -> None:
        block = NEW_LANE_BLOCK.replace("`node-runtime`", "the other lane")
        self.assertNotIn("`node-runtime`", block)
        findings = checker.clippy_lane_findings(
            block, LANE_FULL_NAMES, LANE_FEATURES, SERVICES_BODY, NODE_BODY
        )
        self.assertTrue(any("`node-runtime`" in finding for finding in findings))

    def test_workspace_selected_package_passes(self) -> None:
        block = "split into lanes: `services` checks `storage` and `node-runtime` checks `node`."
        self.assertEqual(
            checker.clippy_lane_findings(
                block, LANE_FULL_NAMES, LANE_FEATURES, SERVICES_BODY, NODE_BODY
            ),
            [],
        )

    def test_excluded_package_cannot_pose_as_checked(self) -> None:
        block = "split into lanes: `services` checks `node` and `node-runtime` checks `node`."
        findings = checker.clippy_lane_findings(
            block, LANE_FULL_NAMES, LANE_FEATURES, SERVICES_BODY, NODE_BODY
        )
        self.assertEqual(len(findings), 1)
        self.assertIn("node", findings[0])

    def test_except_list_documents_excludes(self) -> None:
        block = (
            "split into lanes: `services` runs clippy over the workspace except `node`, "
            "with `wire` enabled, and `node-runtime` checks `node`."
        )
        self.assertEqual(
            checker.clippy_lane_findings(
                block, LANE_FULL_NAMES, LANE_FEATURES, SERVICES_BODY, NODE_BODY
            ),
            [],
        )

    def test_backticked_parenthetical_names_are_checked_as_packages(self) -> None:
        block = "split into lanes: `services` (`storage`) and `node-runtime` (`node`)."
        self.assertEqual(
            checker.clippy_lane_findings(
                block, LANE_FULL_NAMES, LANE_FEATURES, SERVICES_BODY, NODE_BODY
            ),
            [],
        )

    def test_unknown_backticked_parenthetical_name_is_reported_once(self) -> None:
        block = "split into lanes: `services` (`no-such`) and `node-runtime` (`node`)."
        self.assertEqual(
            checker.clippy_lane_findings(
                block, LANE_FULL_NAMES, LANE_FEATURES, SERVICES_BODY, NODE_BODY
            ),
            ["unknown crate name `no-such` in services lane description; use a workspace package name"],
        )

    def test_excluded_claim_does_not_hide_later_positive_claim(self) -> None:
        block = NEW_LANE_BLOCK + " The `services` lane checks `bitcoin-rs-node`."
        findings = checker.clippy_lane_findings(
            block, LANE_FULL_NAMES, LANE_FEATURES, SERVICES_BODY, NODE_BODY
        )
        self.assertEqual(len(findings), 1)
        self.assertTrue("`bitcoin-rs-node` is listed under services" in findings[0])


class ActionCreditTests(unittest.TestCase):
    def test_uncredited_action_is_reported(self) -> None:
        _, visible = checker.visible_lines(
            "# Guide\n\nUses `.github/actions/test-deps` for lanes.\n"
        )
        findings = checker.uncredited_action_findings(visible, ("uses: scripts/ci-setup.sh",))
        self.assertEqual(findings, [(3, ".github/actions/test-deps")])

    def test_credited_action_is_clean(self) -> None:
        _, visible = checker.visible_lines(
            "# Guide\n\nUses `.github/actions/test-deps` for lanes.\n"
        )
        findings = checker.uncredited_action_findings(
            visible, ("uses: .github/actions/test-deps", "other lane")
        )
        self.assertEqual(findings, [])

    def test_no_action_mention_is_clean(self) -> None:
        _, visible = checker.visible_lines("# Guide\n\nUses `scripts/ci-setup.sh`.\n")
        self.assertEqual(checker.uncredited_action_findings(visible, ("lane",)), [])

    def test_renamed_action_does_not_credit_stale_path(self) -> None:
        _, visible = checker.visible_lines(
            "# Guide\n\nUses `.github/actions/test-deps` for lanes.\n"
        )
        findings = checker.uncredited_action_findings(
            visible, ("uses: .github/actions/test-deps-v2",)
        )
        self.assertEqual(findings, [(3, ".github/actions/test-deps")])

    def test_file_path_use_does_not_credit_the_parent_action(self) -> None:
        _, visible = checker.visible_lines("# Guide\n\nUses `.github/actions/test-deps` for lanes.\n")
        findings = checker.uncredited_action_findings(visible, ("uses: .github/actions/test-deps/action.yml",))
        self.assertEqual(findings, [(3, ".github/actions/test-deps")])

    def test_commented_out_use_does_not_credit_an_action(self) -> None:
        _, visible = checker.visible_lines("# Guide\n\nUses `.github/actions/test-deps` for lanes.\n")
        findings = checker.uncredited_action_findings(
            visible, ("# uses: .github/actions/test-deps\n",)
        )
        self.assertEqual(findings, [(3, ".github/actions/test-deps")])

    def test_nested_action_use_does_not_credit_its_parent(self) -> None:
        _, visible = checker.visible_lines("# Guide\n\nUses `.github/actions/test-deps` for lanes.\n")
        findings = checker.uncredited_action_findings(
            visible, ("uses: .github/actions/test-deps/extra",)
        )
        self.assertEqual(findings, [(3, ".github/actions/test-deps")])

    def test_use_inside_a_run_command_does_not_credit_an_action(self) -> None:
        _, visible = checker.visible_lines("# Guide\n\nUses `.github/actions/test-deps` for lanes.\n")
        findings = checker.uncredited_action_findings(
            visible, ("run: |\n  echo uses: .github/actions/test-deps\n",)
        )
        self.assertEqual(findings, [(3, ".github/actions/test-deps")])

    def test_bare_use_inside_a_run_block_does_not_credit_an_action(self) -> None:
        _, visible = checker.visible_lines("# Guide\n\nUses `.github/actions/test-deps` for lanes.\n")
        findings = checker.uncredited_action_findings(
            visible, ("run: |\n  uses: .github/actions/test-deps\n",)
        )
        self.assertEqual(findings, [(3, ".github/actions/test-deps")])

    def test_use_inside_a_with_block_does_not_credit_an_action(self) -> None:
        _, visible = checker.visible_lines("# Guide\n\nUses `.github/actions/test-deps` for lanes.\n")
        findings = checker.uncredited_action_findings(
            visible, ("steps:\n  - uses: actions/checkout@v4\n    with:\n      uses: .github/actions/test-deps\n",)
        )
        self.assertEqual(findings, [(3, ".github/actions/test-deps")])

    def test_live_use_after_run_and_with_blocks_still_credits(self) -> None:
        _, visible = checker.visible_lines("# Guide\n\nUses `.github/actions/test-deps` for lanes.\n")
        findings = checker.uncredited_action_findings(
            visible, ("run: |\n  uses: .github/actions/evil\nsteps:\n  - uses: actions/checkout@v4\n    with:\n      uses: .github/actions/evil2\n- uses: .github/actions/test-deps\n",)
        )
        self.assertEqual(findings, [])

    def test_inline_comment_after_use_keeps_the_credit(self) -> None:
        _, visible = checker.visible_lines("# Guide\n\nUses `.github/actions/test-deps` for lanes.\n")
        findings = checker.uncredited_action_findings(
            visible, ("uses: .github/actions/test-deps # pinned by dependabot",)
        )
        self.assertEqual(findings, [])

    def test_dotted_local_use_credits_the_action(self) -> None:
        _, visible = checker.visible_lines("# Guide\n\nUses `.github/actions/test-deps` for lanes.\n")
        findings = checker.uncredited_action_findings(
            visible, ("- uses: ./.github/actions/test-deps\n",)
        )
        self.assertEqual(findings, [])


class FailOpenTests(unittest.TestCase):
    def make_book(self, root: Path) -> checker.Book:
        src = root / "docs" / "book" / "src"
        src.mkdir(parents=True)
        (src / "SUMMARY.md").write_text(
            "# Summary\n\n- [Chapter](chapter.md)\n", encoding="utf-8"
        )
        (src / "chapter.md").write_text("# Chapter\n", encoding="utf-8")
        return checker.Book(str(root / "docs" / "book"))

    def test_missing_inputs_are_reported_not_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            book = self.make_book(root)
            findings: list[checker.Finding] = []
            checker.check_repo_doc_lints(book, root, findings)
            messages = [finding.message for finding in findings]
            self.assertTrue(any("evidence index" in message for message in messages))
            self.assertTrue(
                any("clippy lane drift is unverifiable" in message for message in messages)
            )

    def test_unparseable_evidence_index_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            book = self.make_book(root)
            index = root / "docs" / "contracts"
            index.mkdir(parents=True)
            (index / "evidence-index.md").write_text("no counts here\n", encoding="utf-8")
            findings: list[checker.Finding] = []
            checker.check_repo_doc_lints(book, root, findings)
            self.assertTrue(
                any("no clause counts" in finding.message for finding in findings)
            )

    def test_missing_depot_workflow_does_not_disable_credit_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            book = self.make_book(root)
            (root / "CONTRIBUTING.md").write_text(
                "# Contributing\n\nUses `.github/actions/test-deps` for lanes.\n",
                encoding="utf-8",
            )
            workflows = root / ".github" / "workflows"
            workflows.mkdir(parents=True)
            (workflows / "ci.yml").write_text("name: ci\n", encoding="utf-8")
            findings: list[checker.Finding] = []
            checker.check_repo_doc_lints(book, root, findings)
            self.assertEqual(
                sorted(
                    (finding.path, finding.line)
                    for finding in findings
                    if finding.path
                    in (
                        checker.CONTRIBUTING_REL,
                        checker.GITHUB_CI_REL,
                        checker.DEPOT_CI_REL,
                    )
                ),
                sorted([(checker.DEPOT_CI_REL, 1), (checker.CONTRIBUTING_REL, 3)]),
            )

    def test_missing_contributing_guide_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            book = self.make_book(root)
            github_workflows = root / ".github" / "workflows"
            github_workflows.mkdir(parents=True)
            (github_workflows / "ci.yml").write_text(
                "uses: .github/actions/test-deps\n", encoding="utf-8"
            )
            depot_workflows = root / ".depot" / "workflows"
            depot_workflows.mkdir(parents=True)
            (depot_workflows / "ci.yml").write_text(
                "uses: .github/actions/test-deps\n", encoding="utf-8"
            )
            findings: list[checker.Finding] = []
            checker.check_repo_doc_lints(book, root, findings)
            self.assertEqual(
                sorted(
                    (finding.path, finding.line)
                    for finding in findings
                    if finding.path
                    in (
                        checker.CONTRIBUTING_REL,
                        checker.GITHUB_CI_REL,
                        checker.DEPOT_CI_REL,
                    )
                ),
                [(checker.CONTRIBUTING_REL, 1)],
            )

    def test_invalid_utf8_action_input_is_reported_not_crashing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            book = self.make_book(root)
            (root / "CONTRIBUTING.md").write_bytes(b"# Contributing\xff\n")
            findings: list[checker.Finding] = []
            checker.check_repo_doc_lints(book, root, findings)
            self.assertTrue(
                any(
                    finding.path == checker.CONTRIBUTING_REL
                    and finding.line == 1
                    and "action credits are unverifiable" in finding.message
                    for finding in findings
                )
            )

    def test_whitespace_only_action_input_is_reported_as_empty(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            book = self.make_book(root)
            workflows = root / ".github" / "workflows"
            workflows.mkdir(parents=True)
            (workflows / "ci.yml").write_text("  \n\n\t\n", encoding="utf-8")
            findings: list[checker.Finding] = []
            checker.check_repo_doc_lints(book, root, findings)
            self.assertTrue(
                any(
                    finding.path == checker.GITHUB_CI_REL
                    and finding.line == 1
                    and "action credits are unverifiable" in finding.message
                    for finding in findings
                )
            )


if __name__ == "__main__":
    unittest.main()
