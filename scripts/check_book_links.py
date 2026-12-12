#!/usr/bin/env python3
"""Check the mdBook source tree for broken links and book hygiene.

Given a book directory (default docs/book), verify every Markdown link
under src: relative .md targets exist and their #anchor matches an
mdBook heading slug (lowercase, spaces to hyphens, punctuation dropped,
duplicates numbered -1, -2, ...), links to
github.com/gosuda/bitcoin-rs/blob|tree/main resolve to tracked
repository paths, and SUMMARY.md lists exactly the chapters under src.
Chapters must not leak throwaway worktree paths, em dashes, or curly
quotes. Fenced code blocks and inline code spans are excluded from link
parsing; the parser is line-based, so links spanning lines go unchecked.
Exit code 0 means no problems; exit code 1 prints one
`path:line: message` line per problem; exit code 2 means the book
directory is unusable.

Also run the repo doc lints: book pages must not hard-code contract clause counts that differ from docs/contracts/evidence-index.md, the clippy lane paragraph in contribute/build-and-test.md must name only workspace packages and place them in the lane scripts/ci-pr.sh checks them in, and CONTRIBUTING.md must not credit a .github/actions path that no main CI lane references.
"""

import argparse
import bisect
import posixpath
import re
import subprocess
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

DEFAULT_BOOK = "docs/book"
GITHUB_LINK_BASE = "https://github.com/gosuda/bitcoin-rs/"
TRACKED_LINK_PREFIXES = ("blob/main/", "tree/main/")
LEAKED_PREFIXES = ("/tmp/worktree_", "/tmp/book_")
EM_DASH = "\u2014"
CURLY_QUOTES: tuple[tuple[str, str], ...] = (
    ("\u2018", "U+2018"),
    ("\u2019", "U+2019"),
    ("\u201c", "U+201C"),
    ("\u201d", "U+201D"),
)
HEADING = re.compile(r"^ {0,3}(#{1,6}) (.+)$")
FENCE_OPEN = re.compile(r"^ {0,3}(`{3,}|~{3,})")
FENCE_CLOSE = re.compile(r"^ {0,3}([`~])\1*\s*$")
INLINE_LINK = re.compile(r'(?<!\!)\[([^\]]*)\]\(([^)\s]*)(?:\s+"[^"]*")?\)')
REFERENCE_USE = re.compile(r"(?<!\!)\[([^\]]+)\]\[([^\]]*)\]")
REFERENCE_DEF = re.compile(r'^ {0,3}\[([^\]]+)\]:\s+(\S+)(?:\s+"[^"]*")?\s*$')
CODE_SPAN = re.compile(r"`[^`]+`")
ATX_CLOSE = re.compile(r"\s+#+\s*$")
HTML_ID = re.compile(r'\bid="([^"]+)"')
EMPHASIS_DELIMITER_UNDERSCORE = re.compile(r"(?<![A-Za-z0-9])_|_(?![A-Za-z0-9])")
EVIDENCE_INDEX_REL = "docs/contracts/evidence-index.md"
BUILD_AND_TEST_REL = "docs/book/src/contribute/build-and-test.md"
CONTRIBUTING_REL = "CONTRIBUTING.md"
GITHUB_CI_REL = ".github/workflows/ci.yml"
DEPOT_CI_REL = ".depot/workflows/ci.yml"
CLIPPY_SCRIPT_REL = "scripts/ci-pr.sh"
EVIDENCE_COUNT = re.compile(r"(\d+)\s+clauses,\s*(\d+)\s+with proof artifacts,\s*(\d+)\s+gaps\.")
TRIPLE_COUNT = re.compile(r"(\d+)\s+clauses?,\s*(\d+)\s+with\s+(?:tagged\s+)?proof artifacts?,?\s*(?:and\s+)?(\d+)\s+gap")
LONE_GAP_COUNT = re.compile(r"(\d+)\s+gap clauses?")
LANE_LABELS = frozenset({"services", "node-runtime"})
ACTION_PATH = re.compile(r"\.github/actions/[A-Za-z0-9_.\-/]+")
ACTION_USE = re.compile(r"^[ \t]*(?:-[ \t]+)?uses:[ \t]*['\"]?([^'\"\s#]+)")
FEATURE_VALUE = re.compile(r"--features\s+([^\s]+)")
PACKAGE_SELECT = re.compile(r"(?:^|\s)(?:-p|--package)\s+([A-Za-z0-9_.\-]+)")
PACKAGE_EXCLUDE = re.compile(r"(?:^|\s)--exclude\s+([A-Za-z0-9_.\-]+)")
BACKTICK_SPAN = re.compile(r"`([^`]+)`")


def parse_evidence_counts(text: str) -> tuple[int, int, int] | None:
    """Read (clauses, proofs, gaps) from generated evidence index text."""
    match = EVIDENCE_COUNT.search(text)
    if match is None:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def prose_paragraphs(visible: list[tuple[int, str]]) -> list[list[tuple[int, str]]]:
    """Group visible lines into prose paragraphs; headings stand alone."""
    paragraphs: list[list[tuple[int, str]]] = []
    current: list[tuple[int, str]] = []
    previous = 0
    for line_no, line in visible:
        if HEADING.match(line):
            if current:
                paragraphs.append(current)
                current = []
            paragraphs.append([(line_no, line)])
        elif line.strip():
            if current and line_no != previous + 1:
                paragraphs.append(current)
                current = []
            current.append((line_no, line))
        else:
            if current:
                paragraphs.append(current)
                current = []
        previous = line_no
    if current:
        paragraphs.append(current)
    return paragraphs


def stale_count_findings(
    visible: list[tuple[int, str]], expected: tuple[int, int, int]
) -> list[tuple[int, str]]:
    """Flag hard-coded clause/proof/gap counts that differ from the index."""
    findings: list[tuple[int, str]] = []
    for paragraph in prose_paragraphs(visible):
        text = "\n".join(line for _, line in paragraph)
        clean = CODE_SPAN.sub(lambda match: " " * len(match.group(0)), text)
        starts: list[int] = []
        offset = 0
        for _, line in paragraph:
            starts.append(offset)
            offset += len(line) + 1

        claimed: list[tuple[int, int]] = []
        for triple in TRIPLE_COUNT.finditer(clean):
            claimed.append(triple.span())
            got = (int(triple.group(1)), int(triple.group(2)), int(triple.group(3)))
            if got != expected:
                findings.append(
                    (
                        paragraph[bisect.bisect_right(starts, triple.start()) - 1][0],
                        (
                            f"stale contract counts {got[0]}/{got[1]}/{got[2]}; "
                            f"evidence index records {expected[0]}/{expected[1]}/{expected[2]}"
                        ),
                    )
                )
        for lone in LONE_GAP_COUNT.finditer(clean):
            if any(start <= lone.start() < stop for start, stop in claimed):
                continue
            if int(lone.group(1)) != expected[2]:
                findings.append(
                    (
                        paragraph[bisect.bisect_right(starts, lone.start()) - 1][0],
                        (
                            f"stale gap count {lone.group(1)}; "
                            f"evidence index records {expected[2]} gaps"
                        ),
                    )
                )
    findings.sort()
    return findings


def shell_func_body(text: str, name: str) -> str:
    """Return the brace body of a top-level shell function, or empty."""
    body: list[str] = []
    inside = False
    opener = re.compile(r"^" + re.escape(name) + r"\(\)\s*\{")
    for line in text.splitlines():
        if not inside:
            if opener.match(line):
                inside = True
        elif line.strip() == "}":
            return "\n".join(body)
        else:
            body.append(line)
    return ""


def workspace_full_names(root: Path) -> frozenset[str] | None:
    """Return every workspace member package name, or None when unreadable."""
    try:
        workspace = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
        names = set()
        for member in workspace["workspace"]["members"]:
            doc = tomllib.loads((root / member / "Cargo.toml").read_text(encoding="utf-8"))
            names.add(doc["package"]["name"])
    except (OSError, KeyError, tomllib.TOMLDecodeError):
        return None
    return frozenset(names)


def clippy_features(*bodies: str) -> frozenset[str]:
    """Collect bare cargo feature names from --features values in bodies."""
    features = set()
    for body in bodies:
        for match in FEATURE_VALUE.finditer(body):
            for item in match.group(1).split(","):
                features.add(item.rsplit("/", 1)[-1])
    return frozenset(features)


def lane_selection(
    body: str, full_names: frozenset[str]
) -> tuple[frozenset[str], frozenset[str]]:
    """Return a lane body's (selected, excluded) workspace package names."""
    excluded = frozenset(
        match.group(1)
        for match in PACKAGE_EXCLUDE.finditer(body)
        if match.group(1) in full_names
    )
    selected = {
        match.group(1)
        for match in PACKAGE_SELECT.finditer(body)
        if match.group(1) in full_names
    }
    if "--workspace" in body:
        selected.update(full_names - excluded)
    return frozenset(selected), excluded


def except_spans(block: str) -> list[tuple[int, int]]:
    """Return spans from each ``except`` to the next ``, with``, sentence end, or ``;``."""
    spans: list[tuple[int, int]] = []
    for match in re.finditer(r"\bexcept\b", block):
        boundary = re.search(
            r", with|;|[.!?](?=\s|$)"
            r"|\band\s+the\s+`(services|node-runtime)`\s+lane\b",
            block[match.end() :],
        )
        stop = match.end() + boundary.start() if boundary else len(block)
        spans.append((match.start(), stop))
    return spans


def find_lane_block(text: str) -> str | None:
    """Return the build-and-test paragraph that describes the clippy lanes."""
    for block in re.split(r"\n\s*\n", text):
        if "split into lanes" in block:
            return block
    return None


def clippy_lane_findings(
    block: str,
    full_names: frozenset[str],
    features: frozenset[str],
    services_body: str,
    node_body: str,
) -> list[str]:
    """Check lane prose against workspace packages and the clippy script.

    Names come from parenthetical lists after a lane mention and from
    backticked spans. Each name belongs to the nearest preceding lane
    mention, so a name inside the node-runtime list is checked against
    the node-runtime lane even when one paragraph describes both lanes.
    Names inside an except list check against the lane excludes; other
    names check against the lane selection derived from --workspace,
    -p, and --exclude, so workspace-selected packages pass and excluded
    packages cannot pose as checked. Every lane in LANE_LABELS must be
    mentioned, so deleting a lane from the paragraph is a finding.
    """
    bodies = {"services": services_body, "node-runtime": node_body}
    selection = {
        lane: lane_selection(body, full_names) for lane, body in bodies.items()
    }
    spans = except_spans(block)
    pairs: list[tuple[str, str, int]] = []
    for group in re.finditer(r"`(services|node-runtime)`\s*\(([^)]*)\)", block):
        for word in re.split(r"[,;\s]+", group.group(2)):
            word = word.strip(".,;:!?\"'()`")
            if word and word not in ("and", "or") and word not in features:
                pairs.append((word, group.group(1), group.start()))
    mentions = [
        (match.start(), match.group(1))
        for match in re.finditer(r"`(services|node-runtime)`", block)
    ]
    for match in BACKTICK_SPAN.finditer(block):
        token = match.group(1)
        if token in LANE_LABELS or token in features:
            continue
        lane = None
        for mention_pos, mention_lane in mentions:
            if mention_pos < match.start():
                lane = mention_lane
            else:
                break
        if lane is None:
            for mention_pos, mention_lane in mentions:
                if mention_pos > match.start():
                    lane = mention_lane
                    break
        if lane is None:
            continue
        pairs.append((token, lane, match.start()))
    findings: list[str] = []
    seen: set[tuple[str, str, bool]] = set()
    for token, lane, pos in pairs:
        excluded = any(start <= pos < stop for start, stop in spans)
        if (token, lane, excluded) in seen:
            continue
        seen.add((token, lane, excluded))
        full = token if token in full_names else "bitcoin-rs-" + token
        if full not in full_names:
            findings.append(
                f"unknown crate name `{token}` in {lane} lane description; "
                "use a workspace package name"
            )
        elif excluded:
            if full not in selection[lane][1]:
                findings.append(
                    f"`{token}` is listed as excluded under {lane} "
                    "but scripts/ci-pr.sh does not exclude it there"
                )
        elif full not in selection[lane][0]:
            findings.append(
                f"`{token}` is listed under {lane} "
                "but scripts/ci-pr.sh does not check it there"
            )
    for lane in sorted(LANE_LABELS):
        if f"`{lane}`" not in block:
            findings.append(
                f"lane `{lane}` defined by scripts/ci-pr.sh "
                "is not documented in the clippy lane paragraph"
            )
    return findings


def workflow_action_uses(lane_text: str) -> frozenset[str]:
    """Return the action paths that a workflow's live `uses:` fields name."""
    uses: set[str] = set()
    run_block_indent: int | None = None
    with_indent: int | None = None
    for line in lane_text.splitlines():
        stripped = line.lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(stripped)
        if run_block_indent is not None:
            if indent > run_block_indent:
                continue
            run_block_indent = None
        if with_indent is not None:
            if indent > with_indent:
                continue
            with_indent = None
        candidate = stripped
        candidate_indent = indent
        if len(candidate) > 1 and candidate.startswith("-") and candidate[1] in " \t":
            candidate = candidate[1:].lstrip()
            candidate_indent = indent + (len(stripped) - len(candidate))
        if candidate.startswith("run:"):
            remainder = candidate[len("run:"):].lstrip()
            if remainder.startswith(("|", ">")):
                run_block_indent = candidate_indent
                continue
        elif candidate.startswith("with:"):
            remainder = candidate[len("with:"):].lstrip()
            if not remainder or remainder.startswith("#"):
                with_indent = candidate_indent
                continue
        match = ACTION_USE.match(line)
        if match:
            uses.add(match.group(1).removeprefix("./"))
    return frozenset(uses)


def uncredited_action_findings(
    visible: list[tuple[int, str]], lane_texts: tuple[str, ...]
) -> list[tuple[int, str]]:
    """Flag .github/actions paths that no main CI workflow `uses:` field names."""
    findings: list[tuple[int, str]] = []
    used = frozenset().union(*(workflow_action_uses(lane) for lane in lane_texts))
    for line_no, line in visible:
        for match in ACTION_PATH.finditer(line):
            action = match.group(0)
            if action not in used:
                findings.append((line_no, action))
    return findings


def read_optional_text(path: Path) -> str | None:
    """Return a file's text, or None when it is unreadable or empty."""
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return None
    return text if text.strip() else None


class BookError(Exception):
    """The book directory is missing or unusable."""


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    message: str

    def render(self) -> str:
        return f"{self.path}:{self.line}: {self.message}"


@dataclass(frozen=True)
class LinkUse:
    """One link occurrence: source page, line number, raw destination."""

    rel: str
    line: int
    target: str


@dataclass(frozen=True)
class Page:
    lines: tuple[tuple[int, str], ...]
    visible: tuple[tuple[int, str], ...]
    anchors: frozenset[str]


class Book:
    """Book source tree plus the caches the checks share."""

    def __init__(self, label: str) -> None:
        self.label = label
        self.root = Path(label)
        self.src = self.root / "src"
        summary = self.src / "SUMMARY.md"
        if not summary.is_file():
            raise BookError(
                f"{self.label}/src/SUMMARY.md is missing; "
                "pass a book directory that contains src/SUMMARY.md"
            )
        self.tracked = tracked_paths(repo_root(self.root))
        self.pages: dict[str, Page] = {}

    def report(self, path: str, line: int, message: str) -> Finding:
        return Finding(f"{self.label}/src/{path}", line, message)

    def page(self, rel: str) -> Page:
        cached = self.pages.get(rel)
        if cached is not None:
            return cached
        text = (self.src / rel).read_text(encoding="utf-8")
        lines, visible = visible_lines(text)
        page = Page(lines, visible, frozenset(page_anchors(visible)))
        self.pages[rel] = page
        return page

    def chapter_paths(self) -> list[str]:
        return sorted(
            path.relative_to(self.src).as_posix()
            for path in self.src.rglob("*.md")
            if path.name != "SUMMARY.md"
        )


def repo_root(book: Path) -> Path:
    """Locate the repository root that blob and tree links resolve into.

    Without a .git marker anywhere above the book (test fixtures), the
    root is two levels up, the docs/book layout.
    """
    for candidate in (book, *book.parents):
        if (candidate / ".git").exists():
            return candidate
    return book.parents[1]


def tracked_paths(root: Path) -> frozenset[str]:
    """Tracked files and their ancestor directories, as POSIX paths."""
    try:
        listing = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z"],
            capture_output=True,
            check=True,
        )
    except (OSError, subprocess.SubprocessError):
        files = [
            path.relative_to(root).as_posix()
            for path in root.rglob("*")
            if path.is_file() and ".git" not in path.parts
        ]
    else:
        files = listing.stdout.decode("utf-8", "surrogateescape").split("\0")
    tracked: set[str] = set()
    for name in files:
        if not name:
            continue
        tracked.add(name)
        parts = name.split("/")
        for index in range(1, len(parts)):
            tracked.add("/".join(parts[:index]))
    return frozenset(tracked)


def visible_lines(
    text: str,
) -> tuple[tuple[tuple[int, str], ...], tuple[tuple[int, str], ...]]:
    """Return every line and the fence-free subset as (1-based no, text)."""
    lines: list[tuple[int, str]] = []
    visible: list[tuple[int, str]] = []
    fence: str | None = None
    for number, line in enumerate(text.splitlines(), start=1):
        lines.append((number, line))
        if fence is None:
            opener = FENCE_OPEN.match(line.lstrip(" "))
            if opener is not None:
                fence = opener.group(1)[0]
                continue
            visible.append((number, line))
        else:
            closer = FENCE_CLOSE.match(line.lstrip(" "))
            if closer is not None and closer.group(1) == fence:
                fence = None
    return tuple(lines), tuple(visible)


def heading_slug(raw: str) -> str:
    """Reduce an ATX heading body to its mdBook id per normalize_id."""
    text = ATX_CLOSE.sub("", raw)
    text = re.sub(r"`([^`]*)`", r"\1", text)
    text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"!?\[([^\]]*)\]\[[^\]]*\]", r"\1", text)
    text = re.sub(r"<[^>]+>", "", text)
    text = text.replace("*", "")
    text = EMPHASIS_DELIMITER_UNDERSCORE.sub("", text)
    text = text.replace("\\", "")
    chars: list[str] = []
    for char in text.strip():
        if char.isalnum() or char in "_-":
            chars.append(char.lower() if char.isascii() else char)
        elif char.isspace():
            chars.append("-")
    return "".join(chars)


def page_anchors(visible: list[tuple[int, str]]) -> set[str]:
    """Heading ids numbered like mdBook's find_usable_id plus raw id=."""
    anchors: set[str] = set()
    for _, line in visible:
        heading = HEADING.match(line)
        if heading is None:
            continue
        slug = heading_slug(heading.group(2))
        if not slug:
            continue
        candidate = slug
        suffix = 1
        while candidate in anchors:
            candidate = f"{slug}-{suffix}"
            suffix += 1
        anchors.add(candidate)
    for _, line in visible:
        anchors.update(HTML_ID.findall(line))
    return anchors


def resolve_target(current: str, target: str) -> str:
    """Resolve a link target against its source file to a src-relative path."""
    base = PurePosixPath(current).parent
    return posixpath.normpath(base / target)


def check_link_target(book: Book, use: LinkUse, findings: list[Finding]) -> None:
    """Validate one link destination against the file system or git."""
    target = use.target
    if not target or target.startswith("//"):
        return
    if target.startswith("#"):
        if target[1:] not in book.page(use.rel).anchors:
            findings.append(book.report(use.rel, use.line, f"anchor not found: {target}"))
        return
    scheme = target.split(":", 1)[0]
    if scheme in ("http", "https"):
        check_github_target(book, use, findings)
        return
    if "://" in target or scheme == "mailto":
        return
    target_path, _, fragment = target.partition("#")
    if not target_path.endswith(".md"):
        return
    resolved = resolve_target(use.rel, target_path)
    if not (book.src / resolved).is_file():
        findings.append(book.report(use.rel, use.line, f"link target not found: {target}"))
        return
    if fragment and fragment not in book.page(resolved).anchors:
        findings.append(book.report(use.rel, use.line, f"anchor not found: {target}"))


def check_github_target(book: Book, use: LinkUse, findings: list[Finding]) -> None:
    target = use.target
    if not target.startswith(GITHUB_LINK_BASE):
        return
    rest = target[len(GITHUB_LINK_BASE):]
    for prefix in TRACKED_LINK_PREFIXES:
        if not rest.startswith(prefix):
            continue
        blob = rest[len(prefix):].split("#", 1)[0].rstrip("/")
        if blob and blob not in book.tracked:
            findings.append(
                book.report(use.rel, use.line, f"github link is not a tracked path: {blob}")
            )
        return


def reference_definitions(page: Page) -> dict[str, tuple[int, str]]:
    """Collect document-scoped link reference definitions, first wins."""
    definitions: dict[str, tuple[int, str]] = {}
    for line_no, line in page.visible:
        clean = CODE_SPAN.sub("", line)
        for match in REFERENCE_DEF.finditer(clean):
            label = match.group(1).strip().lower()
            if label not in definitions:
                definitions[label] = (line_no, match.group(2))
    return definitions


def check_page_links(book: Book, rel: str, findings: list[Finding]) -> None:
    """Parse inline and reference links on fence-free lines of one page."""
    page = book.page(rel)
    definitions = reference_definitions(page)
    for line_no, target in definitions.values():
        check_link_target(book, LinkUse(rel, line_no, target), findings)
    for line_no, line in page.visible:
        clean = CODE_SPAN.sub("", line)
        for match in INLINE_LINK.finditer(clean):
            text, target = match.group(1), match.group(2)
            if not text.startswith("!"):
                check_link_target(book, LinkUse(rel, line_no, target), findings)
        for match in REFERENCE_USE.finditer(clean):
            label, reference = match.group(1), match.group(2)
            if label.startswith("^"):
                continue
            reference = reference or label
            defined = definitions.get(reference.strip().lower())
            if defined is None:
                findings.append(
                    book.report(rel, line_no, f"reference label not defined: {reference}")
                )
                continue
            check_link_target(book, LinkUse(rel, line_no, defined[1]), findings)


def check_summary(book: Book, findings: list[Finding]) -> dict[str, int]:
    """Check SUMMARY links; return listed chapters with their line numbers."""
    listed: dict[str, int] = {}
    check_page_links(book, "SUMMARY.md", findings)
    page = book.page("SUMMARY.md")
    for line_no, line in page.visible:
        clean = CODE_SPAN.sub("", line)
        for match in INLINE_LINK.finditer(clean):
            target = match.group(2).partition("#")[0]
            if not target.endswith(".md"):
                continue
            resolved = resolve_target("SUMMARY.md", target)
            if resolved != "SUMMARY.md":
                listed[resolved] = line_no
    return listed


def check_hygiene(book: Book, rel: str, findings: list[Finding]) -> None:
    """Scan every line, fences included, for leaks and banned punctuation."""
    for line_no, line in book.page(rel).lines:
        for prefix in LEAKED_PREFIXES:
            if prefix in line:
                findings.append(
                    book.report(rel, line_no, f"throwaway path leaked: {prefix}")
                )
        if EM_DASH in line:
            findings.append(book.report(rel, line_no, "em dash (U+2014) not allowed"))
        for char, label in CURLY_QUOTES:
            if char in line:
                findings.append(book.report(rel, line_no, f"curly quote ({label}) not allowed"))


def check(book_label: str) -> list[Finding]:
    """Run every check over one book directory and sort the findings."""
    book = Book(book_label)
    findings: list[Finding] = []
    listed = check_summary(book, findings)
    for rel in book.chapter_paths():
        if rel not in listed:
            findings.append(
                book.report(rel, 1, "chapter not listed in SUMMARY.md")
            )
        check_page_links(book, rel, findings)
        check_hygiene(book, rel, findings)
    check_hygiene(book, "SUMMARY.md", findings)
    check_repo_doc_lints(book, repo_root(Path(book_label)), findings)
    findings.sort(key=lambda finding: (finding.path, finding.line, finding.message))
    return findings


def check_repo_doc_lints(book: Book, root: Path, findings: list[Finding]) -> None:
    """Run the repo doc lints over the book, lane paragraph, and guide."""
    try:
        index_text = (root / EVIDENCE_INDEX_REL).read_text(encoding="utf-8")
    except OSError:
        findings.append(
            Finding(
                EVIDENCE_INDEX_REL,
                1,
                "evidence index is missing or unreadable; "
                "chapter counts are unverifiable",
            )
        )
    else:
        expected = parse_evidence_counts(index_text)
        if expected is None:
            findings.append(
                Finding(
                    EVIDENCE_INDEX_REL,
                    1,
                    "evidence index has no clause counts; "
                    "chapter counts are unverifiable",
                )
            )
        else:
            for rel in book.chapter_paths():
                for line_no, message in stale_count_findings(
                    book.page(rel).visible, expected
                ):
                    findings.append(book.report(rel, line_no, message))
    try:
        lane_text = (root / BUILD_AND_TEST_REL).read_text(encoding="utf-8")
        script_text = (root / CLIPPY_SCRIPT_REL).read_text(encoding="utf-8")
    except OSError:
        lane_text, script_text = "", ""
    block = find_lane_block(lane_text)
    full_names = workspace_full_names(root)
    services_body = shell_func_body(script_text, "clippy_lane_services")
    node_body = shell_func_body(script_text, "clippy_lane_node_runtime")
    if block is not None and full_names and services_body and node_body:
        lane_line = next(
            (
                line_no
                for line_no, line in visible_lines(lane_text)[1]
                if "split into lanes" in line
            ),
            1,
        )
        for message in clippy_lane_findings(
            block,
            full_names,
            clippy_features(services_body, node_body),
            services_body,
            node_body,
        ):
            findings.append(
                Finding(f"{book.label}/src/contribute/build-and-test.md", lane_line, message)
            )
    else:
        if block is None:
            reasons = ["clippy lane paragraph is missing from contribute/build-and-test.md"]
        else:
            reasons = []
        if not full_names:
            reasons.append("workspace package names are unreadable")
        if not services_body:
            reasons.append("clippy_lane_services is missing from scripts/ci-pr.sh")
        if not node_body:
            reasons.append("clippy_lane_node_runtime is missing from scripts/ci-pr.sh")
        for reason in reasons:
            findings.append(
                Finding(
                    f"{book.label}/src/contribute/build-and-test.md",
                    1,
                    f"clippy lane drift is unverifiable: {reason}",
                )
            )
    contributing = read_optional_text(root / CONTRIBUTING_REL)
    github_ci = read_optional_text(root / GITHUB_CI_REL)
    depot_ci = read_optional_text(root / DEPOT_CI_REL)
    for rel, text in (
        (CONTRIBUTING_REL, contributing),
        (GITHUB_CI_REL, github_ci),
        (DEPOT_CI_REL, depot_ci),
    ):
        if text is None:
            findings.append(
                Finding(
                    rel,
                    1,
                    "action credit input is missing, unreadable, or empty; "
                    "action credits are unverifiable",
                )
            )
    lane_texts = tuple(text for text in (github_ci, depot_ci) if text is not None)
    if contributing is not None and lane_texts:
        visible = visible_lines(contributing)[1]
        for line_no, action in uncredited_action_findings(visible, lane_texts):
            findings.append(
                Finding(
                    CONTRIBUTING_REL,
                    line_no,
                    f"{action} is cited in CONTRIBUTING.md "
                    "but no main CI lane references it",
                )
            )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "book",
        nargs="?",
        default=DEFAULT_BOOK,
        help=f"book directory with src/SUMMARY.md (default {DEFAULT_BOOK})",
    )
    args = parser.parse_args()
    try:
        findings = check(args.book)
    except BookError as error:
        print(str(error), file=sys.stderr)
        return 2
    if findings:
        for finding in findings:
            print(finding.render())
        return 1
    print(f"{args.book}: no problems")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
