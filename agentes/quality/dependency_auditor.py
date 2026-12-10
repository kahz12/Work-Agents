import json
import os
import re
import warnings
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name

from .package_index import (
    IndexUnavailable,
    PackageNotFound,
    VersionIndex,
    best_version,
    cached_index,
    is_offline,
    pypi_versions,
)


def package_dependencies(directory: str) -> Set[str]:
    """
    Normalised names of the dependencies declared by the directory's pyproject.toml
    ([project] dependencies and its extras). Empty when there is none or it cannot be read.

    A requirements.txt that repeats them with ranges is not an oversight: it mirrors the
    package's contract, and pinning exact versions in a library would stop it from being
    installed alongside other packages.
    """
    path = os.path.join(directory, "pyproject.toml")
    if not os.path.isfile(path):
        return set()
    from .vulnerabilities import _load_toml

    try:
        project = _load_toml(path).get("project") or {}
    except (OSError, ValueError):
        return set()
    texts = list(project.get("dependencies") or [])
    for group in (project.get("optional-dependencies") or {}).values():
        texts.extend(group)
    names: Set[str] = set()
    for text in texts:
        try:
            names.add(canonicalize_name(Requirement(str(text)).name))
        except InvalidRequirement:
            continue
    return names


# PEP 440 operators that set a minimum version: "==1.*" and "~=1.2" do too.
_LOWER_BOUND_OPERATORS = frozenset({"==", "===", ">=", ">", "~="})
# A Poetry constraint that sets a minimum version: ^1.2, ~1.2, ~=1.2, >=1.2, >1.2, ==1.2, =1.2 or 1.2.
_POETRY_LOWER_BOUND_RE = re.compile(r"^(?:\^|~=?|>=?|==?)?\d")


def _strings(value: Any) -> List[str]:
    """The strings of a TOML array; anything else (a table, a malformed value) declares nothing."""
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


def _has_lower_bound(specifier: SpecifierSet) -> bool:
    return any(spec.operator in _LOWER_BOUND_OPERATORS for spec in specifier)


def _poetry_has_lower_bound(constraint: str) -> bool:
    """Poetry's syntax: commas or spaces join conditions and '||' separates alternatives."""
    for alternative in constraint.split("||"):
        tokens = re.sub(r"([<>=!^~]+)\s+", r"\1", alternative).replace(",", " ").split()
        if not any(_POETRY_LOWER_BOUND_RE.match(token) for token in tokens):
            return False
    return True


def _poetry_constraints(spec: Any) -> List[str]:
    """
    The version constraints of a Poetry dependency. One from a git repository, a path or a
    URL names its source instead and has none.
    """
    constraints = []
    for entry in spec if isinstance(spec, list) else [spec]:
        if not isinstance(entry, dict):
            constraints.append(str(entry))
        elif not any(key in entry for key in ("git", "path", "url")):
            constraints.append(str(entry.get("version", "")))
    return constraints


class _LineFinder:
    """Line numbers of declarations in a TOML file: the n-th time a text is asked for, its n-th line."""

    def __init__(self, lines: List[str]) -> None:
        self._lines = lines
        self._asked: Dict[str, int] = {}

    def find(self, key: str, pattern: "re.Pattern[str]") -> int:
        wanted = self._asked.get(key, 0)
        self._asked[key] = wanted + 1
        hits = [idx for idx, line in enumerate(self._lines, 1) if pattern.search(line)]
        return hits[wanted] if wanted < len(hits) else 0

    def requirement(self, text: str) -> int:
        return self.find(text, re.compile(r"""(["'])""" + re.escape(text) + r"\1"))

    def poetry_key(self, name: str) -> int:
        return self.find("poetry:" + name, re.compile(r"""^\s*["']?""" + re.escape(name) + r"""["']?\s*="""))


def _no_minimum_finding(name: str, shown: str, line: int) -> Tuple[str, str, str]:
    where = f"Line {line}: " if line else ""
    return (name, "LOW",
            f"{where}dependency '{shown}' sets no minimum version, so old releases, with their known "
            "vulnerabilities, satisfy it too. Declare the oldest version that works (>=x.y).")


@dataclass
class FixPlan:
    """Proposed changes to a requirements.txt. Nothing is written until apply() is called."""

    filepath: str
    original: List[str]
    fixed: List[str]
    changes: List[Tuple[int, str, str]] = field(default_factory=list)      # (line, before, after)
    unresolved: List[Tuple[int, str, str]] = field(default_factory=list)   # (line, package, reason)

    def apply(self) -> None:
        if self.changes:
            with open(self.filepath, "w", encoding="utf-8") as f:
                f.writelines(self.fixed)


class DependencyAuditor:
    """
    Dependency auditor for requirements.txt and package.json.

    Flags unpinned dependencies and open ranges (>=, ~=), and can pin them to the newest
    version published on PyPI that satisfies the declaration. It never invents a version and
    never pins to the lower bound of a range.
    """

    _REQ_RE = re.compile(
        r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*(?:\[[A-Za-z0-9_,\s-]+\])?)\s*"
        r"(?:(==|>=|<=|~=|!=|>|<)\s*([A-Za-z0-9_.+!*,-]+))?\s*"
        r"(;[^#]*)?$"
    )

    @staticmethod
    def _parse_requirement_line_full(line: str) -> Optional[Tuple[str, Optional[str], Optional[str], str, str]]:
        """
        Split a requirement line into (name, operator, version, environment marker, trailing
        comment). None for blank lines, comments and pip options (-r, -e, --index-url...).
        """
        raw = line.rstrip("\r\n")
        stripped = raw.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("-"):
            return None
        cmt_match = re.match(r"^(.*?)(\s+#.*)?$", raw)
        body = cmt_match.group(1) if cmt_match else raw
        comment = (cmt_match.group(2) or "") if cmt_match else ""
        m = DependencyAuditor._REQ_RE.match(body.strip())
        if not m:
            return None
        name, op, ver = m.group(1), m.group(2), m.group(3)
        marker = (m.group(4) or "").strip()
        return name, op, ver, marker, comment

    @staticmethod
    def _parse_requirement_line(line: str) -> Optional[Tuple[str, Optional[str], Optional[str]]]:
        """
        (name, operator, version), or None when the line is not a requirement.
        """
        full = DependencyAuditor._parse_requirement_line_full(line)
        if not full:
            return None
        return full[0], full[1], full[2]

    @staticmethod
    def resolve_package_version(
        package_name: str,
        *,
        specifier: str = "",
        use_pypi: bool = True,
        timeout: float = 10.0,
        index: Optional[VersionIndex] = None,
    ) -> Optional[str]:
        """
        The newest stable, non-yanked version that satisfies specifier.

        None when it cannot be known (no network, use_pypi=False or unknown package). There is
        deliberately no local catalogue: a hardcoded version list goes stale and ends up
        recommending versions with known vulnerabilities.
        """
        if index is None:
            if not use_pypi or is_offline():
                return None
            index = lambda name: pypi_versions(name, timeout=timeout)  # noqa: E731
        try:
            return best_version(index(package_name), specifier)
        except (IndexUnavailable, PackageNotFound):
            return None

    @staticmethod
    def audit_requirements_txt(filepath: str) -> List[Tuple[str, str, str]]:
        """
        Audit a requirements.txt file.
        Returns a list of (package, risk level, recommendation) tuples. Ranges that mirror the
        dependencies declared in a sibling pyproject.toml are not reported.
        """
        findings = []
        if not os.path.exists(filepath):
            return [("N/A", "INFO", f"File {filepath} not found.")]

        declared = package_dependencies(os.path.dirname(os.path.abspath(filepath)))
        with open(filepath, "r", encoding="utf-8") as f:
            for line_idx, line in enumerate(f, 1):
                parsed = DependencyAuditor._parse_requirement_line(line)
                if not parsed:
                    continue
                name, op, ver = parsed
                if op in (">=", "~=") and canonicalize_name(name.split("[", 1)[0]) in declared:
                    continue
                if op is None:
                    findings.append((
                        name,
                        "MEDIUM",
                        f"Line {line_idx}: dependency '{name}' does not pin a version (==x.y.z). Installs can pick up unwanted changes."
                    ))
                elif op == ">=":
                    findings.append((
                        f"{name}{op}{ver}",
                        "LOW",
                        f"Line {line_idx}: dependency '{name}{op}{ver}' uses '>='. Pin the exact version for reproducible environments."
                    ))
                elif op == "~=":
                    findings.append((
                        f"{name}{op}{ver}",
                        "LOW",
                        f"Line {line_idx}: dependency '{name}{op}{ver}' uses '~='. Pin with == for reproducible builds."
                    ))

        if not findings:
            findings.append(("ALL", "OK", "Every dependency is pinned to an exact version."))

        return findings

    @staticmethod
    def audit_pyproject_toml(filepath: str) -> List[Tuple[str, str, str]]:
        """
        Audit the dependencies a pyproject.toml declares: [project] dependencies and its extras,
        [dependency-groups] and Poetry's dependencies and groups.

        They are the package's contract, so ranges are the right way to write them: pinning
        exact versions would keep a library from being installed alongside other packages. What
        is flagged is a dependency with no minimum version, which old releases also satisfy.
        Dependencies taken from a URL, a git repository or a path, and the project itself (as in
        an extra that installs other extras), are not checked.
        """
        if not os.path.exists(filepath):
            return [("N/A", "INFO", f"File {filepath} not found.")]
        from .vulnerabilities import _load_toml

        try:
            toml = _load_toml(filepath)
            with open(filepath, "r", encoding="utf-8") as f:
                lines = _LineFinder(f.read().splitlines())
        except (OSError, ValueError) as exc:
            return [("PYPROJECT.TOML", "ERROR", f"Could not parse the file: {exc}")]

        project = toml.get("project") or {}
        own = canonicalize_name(str(project["name"])) if project.get("name") else None
        texts = _strings(project.get("dependencies"))
        for group in (project.get("optional-dependencies") or {}).values():
            texts.extend(_strings(group))
        # A group can also include another one ({include-group = "..."}), which is no requirement.
        for group in (toml.get("dependency-groups") or {}).values():
            texts.extend(_strings(group))

        findings = []
        for text in texts:
            line = lines.requirement(text)
            try:
                req = Requirement(text)
            except InvalidRequirement:
                continue
            if req.url or canonicalize_name(req.name) == own or _has_lower_bound(req.specifier):
                continue
            findings.append(_no_minimum_finding(req.name, text.split(";", 1)[0].strip(), line))

        poetry = (toml.get("tool") or {}).get("poetry") or {}
        tables = [poetry.get("dependencies"), poetry.get("dev-dependencies")]
        tables.extend(group.get("dependencies") for group in (poetry.get("group") or {}).values()
                      if isinstance(group, dict))
        for table in tables:
            for name, spec in (table if isinstance(table, dict) else {}).items():
                if name.lower() == "python":
                    continue
                line = lines.poetry_key(name)
                for constraint in _poetry_constraints(spec):
                    if not _poetry_has_lower_bound(constraint):
                        findings.append(_no_minimum_finding(name, f'{name} = "{constraint}"', line))
                        break

        if not findings:
            findings.append(("ALL", "OK", "Every dependency declares a minimum version."))
        return findings

    @staticmethod
    def plan_requirements_fix(
        filepath: str,
        *,
        pin_ranges: bool = True,
        index: Optional[VersionIndex] = None,
        timeout: float = 10.0,
    ) -> "FixPlan":
        """
        Work out the changes without writing anything.

        - No version: `==` the newest published version.
        - `>=`, `~=` or `>` (with pin_ranges): `==` the newest version that satisfies the range.
        Anything that cannot be resolved (no network, unknown package, no version satisfies
        the range) is left as it is and reported in `unresolved`. Environment markers and
        trailing comments are preserved.
        """
        if index is None:
            if is_offline():
                index = DependencyAuditor._offline_index
            else:
                index = lambda name: pypi_versions(name, timeout=timeout)  # noqa: E731
        lookup = cached_index(index)

        with open(filepath, "r", encoding="utf-8") as f:
            lines = f.readlines()

        plan = FixPlan(filepath=filepath, original=lines, fixed=list(lines))
        for idx, line in enumerate(lines):
            parsed = DependencyAuditor._parse_requirement_line_full(line)
            if not parsed:
                continue
            name, op, ver, marker, comment = parsed
            if op is None:
                specifier = ""
            elif pin_ranges and op in (">=", "~=", ">"):
                specifier = f"{op}{ver}"
            else:
                continue
            try:
                new_ver = best_version(lookup(name), specifier)
            except PackageNotFound:
                plan.unresolved.append((idx + 1, name, "not found on PyPI"))
                continue
            except IndexUnavailable as exc:
                plan.unresolved.append((idx + 1, name, str(exc)))
                continue
            if new_ver is None:
                plan.unresolved.append((idx + 1, name, f"no published version satisfies '{specifier}'"))
                continue
            marker_part = f" {marker}" if marker else ""
            newline = "\n" if line.endswith("\n") else ""
            plan.fixed[idx] = f"{name}=={new_ver}{marker_part}{comment}{newline}"
            plan.changes.append((idx + 1, line.rstrip("\r\n"), plan.fixed[idx].rstrip("\r\n")))
        return plan

    @staticmethod
    def _offline_index(name: str) -> List[str]:
        raise IndexUnavailable("offline mode (AGENTES_OFFLINE)")

    @staticmethod
    def auto_fix_requirements_txt(
        filepath: str,
        default_version: Optional[str] = None,
        *,
        pin_ranges: bool = True,
        use_pypi: bool = True,
        index: Optional[VersionIndex] = None,
    ) -> Tuple[str, int]:
        """
        Pin the versions in a requirements.txt and rewrite it. Returns (path, number of changes).

        default_version is accepted so existing callers keep working, but it is ignored (with
        a DeprecationWarning): pinning a made-up version can point at one that does not exist
        or has known vulnerabilities. With use_pypi=False and no index, nothing changes.
        """
        if default_version is not None:
            warnings.warn(
                "default_version has no effect: versions are resolved on PyPI.",
                DeprecationWarning, stacklevel=2,
            )
        if not os.path.exists(filepath):
            return filepath, 0
        if index is None and not use_pypi:
            return filepath, 0
        plan = DependencyAuditor.plan_requirements_fix(filepath, pin_ranges=pin_ranges, index=index)
        plan.apply()
        return filepath, len(plan.changes)

    @staticmethod
    def audit_package_json(filepath: str) -> List[Tuple[str, str, str]]:
        """
        Audit a Node.js package.json: dependencies and devDependencies declared with '^', '~'
        or '*' instead of an exact version.
        """
        findings = []
        if not os.path.exists(filepath):
            return [("N/A", "INFO", f"File {filepath} not found.")]

        try:
            with open(filepath, "r", encoding="utf-8") as f:
                data = json.load(f)

            deps = data.get("dependencies", {})
            dev_deps = data.get("devDependencies", {})
            all_deps = {**deps, **dev_deps}

            for pkg, ver in all_deps.items():
                if ver.startswith("^") or ver.startswith("~") or ver == "*":
                    findings.append((
                        pkg,
                        "MEDIUM",
                        f"Version '{ver}' of '{pkg}' uses a wildcard ('^', '~', '*'). Pinning the exact version makes builds stable and reproducible."
                    ))

            if not findings:
                findings.append(("ALL", "OK", "Every dependency in package.json has an exact version."))

        except Exception as e:
            findings.append(("PACKAGE.JSON", "ERROR", f"Could not parse the file: {str(e)}"))

        return findings
