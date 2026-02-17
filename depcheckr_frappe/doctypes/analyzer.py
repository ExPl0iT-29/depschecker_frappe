"""Doctype dependency analyzer."""

import json
from pathlib import Path
from typing import Dict, List, Set, Tuple


class DoctypeAnalyzer:
    """Analyzes doctype dependencies and relationships."""

    def __init__(self, bench_path: str):
        """Initialize doctype analyzer.

        Args:
            bench_path: Path to bench directory
        """
        self.bench_path = Path(bench_path)
        self.apps_path = self.bench_path / "apps"
        self.doctypes: Dict[str, Dict] = {}
        self.relationships: Dict[str, Set[str]] = {}

    def analyze(self) -> Dict:
        """Analyze all doctypes across apps.

        Returns:
            Dictionary with doctype analysis results
        """
        if not self.apps_path.exists():
            return {"doctypes": [], "relationships": {}, "total_count": 0}

        # Scan all apps for doctypes
        for app_dir in self.apps_path.iterdir():
            if not app_dir.is_dir() or app_dir.name.startswith("."):
                continue

            doctype_dir = app_dir / "doctype"
            if doctype_dir.exists():
                self._scan_app_doctypes(app_dir.name, doctype_dir)

        # Build relationship graph
        self._build_relationship_graph()

        return {
            "doctypes": list(self.doctypes.values()),
            "relationships": {
                name: list(deps) for name, deps in self.relationships.items()
            },
            "total_count": len(self.doctypes),
        }

    def _scan_app_doctypes(self, app_name: str, doctype_dir: Path) -> None:
        """Scan doctypes in an app directory."""
        for doctype_subdir in doctype_dir.iterdir():
            if not doctype_subdir.is_dir():
                continue

            doctype_json = doctype_subdir / f"{doctype_subdir.name}.json"
            if doctype_json.exists():
                doctype_info = self._parse_doctype_json(
                    app_name, doctype_subdir.name, doctype_json
                )
                if doctype_info:
                    full_name = f"{app_name}.{doctype_subdir.name}"
                    self.doctypes[full_name] = doctype_info

    def _parse_doctype_json(
        self, app_name: str, doctype_name: str, json_path: Path
    ) -> Dict:
        """Parse a doctype JSON file."""
        doctype_info = {
            "app": app_name,
            "name": doctype_name,
            "full_name": f"{app_name}.{doctype_name}",
            "fields": [],
            "links": [],
            "child_tables": [],
            "dynamic_links": [],
        }

        try:
            with open(json_path, "r", encoding="utf-8") as f:
                doctype_data = json.load(f)

            doctype_info["doctype"] = doctype_data.get("doctype")
            doctype_info["module"] = doctype_data.get("module")
            doctype_info["is_child_table"] = doctype_data.get("istable", False)

            # Parse fields
            fields = doctype_data.get("fields", [])
            for field in fields:
                field_info = {
                    "name": field.get("fieldname"),
                    "type": field.get("fieldtype"),
                    "options": field.get("options"),
                }
                doctype_info["fields"].append(field_info)

                # Extract link fields
                if field.get("fieldtype") == "Link":
                    link_to = field.get("options")
                    if link_to:
                        doctype_info["links"].append(link_to)

                # Extract dynamic link fields
                if field.get("fieldtype") == "Dynamic Link":
                    doctype_info["dynamic_links"].append(field.get("options"))

                # Extract child table fields
                if field.get("fieldtype") == "Table":
                    child_table = field.get("options")
                    if child_table:
                        doctype_info["child_tables"].append(child_table)

        except (json.JSONDecodeError, IOError, UnicodeDecodeError):
            pass

        return doctype_info

    def _build_relationship_graph(self) -> None:
        """Build relationship graph between doctypes."""
        self.relationships = {}

        for doctype_name, doctype_info in self.doctypes.items():
            self.relationships[doctype_name] = set()

            # Add link relationships
            for link in doctype_info.get("links", []):
                # Try to find matching doctype
                for other_name, other_info in self.doctypes.items():
                    if (
                        other_info.get("name") == link
                        or other_info.get("full_name") == link
                        or other_name.endswith(f".{link}")
                    ):
                        self.relationships[doctype_name].add(other_name)

            # Add child table relationships
            for child_table in doctype_info.get("child_tables", []):
                for other_name, other_info in self.doctypes.items():
                    if (
                        other_info.get("name") == child_table
                        or other_info.get("full_name") == child_table
                        or other_name.endswith(f".{child_table}")
                    ):
                        self.relationships[doctype_name].add(other_name)

    def find_circular_references(self) -> List[List[str]]:
        """Find circular references in doctype relationships."""
        cycles = []
        visited: Set[str] = set()
        rec_stack: Set[str] = set()

        def dfs(node: str, path: List[str]) -> None:
            if node in rec_stack:
                cycle_start = path.index(node)
                cycle = path[cycle_start:] + [node]
                if len(cycle) > 2:
                    cycles.append(cycle)
                return

            if node in visited:
                return

            visited.add(node)
            rec_stack.add(node)
            path.append(node)

            for neighbor in self.relationships.get(node, set()):
                dfs(neighbor, path)

            rec_stack.remove(node)
            path.pop()

        for doctype_name in self.doctypes:
            if doctype_name not in visited:
                dfs(doctype_name, [])

        return cycles

    def find_broken_references(self) -> List[Tuple[str, str]]:
        """Find doctypes that reference non-existent doctypes."""
        broken = []
        all_doctype_names = set(self.doctypes.keys())
        all_doctype_simple_names = {
            info.get("name"): name for name, info in self.doctypes.items()
        }

        for doctype_name, doctype_info in self.doctypes.items():
            # Check links
            for link in doctype_info.get("links", []):
                if not self._resolve_doctype_reference(link, all_doctype_names, all_doctype_simple_names):
                    broken.append((doctype_name, link))

            # Check child tables
            for child_table in doctype_info.get("child_tables", []):
                if not self._resolve_doctype_reference(
                    child_table, all_doctype_names, all_doctype_simple_names
                ):
                    broken.append((doctype_name, child_table))

        return broken

    def _resolve_doctype_reference(
        self, reference: str, full_names: Set[str], simple_names: Dict[str, str]
    ) -> bool:
        """Check if a doctype reference can be resolved."""
        if reference in full_names:
            return True
        if reference in simple_names:
            return True
        # Check if any doctype ends with this reference
        for name in full_names:
            if name.endswith(f".{reference}"):
                return True
        return False

    def find_orphan_doctypes(self) -> List[str]:
        """Find doctypes with no relationships."""
        orphans = []
        for doctype_name in self.doctypes:
            deps = self.relationships.get(doctype_name, set())
            dependents = set()
            for other_name, other_deps in self.relationships.items():
                if doctype_name in other_deps:
                    dependents.add(other_name)

            if not deps and not dependents:
                orphans.append(doctype_name)

        return orphans

