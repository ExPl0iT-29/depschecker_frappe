"""Frappe app dependency graph builder."""

from typing import Dict, List, Set, Tuple


class AppDependencyGraph:
    """Builds and analyzes app dependency graphs."""

    def __init__(self, apps: Dict[str, Dict]):
        """Initialize dependency graph.

        Args:
            apps: Dictionary of app information from AppAnalyzer
        """
        self.apps = apps
        self.graph: Dict[str, Set[str]] = {}
        self.reverse_graph: Dict[str, Set[str]] = {}
        self._build_graph()

    def _build_graph(self) -> None:
        """Build dependency graph from app data."""
        self.graph = {}
        self.reverse_graph = {}

        for app_name, app_info in self.apps.items():
            self.graph[app_name] = set()
            self.reverse_graph[app_name] = set()

            # Add required_apps as dependencies
            for required_app in app_info.get("required_apps", []):
                if required_app in self.apps:
                    self.graph[app_name].add(required_app)
                    self.reverse_graph[required_app].add(app_name)

            # Add depends_on as dependencies
            for dep_app in app_info.get("depends_on", []):
                if dep_app in self.apps:
                    self.graph[app_name].add(dep_app)
                    self.reverse_graph[dep_app].add(app_name)

    def get_dependencies(self, app_name: str) -> Set[str]:
        """Get direct dependencies of an app.

        Args:
            app_name: Name of the app

        Returns:
            Set of dependency app names
        """
        return self.graph.get(app_name, set()).copy()

    def get_dependents(self, app_name: str) -> Set[str]:
        """Get apps that depend on this app.

        Args:
            app_name: Name of the app

        Returns:
            Set of dependent app names
        """
        return self.reverse_graph.get(app_name, set()).copy()

    def find_circular_dependencies(self) -> List[List[str]]:
        """Find circular dependencies in the graph.

        Returns:
            List of circular dependency chains
        """
        cycles = []
        visited: Set[str] = set()
        rec_stack: Set[str] = set()

        def dfs(node: str, path: List[str]) -> None:
            if node in rec_stack:
                # Found a cycle
                cycle_start = path.index(node)
                cycle = path[cycle_start:] + [node]
                if len(cycle) > 2:  # Only report cycles with at least 2 nodes
                    cycles.append(cycle)
                return

            if node in visited:
                return

            visited.add(node)
            rec_stack.add(node)
            path.append(node)

            for neighbor in self.graph.get(node, set()):
                dfs(neighbor, path)

            rec_stack.remove(node)
            path.pop()

        for app_name in self.apps:
            if app_name not in visited:
                dfs(app_name, [])

        return cycles

    def get_topological_order(self) -> List[str]:
        """Get topological ordering of apps (if no cycles).

        Returns:
            List of app names in topological order
        """
        in_degree: Dict[str, int] = {app: 0 for app in self.apps}

        # Calculate in-degrees
        for app_name, deps in self.graph.items():
            for dep in deps:
                if dep in in_degree:
                    in_degree[dep] += 1

        # Kahn's algorithm
        queue = [app for app, degree in in_degree.items() if degree == 0]
        result = []

        while queue:
            app = queue.pop(0)
            result.append(app)

            for neighbor in self.graph.get(app, set()):
                if neighbor in in_degree:
                    in_degree[neighbor] -= 1
                    if in_degree[neighbor] == 0:
                        queue.append(neighbor)

        # If we couldn't process all apps, there's a cycle
        if len(result) != len(self.apps):
            return []

        return result

    def get_orphan_apps(self) -> List[str]:
        """Find apps with no dependencies and no dependents.

        Returns:
            List of orphan app names
        """
        orphans = []
        for app_name in self.apps:
            deps = self.get_dependencies(app_name)
            dependents = self.get_dependents(app_name)
            if not deps and not dependents:
                orphans.append(app_name)
        return orphans

    def get_missing_dependencies(self) -> List[Tuple[str, str]]:
        """Find apps that reference dependencies not in the graph.

        Returns:
            List of tuples (app_name, missing_dependency)
        """
        missing = []
        for app_name, app_info in self.apps.items():
            all_deps = set(app_info.get("required_apps", [])) | set(
                app_info.get("depends_on", [])
            )
            for dep in all_deps:
                if dep not in self.apps:
                    missing.append((app_name, dep))
        return missing

