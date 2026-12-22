"""The tools that Claude can use. Every one only reads; the work is done in scanner.py."""

import functools
import logging
import threading
from collections.abc import Callable
from typing import Annotated, Any, Literal, TypeVar

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import Field

from .projects import ProjectError
from .scanner import ScanError, Scanner

T = TypeVar("T")

access_log = logging.getLogger("vm_guard_mcp.access")

# When several people scan at once, the rest wait their turn.
_scans = threading.BoundedSemaphore(2)

Project = Annotated[str, Field(description="A name from list_projects.")]
IncludeDev = Annotated[bool, Field(description="Also check packages that are only used for development.")]
Limit = Annotated[int, Field(ge=1, le=100, description="The most packages to show for each app, most urgent first.")]


def register_tools(server: MCPServer, scanner: Scanner) -> None:
    tool = _read_only(server)

    @tool
    def list_projects() -> dict[str, Any]:
        """List the projects on the server, with the dependency files found in each and how many packages they hold."""
        return scanner.list_projects()

    @tool
    def scan_all(include_dev: IncludeDev = True) -> dict[str, Any]:
        """Check every project for vulnerable packages. Gives a short summary for each with attention scores from 1 to 10, most urgent first."""
        return scanner.scan_all(include_dev)

    @tool
    def scan_project(
        project: Project,
        min_severity: Annotated[
            Literal["critical", "high", "moderate", "low"], Field(description="Leave out packages with only less severe problems.")
        ] = "low",
        include_dev: IncludeDev = True,
        limit: Limit = 25,
    ) -> dict[str, Any]:
        """Check one project. For each vulnerable package: an attention score from 1 to 10 with its rank and reasons, the advisories, the severity, what requires it, and the version to move to."""
        return scanner.scan_project(project, min_severity, include_dev, limit)

    @tool
    def suggest_upgrades(project: Project, include_dev: IncludeDev = True, limit: Limit = 25) -> dict[str, Any]:
        """Suggest the patch version or required upgrade for each vulnerable package of a project, with a command as text.

        Most urgent first, with an attention score from 1 to 10.

        Nothing is run. The commands are for a person to review and run.
        """
        return scanner.suggest_upgrades(project, include_dev, limit)

    @tool
    def get_advisory(
        advisory_id: Annotated[str, Field(description="An id from scan_project, such as GHSA-f9x3-7vq9-cph6.")],
    ) -> dict[str, Any]:
        """Get one advisory in full: description, affected packages, fixed versions and links."""
        return scanner.get_advisory(advisory_id)


def _read_only(server: MCPServer) -> Callable[[Callable[..., T]], Callable[..., T]]:
    """Adds a function as a tool that is marked as read-only, records who used it, and explains its errors."""
    register = server.tool(
        annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=True),
        structured_output=False,
    )

    def tool(function: Callable[..., T]) -> Callable[..., T]:
        @functools.wraps(function)
        def recorded(*args: Any, **kwargs: Any) -> T:
            if login := get_access_token():
                access_log.info("%r used %s, project %r", login.subject, function.__name__, kwargs.get("project"))
            with _scans:
                try:
                    return function(*args, **kwargs)
                except (ProjectError, ScanError) as error:
                    raise ToolError(str(error)) from error

        return register(recorded)

    return tool
