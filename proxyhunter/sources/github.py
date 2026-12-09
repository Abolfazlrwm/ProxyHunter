"""Public GitHub repository source.

Files are downloaded from ``raw.githubusercontent.com``. When ``pattern`` is given,
the repository tree is listed through the GitHub REST API (an optional
``GITHUB_TOKEN`` raises the rate limit; it is only ever sent to ``api.github.com``).
"""

from __future__ import annotations

import fnmatch
import json
import re
from urllib.parse import quote

from proxyhunter.core.exceptions import ConfigurationError, SourceError
from proxyhunter.core.redaction import describe_exception
from proxyhunter.sources.base import BaseSource, RawDocument, SourceContext

_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
_REF_RE = re.compile(r"^[A-Za-z0-9_./-]{1,200}$")
API_ROOT = "https://api.github.com"
RAW_ROOT = "https://raw.githubusercontent.com"


def _safe_path(path: str) -> bool:
    parts = path.split("/")
    return bool(path) and not path.startswith("/") and ".." not in parts and "\\" not in path


class GitHubSource(BaseSource):
    """Files from a public GitHub repository (``repo``, ``ref``, ``paths`` / ``pattern``)."""

    type_name = "github"
    required_fields = ("repo",)

    def validate(self) -> None:
        definition = self.definition
        if not _REPO_RE.match(definition.repo or ""):
            raise ConfigurationError(f"source {self.name!r}: repo must look like 'owner/name'")
        if not _REF_RE.match(definition.ref) or ".." in definition.ref:
            raise ConfigurationError(f"source {self.name!r}: invalid ref")
        if not definition.paths and not definition.pattern:
            raise ConfigurationError(f"source {self.name!r}: set 'paths' or 'pattern'")
        for path in definition.paths:
            if not _safe_path(path):
                raise ConfigurationError(f"source {self.name!r}: invalid path {path!r}")

    def location(self) -> str:
        return f"github.com/{self.definition.repo}"

    def raw_url(self, path: str, ref: str | None = None) -> str:
        """Raw download URL for ``path``."""
        quoted_ref = quote(ref or self.definition.ref, safe="/")
        return f"{RAW_ROOT}/{self.definition.repo}/{quoted_ref}/{quote(path, safe='/')}"

    def _api_headers(self, ctx: SourceContext) -> dict[str, str]:
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        if ctx.github_token:
            headers["Authorization"] = f"Bearer {ctx.github_token}"
        return headers

    async def _list_matching(self, ctx: SourceContext) -> tuple[str, list[str]]:
        headers = self._api_headers(ctx)
        ref = self.definition.ref
        if ref == "HEAD":
            info = json.loads(
                (await ctx.http.get(f"{API_ROOT}/repos/{self.definition.repo}", headers=headers)).text()
            )
            ref = str(info.get("default_branch") or "main")
        tree_url = f"{API_ROOT}/repos/{self.definition.repo}/git/trees/{quote(ref, safe='')}?recursive=1"
        tree = json.loads((await ctx.http.get(tree_url, headers=headers)).text())
        pattern = self.definition.pattern or ""
        matches = sorted(
            entry["path"]
            for entry in tree.get("tree", [])
            if isinstance(entry, dict)
            and entry.get("type") == "blob"
            and isinstance(entry.get("path"), str)
            and fnmatch.fnmatch(entry["path"], pattern)
            and _safe_path(entry["path"])
        )
        return ref, matches

    async def fetch(self, ctx: SourceContext) -> list[RawDocument]:
        ref = self.definition.ref
        paths = list(dict.fromkeys(self.definition.paths))
        if self.definition.pattern:
            ref, matches = await self._list_matching(ctx)
            paths.extend(path for path in matches if path not in paths)
        documents: list[RawDocument] = []
        errors: list[str] = []
        for path in paths[: self.definition.max_files]:
            url = self.raw_url(path, ref)
            try:
                response = await ctx.http.get(url)
            except Exception as exc:  # keep other files of the same repository
                errors.append(f"{path}: {describe_exception(exc)}")
                ctx.logger.warning("source.github.file_failed", source=self.name, path=path, error=errors[-1])
                continue
            documents.append(self.document(response.text(), origin=url))
        if not documents and errors:
            raise SourceError("; ".join(errors[:3]))
        return documents
