"""GitHub / GitHub Actions collector.

This module is intentionally a thin adapter around `httpx`. It returns
*payload dicts* rather than `NormalizedEvidence` so the normalization layer
remains the single place where canonical contracts are built.

Security posture:

- credentials are read from the environment (`GITHUB_TOKEN`) or passed
  explicitly; they are never logged or echoed back to the bundle
- payloads are not logged; `httpx` logs the method, URL and status of each
  request at INFO level
- every request has a time limit and is sent once. One that fails ends the
  run, so nothing is recorded from a partial answer
"""

from __future__ import annotations

import logging
import os
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import httpx

from evidence_collector.collectors._http import CodeHostError, api_client, checked_token
from evidence_collector.collectors._pagination import get_all_pages
from evidence_collector.domain.models import NormalizedEvidence, ReleaseContext
from evidence_collector.normalizers import (
    normalize_pr_metadata,
    normalize_workflow_run,
)

logger = logging.getLogger(__name__)

_DEFAULT_API = "https://api.github.com"


@dataclass
class GitHubCollectorConfig:
    """Configuration for the GitHub collector.

    Token must never be None for private repositories. For public
    repositories the token is optional but strongly recommended due to
    unauthenticated rate limits.
    """

    repository: str
    api_base: str = _DEFAULT_API
    # Kept out of the generated `repr`; see the note on the GitLab config for
    # why the default one was a hazard even with nothing logging it today.
    token: str | None = field(default=None, repr=False)
    user_agent: str = "secure-sdlc-evidence-collector/4.3.6"  # x-release-please-version

    @classmethod
    def from_env(cls, repository: str, api_base: str = _DEFAULT_API) -> GitHubCollectorConfig:
        return cls(
            repository=repository,
            api_base=api_base,
            token=os.getenv("GITHUB_TOKEN") or None,
        )


class GitHubCollector:
    """Collects pull request and workflow run metadata from GitHub."""

    def __init__(
        self,
        config: GitHubCollectorConfig,
        release: ReleaseContext,
        *,
        client: httpx.Client | None = None,
    ) -> None:
        self._config = config
        self._release = release
        self._owned_client = client is None
        self._client = client or api_client(config.api_base, self._default_headers())

    def _default_headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": self._config.user_agent,
        }
        if token := checked_token("GITHUB_TOKEN", self._config.token):
            headers["Authorization"] = f"Bearer {token}"
        return headers

    def close(self) -> None:
        if self._owned_client:
            self._client.close()

    def __enter__(self) -> GitHubCollector:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def _get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        response = self._client.get(path, params=params)
        response.raise_for_status()
        return response.json()

    @contextmanager
    def _reading(self, what: str) -> Iterator[None]:
        """Turn a failed request into one sentence that names what was asked for."""
        wanted = f"{what} of {self._config.repository} could not be read"
        try:
            yield
        except httpx.HTTPStatusError as exc:
            raise CodeHostError(f"{wanted}: {_refusal(exc.response)}") from exc
        except httpx.RequestError as exc:
            detail = str(exc) or type(exc).__name__
            raise CodeHostError(
                f"{wanted}: no answer from {exc.request.url.host} ({detail})"
            ) from exc
        except ValueError as exc:
            raise CodeHostError(f"{wanted}: the answer is not JSON") from exc

    def collect_pull_request(self, pull_number: int) -> NormalizedEvidence:
        owner_repo = self._config.repository
        with self._reading(f"pull request {pull_number}"):
            pr_payload: dict[str, Any] = self._get(f"/repos/{owner_repo}/pulls/{pull_number}")
            reviews_payload = get_all_pages(
                self._client, f"/repos/{owner_repo}/pulls/{pull_number}/reviews"
            )
        requested_reviewers = pr_payload.get("requested_reviewers") or []
        reviewers_required = max(
            len(requested_reviewers),
            1,
        )

        head_sha = (pr_payload.get("head") or {}).get("sha")
        approvers, stale_approvals, changes_requested = _review_decisions(reviews_payload, head_sha)
        reviewers_approved = len(approvers)
        # The field name predates commit binding. It now means "at least one
        # counted approval was given on the PR head commit"; commit dates are
        # author-controlled and are no longer consulted.
        last_approval_after_last_commit = reviewers_approved > 0

        payload = {
            "number": pull_number,
            "title": pr_payload.get("title"),
            "author": (pr_payload.get("user") or {}).get("login"),
            "html_url": pr_payload.get("html_url"),
            "merged": bool(pr_payload.get("merged")),
            "base": (pr_payload.get("base") or {}).get("ref"),
            "head": (pr_payload.get("head") or {}).get("ref"),
            "reviewers_required": reviewers_required,
            "reviewers_approved": reviewers_approved,
            "last_approval_after_last_commit": last_approval_after_last_commit,
            "head_sha": head_sha,
            "merge_commit_sha": pr_payload.get("merge_commit_sha"),
            "stale_approvals": stale_approvals,
            "changes_requested": changes_requested,
            "collected_at": datetime.now(tz=UTC).isoformat(),
        }
        _note_bot_approvals(payload, approvers, reviews_payload)
        return normalize_pr_metadata(payload, self._release)

    def collect_workflow_run(self, run_id: int) -> NormalizedEvidence:
        owner_repo = self._config.repository
        with self._reading(f"workflow run {run_id}"):
            run_payload: dict[str, Any] = self._get(f"/repos/{owner_repo}/actions/runs/{run_id}")
        payload = {
            "run_id": run_id,
            "workflow_name": run_payload.get("name"),
            "conclusion": run_payload.get("conclusion"),
            "status": run_payload.get("status"),
            "event": run_payload.get("event"),
            "head_sha": run_payload.get("head_sha"),
            "html_url": run_payload.get("html_url"),
            "created_at": run_payload.get("created_at"),
            "updated_at": run_payload.get("updated_at"),
        }
        return normalize_workflow_run(payload, self._release)


# What to do about the answers that a wrong option or token gives.
_ADVICE = {
    301: "the repository was renamed or moved, give its new name",
    401: "the token in GITHUB_TOKEN is not accepted",
    404: "check the number and the repository; a private one needs a GITHUB_TOKEN that can read it",
}


def _refusal(response: httpx.Response) -> str:
    """What GitHub answered, and what to do about it or else what GitHub says about it."""
    status = response.status_code
    if status in {403, 429} and response.headers.get("x-ratelimit-remaining") == "0":
        # The text of GitHub names the IP address of the caller here.
        advice = "the rate limit is used up; wait, or set GITHUB_TOKEN if it is not set"
    else:
        advice = _ADVICE.get(status) or _message(response)
    answer = f"GitHub answered {status} {response.reason_phrase}"
    return f"{answer}: {advice}" if advice else answer


def _message(response: httpx.Response) -> str:
    """The `message` of an error answer, or nothing when the body is not from the API."""
    try:
        body = response.json()
    except ValueError:
        return ""
    return str(body.get("message") or "") if isinstance(body, dict) else ""


# Review states that set a reviewer's decision. COMMENTED and PENDING do not
# change it, which is how GitHub computes the review decision too.
_DECISIVE_STATES = frozenset({"APPROVED", "CHANGES_REQUESTED", "DISMISSED"})


def _review_decisions(reviews: list[Any], head_sha: str | None) -> tuple[set[str], int, int]:
    """Return (approvers on head, stale approvals, outstanding change requests).

    GitHub lists reviews in chronological order, so the last decisive review
    of each reviewer is their current decision. An approval counts only when
    it was submitted on the PR head commit (`commit_id == head.sha`).
    """
    latest: dict[str, dict[str, Any]] = {}
    for review in reviews:
        if not isinstance(review, dict) or review.get("state") not in _DECISIVE_STATES:
            continue
        login = (review.get("user") or {}).get("login")
        if isinstance(login, str) and login:
            latest[login] = review
    approvers: set[str] = set()
    stale = 0
    changes_requested = 0
    for login, review in latest.items():
        state = review.get("state")
        if state == "CHANGES_REQUESTED":
            changes_requested += 1
        elif state == "APPROVED":
            if head_sha and review.get("commit_id") == head_sha:
                approvers.add(login)
            else:
                stale += 1
    return approvers, stale, changes_requested


def _bot_logins(reviews: list[Any]) -> set[str]:
    """Logins the API reports as GitHub App bot accounts (``user.type == "Bot"``).

    A machine user is an ordinary ``User`` account, so it is not told apart
    from a person here.
    """
    logins: set[str] = set()
    for review in reviews:
        user = review.get("user") if isinstance(review, dict) else None
        if isinstance(user, dict) and user.get("type") == "Bot":
            login = user.get("login")
            if isinstance(login, str):
                logins.add(login)
    return logins


def _note_bot_approvals(payload: dict[str, Any], approvers: set[str], reviews: list[Any]) -> None:
    """Record approvals given by bot accounts next to the count, and warn.

    They stay in ``reviewers_approved``, so no verdict moves. The key exists
    only when a bot approved, so every other bundle keeps its digest.
    """
    bot_approvals = len(approvers & _bot_logins(reviews))
    if not bot_approvals:
        return
    payload["bot_approvals"] = bot_approvals
    logger.warning(
        "PR #%s: %d of %d approval(s) on the head commit came from GitHub App bot "
        "accounts. They count as approvals; a control that requires human review "
        "needs a reviewer to confirm that an approver is a person.",
        payload["number"],
        bot_approvals,
        len(approvers),
    )
