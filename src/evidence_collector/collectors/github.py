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
    release_commit_match,
)

logger = logging.getLogger(__name__)

_DEFAULT_API = "https://api.github.com"

# Only the GraphQL API says who can write. The `author_association` of the REST API does not:
# a private member of the organization is a CONTRIBUTOR there, and a MEMBER may only read.
_WRITE_ACCESS = """
query($reviews: [ID!]!) {
  nodes(ids: $reviews) { ... on PullRequestReview { authorCanPushToRepository } }
}
"""


@dataclass
class GitHubCollectorConfig:
    """Configuration for the GitHub collector.

    Token must never be None for private repositories. For public
    repositories it is optional, but without it the rate limit is low and a
    review is unknown, because GitHub does not say who can write.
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

    def find_merged_pull_request(self) -> int | None:
        """Return the number of the one pull request that was merged as the release commit.

        None, with a warning, when there is none or more than one. GitHub lists every pull
        request that has the commit, and these do not count: an open one, because anyone can
        make it; one of another repository, which is how a fork gets those of its parent; and
        one that has the commit further back, because the approval is for its last commit.
        """
        repository, commit = self._config.repository, self._release.commit_sha
        with self._reading(f"the pull requests of commit {commit}"):
            pulls = get_all_pages(self._client, f"/repos/{repository}/commits/{commit}/pulls")
        merged = [
            int(pull["number"])
            for pull in pulls
            if pull["merged_at"]
            and pull["base"]["repo"]["full_name"].lower() == repository.lower()
            and release_commit_match(self._release, pull["merge_commit_sha"], pull["head"]["sha"])
        ]
        if len(merged) == 1:
            return merged[0]
        if merged:
            found = "more than one"
            numbers = ", ".join(f"#{number}" for number in merged)
            advice = f"Give the number of the one to read: {numbers}."
        else:
            found = "no"
            advice = (
                "If one was merged a moment ago, run this again. Otherwise give its number, "
                "or record the review in an attestation."
            )
        logger.warning(
            "No code review was read: %s merged pull request of %s has commit %s as its merge "
            "commit or its last commit. %s",
            found,
            repository,
            commit,
            advice,
        )
        return None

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
        approvals, stale_approvals, changes_requested = _review_decisions(reviews_payload, head_sha)
        with self._reading(f"the write access of the reviewers of pull request {pull_number}"):
            can_write, problem = self._write_access(approvals)
        approvers = {login for login in approvals if can_write[login]}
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
        _note_approvals_left_out(payload, list(can_write.values()), problem)
        return normalize_pr_metadata(payload, self._release)

    def _write_access(self, approvals: dict[str, str]) -> tuple[dict[str, bool | None], str]:
        """Return whether each author of ``approvals`` can write to the repository now.

        A value is None when GitHub does not say, and the text is its reason.
        """
        unknown = dict.fromkeys(approvals)
        if not approvals:
            return unknown, ""
        if "Authorization" not in self._client.headers:
            return unknown, "GITHUB_TOKEN is not set"
        # GitHub Enterprise Server has it at /api/graphql, next to the REST API at /api/v3.
        address = self._client.base_url.join("../graphql")
        question = {"query": _WRITE_ACCESS, "variables": {"reviews": list(approvals.values())}}
        response = self._client.post(address, json=question)
        response.raise_for_status()
        answer = response.json()
        nodes = (answer.get("data") or {}).get("nodes") or []
        said = [(node or {}).get("authorCanPushToRepository") for node in nodes]
        errors = answer.get("errors") or [{"message": "it gave no reason"}]
        return unknown | dict(zip(approvals, said, strict=False)), str(errors[0].get("message"))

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
    404: "check that it exists; a private repository needs a GITHUB_TOKEN that can read it",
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


def _review_decisions(reviews: list[Any], head_sha: str | None) -> tuple[dict[str, str], int, int]:
    """Return (approvals on head, stale approvals, outstanding change requests).

    The approvals are the ids of the reviews by the login of their author.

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
    approvals: dict[str, str] = {}
    stale = 0
    changes_requested = 0
    for login, review in latest.items():
        state = review.get("state")
        if state == "CHANGES_REQUESTED":
            changes_requested += 1
        elif state == "APPROVED":
            if head_sha and review.get("commit_id") == head_sha:
                approvals[login] = str(review.get("node_id"))
            else:
                stale += 1
    return approvals, stale, changes_requested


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


def _note_approvals_left_out(
    payload: dict[str, Any], can_write: list[bool | None], problem: str
) -> None:
    """Record the approvals that do not count because of who gave them, and warn.

    A key exists only when there is such an approval, so every other bundle
    keeps its digest.
    """
    if ineligible := can_write.count(False):
        payload["ineligible_approvals"] = ineligible
        logger.warning(
            "PR #%s: %d approval(s) on the head commit came from accounts that cannot write to "
            "the repository now. They are not counted.",
            payload["number"],
            ineligible,
        )
    if unverified := can_write.count(None):
        payload["unverified_approvals"] = unverified
        logger.warning(
            "PR #%s: %d approval(s) on the head commit are not counted, because GitHub did not "
            "say whether their accounts can write to the repository (%s).",
            payload["number"],
            unverified,
            problem,
        )
