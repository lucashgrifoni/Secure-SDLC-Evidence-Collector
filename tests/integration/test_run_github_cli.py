"""``run --pull-request`` and ``--workflow-run``, from the command line to the bundle.

GitHub is answered on this machine. The answers have the fields of the real ones that
the collector reads.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from typing import Any

import httpx
import pytest

from tests.conftest import Cli

_HEAD = "f" * 40
_MERGE = "c" * 40
_REPO = "/repos/acme/payments-api"
_PULL = f"{_REPO}/pulls/200"
_RUN = f"{_REPO}/actions/runs/1001"
_TOKEN = "canary-value-of-this-test"  # not a token of any service

Answer = httpx.Response | httpx.RequestError
GitHub = dict[str, Answer]
Run = Callable[..., tuple[int, str, str]]

_APPROVED_PULL: dict[str, Any] = {
    _PULL: {
        "number": 200,
        "title": "Tighten refund limits",
        "user": {"login": "alice", "type": "User"},
        "html_url": "https://github.com/acme/payments-api/pull/200",
        "merged": True,
        "merge_commit_sha": _MERGE,
        "base": {"ref": "main"},
        "head": {"ref": "feature/limits", "sha": _HEAD},
        "requested_reviewers": [],
    },
    f"{_PULL}/reviews": [
        {
            "node_id": "PRR_1",
            "user": {"login": "bob", "type": "User"},
            "state": "APPROVED",
            "commit_id": _HEAD,
        }
    ],
    "/graphql": {"data": {"nodes": [{"authorCanPushToRepository": True}]}},
}


@pytest.fixture
def github(monkeypatch: pytest.MonkeyPatch) -> GitHub:
    """The answer for each path. A path without one gets the 404 of GitHub."""
    answers: GitHub = {
        path: httpx.Response(200, json=body) for path, body in _APPROVED_PULL.items()
    }

    def answer(request: httpx.Request) -> httpx.Response:
        found = answers.get(request.url.path)
        if isinstance(found, httpx.RequestError):
            raise found
        return found or httpx.Response(404, json={"message": "Not Found"})

    client = httpx.Client
    transport = httpx.MockTransport(answer)
    monkeypatch.setattr(httpx, "Client", lambda **options: client(transport=transport, **options))
    monkeypatch.setenv("GITHUB_TOKEN", _TOKEN)
    return answers


@pytest.fixture
def tokens_sent(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[str | None]]:
    """The `Authorization` of each request that arrived over a real connection.

    A mocked transport never writes the header, and that is where httpx quotes it.
    """
    sent: list[str | None] = []

    class GitHubServer(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.rfile.read(int(self.headers["Content-Length"] or 0))
            sent.append(self.headers["Authorization"])
            body = json.dumps(_APPROVED_PULL[self.path.partition("?")[0]]).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            self.do_GET()

        def log_message(self, *_: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), GitHubServer)
    Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    here = f"http://127.0.0.1:{server.server_port}"
    client = httpx.Client
    monkeypatch.setattr(
        httpx, "Client", lambda **options: client(**{**options, "base_url": here}, trust_env=False)
    )
    yield sent
    server.shutdown()
    server.server_close()


@pytest.fixture
def run(cli: Cli, tmp_path: Path, sample_release_root: Path) -> Run:
    """The sample release, whose code review comes from GitHub and not from an attestation."""
    attestations = tmp_path / "attestations"
    attestations.mkdir()
    for source in (sample_release_root / "attestations").iterdir():
        if source.name != "code_review.yaml":
            (attestations / source.name).write_bytes(source.read_bytes())

    def command(*options: str, before: tuple[str, ...] = ()) -> tuple[int, str, str]:
        return cli(
            *before,
            "run",
            *("--application", "payments-api", "--repository", "acme/payments-api"),
            *("--release-id", "2026.04.10", "--commit-sha", _MERGE),
            *("--artifacts-dir", sample_release_root / "artifacts"),
            *("--attestations-dir", attestations, "--output-dir", tmp_path / "out"),
            *options,
        )

    return command


def _records(tmp_path: Path, evidence_type: str) -> list[dict[str, Any]]:
    bundle = json.loads((tmp_path / "out" / "bundle.json").read_text(encoding="utf-8"))
    return [e for e in bundle["evidence"] if e["evidence_type"] == evidence_type]


@pytest.mark.integration
def test_an_approved_pull_request_makes_the_release_ready(
    run: Run, github: GitHub, tmp_path: Path
) -> None:
    code, _, err = run("--pull-request", "200")
    assert code == 0, err
    (review,) = _records(tmp_path, "code_review")
    assert (review["status"], review["subject_ref"]) == ("passed", "PR-200")
    assert review["metadata"]["reviewers_approved"] == 1


@pytest.mark.integration
def test_an_account_that_cannot_write_does_not_approve_a_release(
    run: Run, github: GitHub, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    github["/graphql"] = httpx.Response(
        200, json={"data": {"nodes": [{"authorCanPushToRepository": False}]}}
    )
    assert run("--pull-request", "200")[0] == 2
    (review,) = _records(tmp_path, "code_review")
    assert review["status"] == "failed"
    assert "1 approval(s) by accounts that cannot write to the repository now" in review["summary"]
    assert "1 approval(s) on the head commit came from accounts that cannot write" in caplog.text


@pytest.mark.integration
def test_without_a_token_the_review_is_unknown(
    run: Run,
    github: GitHub,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.delenv("GITHUB_TOKEN")
    assert run("--pull-request", "200")[0] == 2
    (review,) = _records(tmp_path, "code_review")
    assert review["status"] == "unknown"
    assert "GITHUB_TOKEN is not set" in caplog.text


@pytest.mark.integration
def test_a_release_without_a_code_review_is_not_ready(run: Run, github: GitHub) -> None:
    assert run()[0] == 2


@pytest.mark.integration
def test_a_workflow_run_is_in_the_bundle(run: Run, github: GitHub, tmp_path: Path) -> None:
    github[_RUN] = httpx.Response(
        200, json={"name": "CI", "conclusion": "success", "status": "completed", "head_sha": _MERGE}
    )
    run("--workflow-run", "1001")
    (record,) = _records(tmp_path, "workflow_run")
    assert (record["status"], record["subject_ref"]) == ("passed", "1001")


# --- the pull request of the release commit -------------------------------------

_OF_COMMIT = f"{_REPO}/commits/{_MERGE}/pulls"


def _listed(
    number: int,
    into: str = "acme/payments-api",
    merged: bool = True,
    merge: str = _MERGE,
    head: str = _HEAD,
) -> dict[str, Any]:
    """A pull request in the list that GitHub gives for a commit."""
    return {
        "number": number,
        "merged_at": "2026-04-10T13:00:00Z" if merged else None,
        "merge_commit_sha": merge,
        "base": {"repo": {"full_name": into}},
        "head": {"sha": head},
    }


@pytest.mark.integration
def test_auto_reads_the_pull_request_that_was_merged_as_the_commit(
    run: Run, github: GitHub, tmp_path: Path
) -> None:
    """And none of the others that GitHub lists for the commit."""
    github[_OF_COMMIT] = httpx.Response(
        200,
        json=[
            _listed(7, merged=False),
            _listed(8, merge="d" * 40),
            _listed(955, into="upstream/payments-api"),
        ],
        headers={"Link": f'<https://api.github.com{_OF_COMMIT}/2>; rel="next"'},
    )
    github[f"{_OF_COMMIT}/2"] = httpx.Response(200, json=[_listed(200, into="Acme/Payments-API")])
    code, _, err = run("--pull-request", "auto")
    assert code == 0, err
    (review,) = _records(tmp_path, "code_review")
    assert (review["status"], review["subject_ref"]) == ("passed", "PR-200")


@pytest.mark.integration
@pytest.mark.parametrize("commit", [_MERGE, _MERGE[:7]])
def test_auto_finds_a_pull_request_by_its_last_commit(
    run: Run, github: GitHub, tmp_path: Path, commit: str
) -> None:
    """The tag of a release pull request is often on that commit and not on the merge."""
    listed = _listed(200, merge="d" * 40, head=_MERGE)
    github[f"{_REPO}/commits/{commit}/pulls"] = httpx.Response(200, json=[listed])
    run("--pull-request", "auto", "--commit-sha", commit)
    (review,) = _records(tmp_path, "code_review")
    assert review["subject_ref"] == "PR-200"


@pytest.mark.integration
@pytest.mark.parametrize(
    ("listed", "warning"),
    [
        ([], "read: no merged pull request of acme/payments-api has"),
        ([_listed(200, merged=False)], "read: no merged pull request of acme/payments-api has"),
        (
            [_listed(200, into="upstream/payments-api")],
            "read: no merged pull request of acme/payments-api has",
        ),
        ([_listed(200, merge="d" * 40)], "read: no merged pull request of acme/payments-api has"),
        ([_listed(7), _listed(200, merge="d" * 40, head=_MERGE)], "the one to read: #7, #200."),
    ],
    ids=["none", "open", "of-the-parent", "an-earlier-commit", "two"],
)
def test_auto_does_not_guess(
    run: Run,
    github: GitHub,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    listed: list[dict[str, Any]],
    warning: str,
) -> None:
    github[_OF_COMMIT] = httpx.Response(200, json=listed)
    assert run("--pull-request", "auto")[0] == 2
    assert _records(tmp_path, "code_review") == []
    assert warning in caplog.text
    assert _MERGE in caplog.text
    assert ("run this again" in caplog.text) == ("#" not in warning)


@pytest.mark.integration
def test_after_a_direct_push_an_attestation_gives_the_review(
    run: Run, github: GitHub, tmp_path: Path, sample_release_root: Path
) -> None:
    github[_OF_COMMIT] = httpx.Response(200, json=[])
    review = tmp_path / "review" / "code_review.yaml"
    review.parent.mkdir()
    review.write_bytes((sample_release_root / "attestations" / review.name).read_bytes())
    code, _, err = run("--pull-request", "auto", "--attestations-dir", str(review.parent))
    assert code == 0, err


@pytest.mark.integration
@pytest.mark.parametrize(
    ("answer", "reason"),
    [
        (
            httpx.Response(422, json={"message": f"No commit found for SHA: {_MERGE}"}),
            "422 Unprocessable Entity: No commit found for SHA",
        ),
        (httpx.Response(404, json={"message": "Not Found"}), "404 Not Found: check that it exists"),
    ],
)
def test_a_commit_that_github_does_not_know_ends_the_run(
    run: Run, github: GitHub, tmp_path: Path, answer: Answer, reason: str
) -> None:
    github[_OF_COMMIT] = answer
    code, _, err = run("--pull-request", "auto")
    assert code == 3
    assert not (tmp_path / "out").exists()
    assert f"the pull requests of commit {_MERGE} of acme/payments-api could not be read: " in err
    assert reason in err


@pytest.mark.integration
def test_the_number_zero_is_a_number(run: Run, github: GitHub) -> None:
    code, _, err = run("--pull-request", "0")
    assert code == 3
    assert "pull request 0 of acme/payments-api could not be read" in err


@pytest.mark.integration
@pytest.mark.parametrize("value", ["latest", "AUTO", "2.5", ""])
def test_a_pull_request_is_a_number_or_auto(
    run: Run, github: GitHub, tmp_path: Path, value: str
) -> None:
    code, _, err = run("--pull-request", value)
    assert code == 3
    assert not (tmp_path / "out").exists()
    assert f"--pull-request must be a number or 'auto'; got '{value}'." in err


# --- a request that fails -------------------------------------------------------

_LIMIT = {"x-ratelimit-remaining": "0"}


@pytest.mark.integration
@pytest.mark.parametrize(
    ("answer", "reason"),
    [
        (httpx.Response(404, json={"message": "Not Found"}), "404 Not Found: check that it exists"),
        (httpx.Response(401, json={"message": "Bad credentials"}), "GITHUB_TOKEN is not accepted"),
        (httpx.Response(301, json={"message": "Moved Permanently"}), "was renamed or moved"),
        (
            httpx.Response(403, json={"message": "Resource not accessible by integration"}),
            "403 Forbidden: Resource not accessible by integration",
        ),
        (
            httpx.Response(403, json={"message": "limit for 203.0.113.7"}, headers=_LIMIT),
            "403 Forbidden: the rate limit is used up",
        ),
        (
            httpx.Response(429, json={"message": "limit for 203.0.113.7"}, headers=_LIMIT),
            "429 Too Many Requests: the rate limit is used up",
        ),
        (httpx.Response(502, text="<html>"), "GitHub answered 502 Bad Gateway"),
        (httpx.Response(500, json=["no", "message"]), "GitHub answered 500 Internal Server Error"),
        (httpx.Response(200, text="<html>Sign in"), "the answer is not JSON"),
        (httpx.Response(200, content="<p>Não".encode("latin-1")), "the answer is not JSON"),
        (httpx.ConnectTimeout("timed out"), "no answer from api.github.com (timed out)"),
        (httpx.ReadTimeout(""), "no answer from api.github.com (ReadTimeout)"),
    ],
)
def test_a_failed_request_ends_in_one_readable_line(
    run: Run, github: GitHub, tmp_path: Path, answer: Answer, reason: str
) -> None:
    github[_PULL] = answer
    code, out, err = run("--pull-request", "200")
    assert code == 3
    assert not (tmp_path / "out").exists()
    assert "pull request 200 of acme/payments-api could not be read: " in err
    assert reason in err
    assert not err.endswith(":")
    for noise in ("HTTPStatusError", "developer.mozilla.org", "--verbose", "203.0.113.7", _TOKEN):
        assert noise not in out + err


@pytest.mark.integration
def test_reviews_that_cannot_be_read_end_the_run(run: Run, github: GitHub) -> None:
    del github[f"{_PULL}/reviews"]
    code, _, err = run("--pull-request", "200")
    assert code == 3
    assert "pull request 200 of acme/payments-api could not be read: GitHub answered 404" in err


@pytest.mark.integration
def test_a_failed_request_is_one_json_event(run: Run, github: GitHub) -> None:
    code, out, _ = run("--workflow-run", "1001", before=("--json-logs",))
    assert code == 3
    (event,) = [json.loads(line) for line in out.splitlines()]
    assert event["event"] == "command_failed"
    assert event["reason"].startswith("workflow run 1001 of acme/payments-api could not be read")


# --- a credential that httpx cannot use -----------------------------------------

_every_output = pytest.mark.parametrize(
    "before", [(), ("--json-logs",), ("--verbose",)], ids=["text", "json-logs", "verbose"]
)


@pytest.mark.integration
@pytest.mark.parametrize("blank", ["\n", "\r\n", " ", "\t"], ids=["lf", "crlf", "space", "tab"])
def test_the_blanks_around_a_token_are_not_sent(
    run: Run, tokens_sent: list[str | None], monkeypatch: pytest.MonkeyPatch, blank: str
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", _TOKEN + blank)
    code, out, err = run("--pull-request", "200", before=("--verbose",))
    assert _TOKEN not in out + err
    assert code == 0
    assert tokens_sent == [f"Bearer {_TOKEN}"] * 3


@pytest.mark.integration
def test_a_token_of_blanks_only_is_no_token(
    run: Run, tokens_sent: list[str | None], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", " \n")
    assert run("--pull-request", "200")[0] == 2
    assert tokens_sent == [None] * 2  # and the GraphQL API is not asked


@pytest.mark.integration
@_every_output
@pytest.mark.parametrize("inside", ["\n", " ", "\u201c"], ids=["line-break", "space", "quote"])
def test_a_token_that_cannot_be_sent_is_refused_and_not_shown(
    run: Run,
    tokens_sent: list[str | None],
    monkeypatch: pytest.MonkeyPatch,
    before: tuple[str, ...],
    inside: str,
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", f"{_TOKEN}{inside}{_TOKEN}")
    code, out, err = run("--pull-request", "200", before=before)
    assert _TOKEN not in out + err
    assert code == 3
    assert "GITHUB_TOKEN has a character that a token cannot have" in out + err
    assert tokens_sent == []


@pytest.mark.integration
@_every_output
def test_the_password_of_a_proxy_is_not_shown(
    run: Run, monkeypatch: pytest.MonkeyPatch, before: tuple[str, ...]
) -> None:
    """The slash ends the host, and httpx takes the password for the port."""
    monkeypatch.setenv("HTTPS_PROXY", f"http://user:{_TOKEN}/2@127.0.0.1:9")
    code, out, err = run("--pull-request", "200", before=before)
    assert _TOKEN not in out + err
    assert code == 3
    assert "HTTPS_PROXY" in out + err
