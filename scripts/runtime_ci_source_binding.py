"""Freeze the actual immutable GitHub PR merge before independent CI lanes.

The event's base SHA can predate GitHub's generated merge commit. Retain both
observations, bind the generated commit's exact two parents and tree, and make
each consumer recheck that frozen pair. This does not generate a merge or grant
any build, test, or behavioral qualification.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re

from local_qualification import QualificationError, assert_github_merge_parentage, git


def source_binding(repo: Path, source_sha: str, head_sha: str, event_base_sha: str) -> dict:
    for value in (source_sha, head_sha, event_base_sha):
        if type(value) is not str or re.fullmatch(r"[0-9a-f]{40}", value) is None:
            raise QualificationError("CI source identities require complete lowercase commit SHAs")
    if git(repo, "rev-parse", "HEAD").decode().strip() != source_sha:
        raise QualificationError("checked-out source differs from the immutable GitHub merge SHA")
    if source_sha == head_sha:
        raise QualificationError("prospective merge cannot be the source head")
    if git(repo, "for-each-ref", "--format=%(refname)", "refs/replace").strip():
        raise QualificationError("repository contains Git replacement objects")
    # The existing guard reads raw commit bytes, so grafts or shallow-history
    # metadata cannot replace the second parent with a desired source HEAD.
    assert_github_merge_parentage(repo, head_sha, source_sha)
    raw = git(repo, "cat-file", "commit", source_sha)
    header = raw.split(b"\n\n", 1)[0].splitlines()
    parents = [line[7:].decode("ascii") for line in header if line.startswith(b"parent ")]
    trees = [line[5:].decode("ascii") for line in header if line.startswith(b"tree ")]
    if len(trees) != 1 or re.fullmatch(r"[0-9a-f]{40}", trees[0]) is None:
        raise QualificationError("merge has no unique canonical tree identity")
    if len(parents) != 2 or parents[1] != head_sha or parents[0] in (source_sha, head_sha):
        raise QualificationError("merge parent identity changed during capture")
    if git(repo, "rev-parse", "HEAD").decode().strip() != source_sha:
        raise QualificationError("checked-out source changed during capture")
    return {
        "schema": "hepta.runtime.ci-source-binding.v1",
        "source_sha": source_sha, "head_sha": head_sha,
        "base_sha": parents[0], "tree_sha": trees[0],
        "event_base_sha": event_base_sha,
        "event_base_matches_merge_parent": event_base_sha == parents[0],
        "qualification_subject": "actual immutable GitHub prospective merge",
        "raw_commit_parentage_checked": True,
        "source_head_is_second_parent": True,
        "native_tests_qualified": False,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--head-sha", required=True)
    parser.add_argument("--event-base-sha", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--github-output", type=Path)
    args = parser.parse_args(argv)
    record = source_binding(args.repo, args.source_sha, args.head_sha, args.event_base_sha)
    raw = json.dumps(record, indent=2, sort_keys=True) + "\n"
    with args.output.open("x", encoding="utf-8") as stream:
        stream.write(raw)
    if args.github_output is not None:
        with args.github_output.open("a", encoding="utf-8") as stream:
            for name in ("source_sha", "head_sha", "base_sha", "tree_sha"):
                stream.write(name + "=" + record[name] + "\n")
    print(raw, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
