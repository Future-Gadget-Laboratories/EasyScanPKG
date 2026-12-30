# Pull-request analysis on the local server

The local SonarQube server installed by EasyScanPKG is SonarQube Community
Build. Community Build analyzes a project's main branch only; branch analysis
and pull-request analysis are part of the Developer edition and above. This
command reproduces the pull-request view outside the server, without plugins
or edition changes.

## How it works

1. Check out the merge base of the target branch and the pull-request head in a
   separate worktree, scan it into its own throwaway project key, and export the
   checklist JSON.
2. Scan the pull-request head into a second throwaway project key and export
   that checklist JSON.
3. Compare the two checklists:

~~~sh
./bin/easyscan-pr --repo . --base origin/main --head HEAD \
  --base-issues /path/to/base-checklist.json \
  --head-issues .sft/issue-checklist.json \
  --json-out .sft/pr-analysis.json --md-out .sft/pr-analysis.md
~~~

Use a separate project key for each scan so the head scan does not overwrite
the merge-base result. Delete throwaway projects when they are no longer
needed.

## Matching

- The comparison uses `git merge-base` of `--base` and `--head`.
- An issue is identified by its source, rule, file and whitespace-normalized
  message. Line numbers are not part of the identity, so an issue that only
  moved because lines were inserted above it is unchanged.
- Files renamed between the merge base and the head are mapped with git rename
  detection (`-M`), so an issue in a renamed file is unchanged.
- Duplicate issues with the same identity are matched by count. When one of
  them is new, the base issue's line is mapped through the diff first, so the
  issue that stayed in place keeps its identity and the added one is new.
- Each new issue records `on_changed_line`: `true` when its head line was added or
  modified in the pull request, `false` otherwise, and `null` for a file-level
  issue in a file the pull request did not change. A new issue on an unchanged line
  is still counted as new, because it was not present at the merge base.

## Results and exit codes

| Verdict | Exit code | Meaning |
|---|---|---|
| PASS | 0 | No issue on the head is missing from the merge base |
| FAIL | 3 | At least one new issue |
| ERROR | 2 | The comparison is incomplete |

The result is ERROR, never PASS, when a checklist is missing, unreadable or not
a checklist, when a checklist records no analyzer that ran, when any analyzer
has a reason starting with `error` in `sources_skipped` (the harness writes `error: ...`), or a skip reason that is not text, when the base and head scans ran
different sets of analyzers, when `open_count` is missing or does not equal the
number of listed issues, when an issue entry is not an object or lacks a rule
or file, when `sources_skipped` is present but not an object (including an
explicit `null`; an absent `sources_skipped` is allowed), or when git cannot resolve the refs or diff.

## Limits

- Messages that embed a line number or a symbol that changed can make one
  unchanged issue look like one fixed and one new issue.
- Two different issues with the same rule and message in the same file are
  interchangeable; only their counts are compared.
- The command compares exported checklists. It does not run the scans itself.
