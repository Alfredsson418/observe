# Contributing

How changes get into observe: the branches, what to check before a pull
request, and what CI checks for you. AGENTS.md has the code conventions.

## Branches

| Branch | What it is | Changes come from |
| --- | --- | --- |
| `main` | released, always green | pull requests from `dev` (a release) or `hotfix/*` |
| `dev` | the next release: finished features, tested together | pull requests from `feature/*` and `fix/*` |
| `feature/<name>` | one feature, e.g. `feature/alert-rules` | you; branched from `dev` |
| `fix/<name>` | one bug fix that can wait for the next release | you; branched from `dev` |
| `hotfix/<name>` | an urgent fix to a release | you; branched from `main`, merged into `main` and then `dev` |

Names are lower case with hyphens and say what the branch does. One
feature or fix per branch: a branch that does two things is two branches.
Nobody pushes to `main` or `dev` directly, and nobody force-pushes them.

## Making a change

```sh
git switch dev && git pull
git switch -c feature/alert-rules
# work, committing as you go
gofmt -l . && go vet ./... && go test ./...
git push -u origin feature/alert-rules
```

Then open a pull request into `dev`. It is merged when CI passes and the
change is reviewed. Keep the branch up to date by merging `dev` into it,
not by rebasing a branch others have pulled.

Before opening the pull request:

- `gofmt -l .` prints nothing, and `go vet ./...` and `go test ./...` pass
  (CI also runs the tests with `-race`, and checks `go mod tidy`).
- New behaviour has tests, and the docs say what changed (README.md,
  `docs/`, AGENTS.md's layout when files are added; see AGENTS.md).
- Work that ROADMAP.md lists is taken out of it, or what is left is noted.
- Commits each do one thing, with a message like the history's:
  `Area: what changed`, then why, wrapped at 72 columns.

## Releases

When `dev` holds a set of finished features, open a pull request from `dev`
into `main`. Once it is merged, tag the merge commit (`v0.4.0`) on `main`.
A `hotfix/*` branch merged into `main` is tagged the same way, and then
merged into `dev` so the fix isn't lost.

## Security

observe reads network traffic, so treat what it handles with care.

- Never commit secrets, captures (`*.pcap` and `*.pcapng` are ignored),
  settings files or blocklists you downloaded.
- New dependencies need a clear reason (see AGENTS.md): each is code that
  sees captured traffic.
- Anything that sends packets must be started by the user, as the Map tab's
  scans are; the rest of observe stays passive.
- Report a vulnerability privately through the repository's Security tab
  ("Report a vulnerability"), not in a public issue.

## CI

| Workflow | Runs on | Checks |
| --- | --- | --- |
| `ci.yml` | pushes to `main` and `dev`, pull requests into them | formatting, vet, tests with `-race`, build and tidy modules, on Linux and macOS |
| `security.yml` | the same, and every Monday | known vulnerabilities in the code and dependencies (`govulncheck`), CodeQL code scanning, and new dependencies with known problems (pull requests) |
| `blocklists.yml` | pull requests that touch the blocklist parser or `docs/analysis.md`, every Monday, and by hand | that every blocklist `docs/analysis.md` links still downloads and parses, without listing local addresses |
| Dependabot | weekly | pull requests into `dev` that update Go modules and the actions the workflows use |

The weekly runs catch what changes without a commit: a new advisory for a
dependency, or a linked blocklist that moved or changed its format.
Actions are pinned to commit hashes, which Dependabot keeps current.

## Repository settings

These live in GitHub's settings, not in the code; the owner sets them once:

- Branch protection for `main` and `dev`: require a pull request, require
  the CI and Security checks to pass, block force pushes and deletion.
- Make `dev` the default branch, so pull requests go there unless chosen
  otherwise.
- Turn on secret scanning with push protection, Dependabot alerts, and
  private vulnerability reporting (Settings → Code security).
