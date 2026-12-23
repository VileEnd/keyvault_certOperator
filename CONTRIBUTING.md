# Contributing

These are the rules for a change. How to build and test is in the README, under
[Development](README.md#development).

Do not describe a security problem in an issue or a pull request.
[SECURITY.md](SECURITY.md#report-a-problem) says where it goes.

## What an upgrade may do

The operator looks after certificates that are in use, and Flux upgrades it while nobody
is watching. So these rules come before everything else:

- **An upgrade is only a version bump.** It needs no changed values and no manual steps.
  Nothing gets renamed, issued, imported or pruned again because of it.
- **Existing resources stay valid.** A new rule in a CRD may refuse a new resource, but
  never one that is already in a cluster. The CRDs have to install on Kubernetes 1.26 and
  newer.
- **A new setting changes nothing until somebody sets it.** That includes permissions.
  Kubernetes lets nobody grant a right that they do not have, so a chart that suddenly
  grants more would fail for whoever installs it with a limited account.
- **What is published stays as it is.** No image, chart, tag or release is ever changed,
  moved or deleted, and `latest` never moves. If a release is wrong, the next one fixes it.

## How it is built

- **Least privilege.** The operator, its role in Azure and every job in
  `.github/workflows` may do what they need, and nothing more.
- **Few dependencies.** Each one has to be trusted and updated.
- **One place for each fact.** If it is needed somewhere else as well, it is generated
  from there, or a test compares the two.
- **Dependencies point inward:** `domain` ← `app` ← `infra` and `controller` ← `cmd`. A
  decision belongs in `domain`, which knows neither Kubernetes nor Azure. See
  [Architecture](README.md#architecture).
- **Simple words** in docs, messages and comments. A message says what to do, and a
  comment says why something is the way it is.
- **Only GitHub's own runners.** This repository is public, and a self-hosted runner would
  run code that strangers send in a pull request.

## Making a change

1. Write the test first and watch it fail. The simplest test that proves the behaviour is
   the best one.
2. Run the checks from [Development](README.md#development). CI runs them all again.
3. Correct the docs that your change makes wrong, and say in `CHANGELOG.md` what a user
   notices.
4. Every change gets a code review and a security review. Somebody else then checks each
   finding, because a reviewer can be wrong as well.

**Leave every real cluster alone.** `make` targets that could damage one stop unless
kubectl points at a cluster on this machine. Nothing stops a `kubectl` or `helm` that you
run yourself.

Two things look like mistakes, and are none:

- CI looks for some end-to-end tests by their names, such as `TestUpgradeChangesNothing`.
  Whoever renames one has to change `ci.yaml` too.
- actionlint does not know `cache-mode` yet, and complains about it three times.

## Releasing

One step after the other: merge, release, look at the result, and only then go on. Start
the release right after the merge, because `main` already names the new version. If a run
fails, re-run its failed jobs, and do not start a new one. The steps are in
[Cutting a release](README.md#cutting-a-release).

## If you are a coding agent

All of this holds for you too. And two more things:

- If the owner has asked you for a change, finish it: tests, both reviews, pull request,
  merge and release, without asking in between. Let a second agent check each finding.
- Do without tools that ask for permission, such as the ones for scheduled tasks.
  `.claude/settings.json` allows Context7, for looking things up in documentation.
