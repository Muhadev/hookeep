# Contributing

Please open an issue before a large change, so we can agree on the approach first. Report security problems [privately](SECURITY.md), not in an issue.

## Making a change

Run these before you open a pull request:

```bash
go vet ./... && go test -race ./...
```

You can use Linux, macOS or Windows. CI runs the tests on all three.

- Follow [Go's comment guide](https://go.dev/doc/comment): a short doc comment on every exported name. Inside functions, comment only to say why, when the code can't.
- The core uses only the standard library.
- A new provider needs links to its official docs for the signature, event type, key and resends. Leave out anything the docs don't confirm, or say so in the doc comment. Provider code goes in `providers`, never in the core.
- Nothing may log secrets, signatures, payloads, or the text of errors from the user's code.
- Changes to verification need a test with a signature made outside this library, for example with `openssl`.
- Go snippets in the README and guides are checked against compiled code. If a test says they differ, update both.
- Add user-visible changes to the Unreleased section of [CHANGELOG.md](CHANGELOG.md).

Tests that need Postgres are in `internal/postgrestest`. They run in CI, or locally when `HOOKEEP_TEST_POSTGRES` holds a connection URL. They create and drop a table called `webhook_events`, so use an empty database.

## Releasing

For maintainers. A published version can't be changed or removed, because the Go module proxy keeps it.

1. In `CHANGELOG.md`, add a heading for the version and today's date under Unreleased, for example `## v0.1.0 - 2027-01-31`. Merge it into `main`.
2. Tag that commit on `main` and push the tag:

   ```bash
   git tag v0.1.0 && git push origin v0.1.0
   ```

3. The release workflow checks the tag, runs every test and creates the GitHub release from the changelog. Versions such as `v0.1.0-alpha.1` are marked as pre-releases.

If the workflow fails, don't move the tag. Fix the problem and release the next version.

Protect tags in the repository settings, under Rules: add a tag ruleset for `v*` that restricts updates and deletions.
