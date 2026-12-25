# Security policy

A security report here is about shipped code: a way to make the crate corrupt memory it confines,
spend unbounded resources, or verify a property that does not hold. Report through GitHub's
private vulnerability reporting, which this repository has enabled. What you get back is a real
person reading the report, not a triage queue.

Two facts about how this code is written are worth knowing before you read it. Most of it was
written by AI agents working in parallel, with one human reviewing the design and the outcomes. And
the host tests check the properties this crate claims, while `sha256_digest` proves the digest text
and tests the hash against published vectors; a report that contradicts either is a bug, and both
halves are interesting.

## Supported versions

One line: the default branch, `main`. The crate has no release yet, so a fix lands there and
`cargo test` is the check on it.
