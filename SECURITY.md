# Security policy

A security report here is about shipped code: a way to make the crate corrupt memory it confines,
spend unbounded resources, or verify a property that does not hold. Report through GitHub's
private vulnerability reporting, which this repository has enabled. What you get back is a real
person reading the report, not a triage queue.

Two facts about how this code is written are worth knowing before you read it. Most of it was
written by AI agents working in parallel, with one human reviewing the design and the outcomes. And
the host tests check the properties this crate claims, while `sha256_digest` carries the proofs of
the digest text and the published test vectors of the hash; a report that contradicts either is a
bug, and both halves are interesting.

## Supported versions

One line: the newest release. The shared workflows fail a call at an older template release, and
 Dependabot proposes the crate's dependencies weekly, 7 days after each release and a security fix
at once, so a fix lands as a version bump you can take.
