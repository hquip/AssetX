# VEO modules embedded in Ghost

Upstream: https://github.com/neouks/veo, commit
`f39bb544d92e067e981f3eaa5035b34a9cd91bf1` (2026-06-29).
Original attribution remains with the VEO contributors. The user confirmed
permission from the author to copy, modify and embed on 2026-10-11.
The upstream checkout contains no explicit license; this record does not grant
or invent one. UPSTREAM.json records original file hashes.

Embedded: fingerprint DSL/rule engine, directory URL generation/page filtering,
recursive layer traversal, and supporting types, utilities, redirects,
formatter and logger.
Ghost supplies task-scoped cancellable HTTP, private dictionaries, scope checks,
session persistence and X delivery. No separate VEO process.

Adaptations: rewritten imports; embedded rule loader; disabled match history
for the shared passive engine; no host logger interception/process exit;
explicit per-generator dictionary. Only upstream HTTP interfaces are retained,
avoiding a second HTTP stack and Go/dependency upgrades. Bundled directory
paths are Ghost-authored because the upstream default dictionary is absent.
Fingerprints use pinned finger.yaml. Sensitive snippets, automatic remote rule
downloads, CLI/MITM proxy and payload.txt are not used.

The upstream fingerprint engine references a missing TimeoutStopLoss type.
That unresolved helper was removed in favor of Ghost's task cancellation and
per-request deadlines. Passive fingerprints consume the already fetched body
and favicon MD5 without extra requests. Optional enhanced fingerprints reuse
VEO's path/header/icon/404 engines through a response-aware Ghost HTTP adapter.
Actual headers are preserved, requests are coalesced, redirects are not followed,
and rule parsing is shared while icon caches/stats are private to each task.
Extra fingerprint products enrich existing assets before normal deduplication.

Directory discovery defaults to 97 ordinary paths. Uploaded/pasted dictionaries
can merge with or replace them; the original task request stores those settings.
Optional recursion uses the transplanted layer traversal. Depth 0 is unlimited,
negative internal depth selects one layer for legacy tasks; the public API rejects
negative values. Only real directory responses become deeper seeds, files are
retained as results, and URLs are never requested twice within a directory task.
Every directory layer establishes its own missing-page signature; normalized
matching soft 404s are filtered. Title/length-only hashing is disabled to preserve
distinct pages. Scope, exclusions, cancellation, checkpoints and X delivery apply.
