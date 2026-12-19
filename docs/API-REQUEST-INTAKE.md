# JSON intake and PR evidence

The shared API JSON reader enforces a 1 MiB default body budget, 4 MiB for single/batch source analysis, caller-supplied PR review and GitHub remediation, and 5 MiB for supply-chain manifest requests. The read deadline is 10 seconds. Limits apply to actual UTF-8 bytes including JSON framing/escaping. A declared oversized Content-Length is rejected early, but actual streamed bytes are always checked. Existing per-file and route schema constraints still apply. Consent and backup endpoints retain their separate limits.

- HTTP 400: invalid JSON, UTF-8 or non-object body.
- HTTP 408: body read timed out or was cancelled.
- HTTP 413: body exceeds byte budget.

For existing clients the shared parser continues to accept JSON regardless of Content-Type. This is an application-level bound, not a guarantee about proxy or framework buffering, simultaneous requests, JSON parsing CPU, analyzer output or OS memory. Deployment-level limits and load verification remain required.

PR review returns `evidenceBasis: CALLER_SUPPLIED_FILES`, `repositoryVerified: false`, `releaseApproved: false`. Omitted repository, PR number and revision are null. The existing `qualityGate` values describe the local rule check only; they are not external SonarQube results or merge authorization. Reported vulnerabilities, blocker and critical matches fail the local check. Bugs, smells and estimated debt are informational for this check. No matches is not a security guarantee. Review Markdown before posting externally.

References: [WHATWG Streams](https://streams.spec.whatwg.org/), [OWASP static code analysis](https://community.owasp.org/controls/Static_Code_Analysis).
