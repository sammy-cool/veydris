# Dashboard evidence and scope

The overview displays stored workspace records, not continuous network assessment. Live scans remain paused; simulations are sample-only. Local code analysis and imported performance evidence remain distinct workflows.

- Changing target scope clears the previous scope's statistics and scan records. Superseded requests are aborted and their results ignored. A response must identify the requested target (or explicitly identify the all-target scope with a null scopedTarget).
- Report export and finding-triage links carry the selected scope. Export is unavailable while the requested statistics are loading or missing. If scope changes while an export is being read, the client discards that download and requests a new user action. Server-side workspace authorization is unchanged and remains authoritative.
- Missing statistics are shown as unavailable, not zero. The target count represents the workspace inventory; finding aggregates are based on the existing maximum of 5,000 retrieved records. Historical posture trends are finding-derived estimates, not historical measurements.
- Recorded code-analysis gates have a nullable pass rate when no gates or incomplete gate records exist. A reported failed gate remains visible even if other gate records are unknown. Neither a reported pass nor a missing gate establishes release approval.
- Onboarding, navigation and role descriptions identify currently available workflows. Role descriptions are presentation only and do not change server permissions. Onboarding dismissal preferences are per workspace and account; no prior dismissal keys are migrated.
- Browser acceptance: verify target switching under slow responses, rejected and missing scopes, scoped HTML downloads, keyboard navigation and responsive layout. The added browser regression intercepts API data; it does not establish database or deployment acceptance. Full Node 24 verification and strict release coverage are still required.
