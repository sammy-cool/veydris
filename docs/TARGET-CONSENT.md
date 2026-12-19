# Consent reference review (review candidate)

This workflow records administrator attestations about external consent references. It does not independently authenticate the asset owner's identity, the original consent document, legal authority or continuous DNS control. It is deliberately **not an execution grant**. No live scan, health probe, discovery, scheduled task or webhook is enabled by this record.

## Workflow

1. Choose a registered HTTPS target in Targets → Target authorization planning. Refresh the server-side consent record.
2. An authenticated persisted administrator submits non-secret owner and approval record identifiers and an exclusive UTC expiry (maximum 30 days). Keep the actual signed or otherwise authoritative consent document separately; do not enter secrets or copy a sensitive URL path into an approval reference.
3. A different persisted administrator in the same workspace independently reviews the original consent and exact registered scope, refreshes the current record and explicitly acknowledges the review. Self-review is rejected. A different account is not proof of an independent real-world person.
4. A submitted record may be replaced or revoked by a current workspace admin. Replacement clears the prior review; all mutations require the last displayed server URL and environment plus the current opaque version (null only for first submission). Expiry, changed scope, invalid timestamps and revocation prevent review. There is no automatic renewal.
5. A reviewed record remains an attestation, not proof of consent or permission. The separate DNS challenge records a historical resolver observation. Neither is consulted by scan admission; live execution remains paused.

The API returns the current record only, plus whether the current user is eligible to review it. The version and actor are recorded in transactional audit events. Original documents and all old reference values are **not** retained by this feature. Do not treat the audit history as an immutable archive. JSON workspace snapshots are not complete database backups and do not include the consent table.

## API and safety

`GET /api/targets/consent?targetId=...` reads the current record. `POST` to the same URL takes JSON with `action` (`submit`, `review`, `revoke`), `expectedVersion`, `expectedUrl`, `expectedEnvironment` (from current server scope), and for submit the non-secret `ownerReference`, `approvalReference`, `expiresOnUtc` (`YYYY-MM-DD`), and `confirmed: true`. Review also requires `confirmed: true`. Revoke requires no confirmation field. All mutations require an exact same-origin browser session and use server-derived workspace/target identity; bearer credentials are not accepted. Requests are limited to 4 KiB and a five-second body deadline. Submissions and reviews require the persistent workspace limiter; unavailable shared storage rejects them. Revocation is not blocked by that quota. The body deadline is not an end-to-end database operation deadline. A transaction rechecks persisted admin identity and scope, but session revocation after the check is not instant or atomic with the transaction. Cross-process concurrency and reverse-proxy handling require real integration acceptance.

## Acceptance before deployment

- Back up provider data, generate Prisma Client, synchronize additive schema on a disposable copy, then verify preservation of existing records. The new table cascades on target deletion.
- Run the complete supported verification environment, including `npm run verify:release`. Verify the new Prisma and route tests, concurrent replace/review/revoke, audit rollback, disabled and demoted users, expired sessions, tenant mismatch, reverse-proxy origin and limiter failure. Test actual UI keyboard/focus/error/reload behaviour.
- Keep `VEYDRIS_OWNERSHIP_DNS_HOSTS` empty in production until controlled staging resolver and egress acceptance. Verify DNS evidence separately.
- Before any live capability restoration, require independently authenticated scope-specific consent, durable revocation, connection-bound validation, restricted worker and deny-by-default egress. This patch does not implement those controls or enable live execution.

References: [OWASP Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html), [Prisma ORM v7 transactions](https://www.prisma.io/docs/orm/v7/prisma-client/queries/transactions). Two administrators, the maximum expiry and reference-only records are Veydris design choices, not a certification or a universal standard requirement.
