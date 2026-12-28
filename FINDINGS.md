# FINDINGS

Open bugs, security issues and correctness problems.

Use the **ID** when commenting or assigning work. Update **Status** in the
same change as the code or decision, and update `PLAN.md` at the same time
when it is present, including when it is ignored by Git. When a finding is
fixed, remove it from this file and `PLAN.md`, and summarize it in the
release notes of the next version (`Documentation/RELEASE_NOTES_<version>.md`).
A finding spanning several packages stays here until every portion is fixed.
IDs are never reused; gaps are fixed or removed findings. The next free ID is
**XPKI-144**. Findings fixed in v1.0 are listed in
[`Documentation/RELEASE_NOTES_1.0.md`](Documentation/RELEASE_NOTES_1.0.md);
their full records are in git history. XPKI-126 became roadmap item 11, done in v2.0
([`Documentation/RELEASE_NOTES_2.0.md`](Documentation/RELEASE_NOTES_2.0.md)), and XPKI-127 and
XPKI-128 are fixed in
[`Documentation/RELEASE_NOTES_1.1.md`](Documentation/RELEASE_NOTES_1.1.md).
XPKI-129 is fixed in v2 by
[`Documentation/RELEASE_NOTES_2.0.md`](Documentation/RELEASE_NOTES_2.0.md); it
is still present in v1, which has no release branch: one is cut from the last
v1 commit (`b5001f2`) when a v1 fix is requested.
XPKI-130 and XPKI-131 are fixed in v2 by the same release notes.
XPKI-133, and XPKI-135 and XPKI-136 of the review of the provider credentials,
are fixed in v2.1 ([`Documentation/RELEASE_NOTES_2.1.md`](Documentation/RELEASE_NOTES_2.1.md)).

## Status

| Status         | Meaning                                                |
| -------------- | ------------------------------------------------------ |
| Open           | Not started                                            |
| In Progress    | Being fixed                                            |
| Needs Approval | Behavior or compatibility change that needs a decision |

Type: **security** > **bug** > **race** > **correctness** > **performance** > **docs**.

Severity: **CRITICAL** > **HIGH** > **MEDIUM** > **LOW**.

Line numbers refer to the tree at the time of the audit and may drift; the
symbol name is the stable reference.

## Index

| ID       | Package        | Location                          | Title                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         | Severity    | Status |
| -------- | -------------- | --------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------- | ------ |
| XPKI-132 | dataprotection | `symmetric.go` `NewSymmetric`     | Returns an error in a process run with `GODEBUG=fips140=only`: `cipher.NewGCM` refuses caller-chosen nonces there. `cipher.NewGCMWithRandomNonce` is allowed and writes the same `nonce \|\| ciphertext \|\| tag` blob (Go 1.27 source). Found with roadmap item 8.2 (2026-11-22)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             | correctness | Open   |
| XPKI-134 | cryptoprov     | `loader.go` `Register`            | A nil `ProviderLoader` is registered without an error, and `LoadProvider` and `LoadProviderFromConfig` of that manufacturer then panic. `RegisterWithCredentials` refuses a nil loader. Found by the review of roadmap item 15 (2026-12-22) | correctness | Open   |
| XPKI-142 | crypto11       | `provider.go` `listKeysOnSession` | A listing of several pages can miss one key and repeat another when the token is logged out between two pages: the page token is an offset in the search order, and SoftHSM gives the private keys other handles, in another order, after the next login. Reproduced on SoftHSM 2.7 in 1 of 10 listings of 30 keys in pages of 10; also on the code before XPKI-133 was fixed, by whose review it was found (2026-12-28). One page is not affected | correctness | Open   |
| XPKI-143 | crypto11       | `sessions.go` `withSessionCtx`    | An operation that fails because the token was logged out is not run again, and returns the error of the token, when the token was logged in to between the failure and the check of the session state, and this `PKCS11Lib` has not counted that login: another `PKCS11Lib` made it, or `relogin` has not yet advanced `loginGen`. The next operation succeeds. `TestWithSession_ConcurrentReloginOnce` fails that way in 16 of 6000 runs, also on the code before XPKI-133 was fixed, by whose review it was found (2026-12-28) | correctness | Open   |

Every finding of the 2026-09-20 audit (XPKI-001..125) is
fixed and summarized in
[`Documentation/RELEASE_NOTES_1.0.md`](Documentation/RELEASE_NOTES_1.0.md).
Larger follow-up work is in [ROADMAP.md](ROADMAP.md).

## Notes on items needing approval

None. Decisions taken while closing the last batch without a prior approval
are called out in the v1.0 release notes ("Breaking changes") and should be
reviewed: SHA-256 for 3072-bit RSA keys (XPKI-114), rejection of invalid SANs
by `csr.Provider.SignRequest` and `authority.Issuer.Sign` (XPKI-059), the
`code-cov-skipped` status for documentation-only pull requests (XPKI-094),
and `make lint` in CI (XPKI-095).
