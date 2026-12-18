# Report a security problem

For a sensitive finding, use the private route in [`SECURITY.md`](https://github.com/gosuda/bitcoin-rs/blob/main/SECURITY.md). Keep details out of public forms.

## What exists

The only issue template in the tree is [`.github/ISSUE_TEMPLATE/local-evaluation.yml`](https://github.com/gosuda/bitcoin-rs/blob/main/.github/ISSUE_TEMPLATE/local-evaluation.yml). It is a public form for a bounded developer task, including a successful run with a confusing step.

Do not include seeds, private keys, RPC credentials, cookies, personal information, or sensitive logs in the form.

[`CONTRIBUTING.md`](https://github.com/gosuda/bitcoin-rs/blob/main/CONTRIBUTING.md) covers contributions, commit conventions, pull-request verification, and BIP proposals, and defines no security policy or response time.

> **Warning** The issue form is public. Do not put exploit steps, secrets, credentials, or sensitive logs in it. A public report cannot be withdrawn.

## If the finding is sensitive

Use the private reporting route published in `SECURITY.md`: https://github.com/gosuda/bitcoin-rs/security/advisories/new. Include the affected revision, impact, and steps to reproduce.

If the advisory form is unavailable, ask maintainers for a private route without describing the finding. The policy lists no reporting mailbox.

Do not post details publicly while you wait.

## If the finding is not sensitive

Use the evaluation form for a build, setup, documentation, or public-interface problem that contains no exploit. The form asks for the source revision, the environment and build, the task and reproduction steps, the expected result, and the actual result. Include the first relevant error and the exit status. A successful HTTP status alone is not a successful JSON-RPC result.

The form also asks you to distinguish actual results from steps you did not attempt.

## What the repository does not promise

`SECURITY.md` states that the policy does not promise security maintenance for any release. No security response time, bounty, or disclosure deadline appears in the tree, and this page adds none. The maintainers' process is whatever they state in the report thread.

Dependency advisories are separate from an implementation finding. The `deny` gate runs `cargo deny` over the full dependency graph, and a failure is a bug report, not lint noise. See [Build and test](build-and-test.md) for that gate.

Owner: `SECURITY.md` for sensitive reports and [`.github/ISSUE_TEMPLATE/local-evaluation.yml`](https://github.com/gosuda/bitcoin-rs/blob/main/.github/ISSUE_TEMPLATE/local-evaluation.yml) for non-sensitive reports. Next: [Build and test](build-and-test.md) covers the gates, and [Contracts and evidence](contracts.md) covers where a fix's proof lands.
