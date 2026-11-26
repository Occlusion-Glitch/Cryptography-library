# Security Policy

OcclusionGlitch.Cryptography protects data, so security reports are taken seriously. Thank you for helping keep its users safe.

## Supported versions

Security fixes are released for the latest minor version of the current major version. Please upgrade to the latest release before reporting.

| Version | Supported |
|---|---|
| 1.x (latest minor) | ✅ |
| older | ❌ |

## Reporting a vulnerability

**Do not open a public issue, discussion or pull request for a security problem.**

Report it privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. Please include:

- the affected version(s) and strategy IDs;
- a description of the issue and its impact (e.g. key or plain-text disclosure, forged or accepted tampered data);
- steps or code to reproduce it.

This project is maintained by a small team on a best-effort basis. You can expect an acknowledgement within 7 days. Once the issue is confirmed, a fix is prepared privately, released, and the advisory is published with credit to you (unless you prefer to stay anonymous). Please give us a reasonable time to release a fix before disclosing details publicly.

## Scope

In scope: the library code in this repository — encryption, hashing, blind indexes, key derivation, package parsing and options validation.

Out of scope:

- vulnerabilities in .NET itself or in third-party dependencies (please report them to their maintainers);
- insecure use in an application, such as keys committed to source control or the demo keys of the sample being used in production;
- the known limitations described in the README: blind indexes are deterministic by design and only support exact match, and the library has not been independently audited.

## Stored formats

A vulnerability fix never silently changes how existing data is read. If a format must change, the fix introduces a new strategy ID, and existing data is migrated through the usual rotation process.
