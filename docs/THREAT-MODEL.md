# Threat model

How much security work this project needs, and which. Keep it to about a page, and update it when the
environment changes.

This is about PurpleSploit itself, not the systems it tests. Public reporting is covered by
[SECURITY.md](../SECURITY.md). Existing controls stay; this file limits new ones.

## The rule

**Security effort matches the project's threat posture and environment.** Do not spend days building
controls that suit a public application for a tool that never leaves a trusted network. Do not ship a
public application with the habits of an internal one.

| Posture | When | What to do |
|---------|------|------------|
| **A. Development** | Not in real use yet | Weight the work heavily toward functionality, efficiency and effectiveness. Write down security work the target environment will need, and give it a version. Do not build it early |
| **B. Internal, trusted** | Lives only on internal networks, with trusted users and hosts | Never over-engineer security. It must not hamper or slow the work. No hardening against trusted users, hosts or the project's own components |
| **C. Public-facing** | App stores, public websites, public APIs, anything strangers can reach | Consider the real risks in context: accounts and authorization, untrusted input, user data and privacy, secrets, dependencies, abuse, platform rules |

- A project in development that will become public works as A, and meets C before its first public release.
- One part can have its own posture, such as a public API in an internal system. List it below.
- **In every posture:** no secrets in the repository, and no careless loss of data. These are ordinary
  correctness, not extra security work.

## This project

| Field | Value |
|-------|-------|
| Posture now | **B. Internal, trusted** |
| Posture at release | B. The source and releases are public, but each installation is run by its own operator |
| Where it runs | The operator's own machine or a service they control |
| Who can reach it | The operator. The API listens on loopback by default |
| What is worth protecting | Assessment data and credentials in the operator's data directory, and the integrity of published releases |
| Confirmed by the owner | In part: the owner ruled on 27 OCT 2026 that the tool is not to be locked down. The posture itself is not confirmed yet |

### Realistic threats

Only what could plausibly happen in this environment. For B, "none beyond mistakes" is a fine answer.

| Threat | What it would cost | What we do about it |
|--------|--------------------|---------------------|
| A secret, client data or private detail is published in this public repository | Disclosure that cannot be undone | Review what is committed; the existing hooks and checks |
| The operator's API is exposed beyond their machine | Someone else runs tools | Existing token requirement and loopback default. See [Deployment](DEPLOYMENT.md) |
| A tool runs against the wrong target by mistake | Harm outside the engagement | Existing engagement authorization |

### Out of scope

What this project deliberately does not defend against, so that reviews do not raise it again.

- Restricting what the tool can do, or narrowing its access methods, for safety's sake
- The operator misusing their own installation
- Treating intended tool behavior as a vulnerability

## Using this file

- **Plans** take their security requirements from here and add no others.
- **Reviews** judge security findings against this posture. A finding that needs an attacker who is out of
  scope is not a finding.
- **Revisit** when the project becomes reachable by new people, handles new kinds of data, or moves to a
  new environment. The owner decides a change of posture.
