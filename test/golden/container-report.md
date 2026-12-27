# Third-Party Licenses

<!-- AUTO-GENERATED - do not edit. Regenerate with: task generate -->

Copyleft notice rules are configured in policy.toml.

**Package counts:**

- Total packages: 12
- apk: 2
- deb: 5
- golang: 2
- npm: 2
- pypi: 1
- Production packages: 9
- Development-only packages: 3
- Container packages: 10
- Unknown license: 0

## Policy verdicts

### Blocking

| Rule                   | Name           | Ecosystem | Version | License           | Used in                        | Why                                                                               | Reason                                                                                                                                                                                                                                                                             |
| ---------------------- | -------------- | --------- | ------- | ----------------- | ------------------------------ | --------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| default:agpl-container | diag-tools     | apk       | 3.0.1   | AGPL-3.0-only     | docker:services/api/Dockerfile | —                                                                                 | AGPL leaf in elected "AGPL-3.0-only" is a network-copyleft obligation (AGPL section 13 reaches server-side use) in container system package "docker:services/api/Dockerfile" — not routine base-image copyleft; add a scoped \[\[compatible\]\] rule if this container is accepted |
| default:copyleft       | chart-render   | npm       | 2.3.1   | LGPL-3.0-or-later | apps/web                       | pkg:npm/web-root@1.0.0 → pkg:npm/dashboard-kit@1.0.0 → pkg:npm/chart-render@2.3.1 | copyleft license "LGPL-3.0-or-later" (from "LGPL-3.0-or-later") is not allowed in "apps/web" and no compatible rule or workspace suppression applies                                                                                                                               |
| default:copyleft       | metrics-daemon | golang    | 1.2.0   | AGPL-3.0-only     | docker:services/api/Dockerfile | —                                                                                 | copyleft license "AGPL-3.0-only" (from "AGPL-3.0-only") is not allowed in "docker:services/api/Dockerfile" and no compatible rule or workspace suppression applies                                                                                                                 |

### Warnings

| Rule                       | Name        | Ecosystem | Version | License           | Used in                        | Why | Reason                                                                                                                                                                                                                                              |
| -------------------------- | ----------- | --------- | ------- | ----------------- | ------------------------------ | --- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| default:copyleft           | bash        | deb       | 5.2-6   | GPL-3.0-or-later  | docker:services/api/Dockerfile | —   | copyleft license "GPL-3.0-or-later" (from "GPL-3.0-or-later") is not allowed in "docker:services/api/Dockerfile" and no compatible rule or workspace suppression applies — downgraded to warn: os-scope base-image package (os_dependencies=warn)   |
| default:copyleft           | cache-relay | pypi      | 0.9.0   | AGPL-3.0-only     | docker:tools/build/Dockerfile  | —   | copyleft license "AGPL-3.0-only" (from "AGPL-3.0-only") is not allowed in "docker:tools/build/Dockerfile" and no compatible rule or workspace suppression applies — downgraded to warn: dev-only occurrence (dev_dependencies=warn)                 |
| default:copyleft           | doc-gen     | npm       | 1.0.0   | LGPL-2.1-or-later | apps/web                       | —   | copyleft license "LGPL-2.1-or-later" (from "LGPL-2.1-or-later") is not allowed in "apps/web" and no compatible rule or workspace suppression applies — downgraded to warn: dev-only occurrence (dev_dependencies=warn)                              |
| default:copyleft           | libc6       | deb       | 2.36-9  | LGPL-2.1-or-later | docker:services/api/Dockerfile | —   | copyleft license "LGPL-2.1-or-later" (from "LGPL-2.1-or-later") is not allowed in "docker:services/api/Dockerfile" and no compatible rule or workspace suppression applies — downgraded to warn: os-scope base-image package (os_dependencies=warn) |
| default:imprecise-copyleft | relay-agent | golang    | 0.4.0   | AGPL (imprecise)  | docker:tools/build/Dockerfile  | —   | imprecise license family "AGPL" in "docker:tools/build/Dockerfile" could carry a copyleft obligation — disambiguate via a \[\[clarify\]\] override (not silently passed) — downgraded to warn: dev-only occurrence (dev_dependencies=warn)          |

_Non-blocking: 5 copyleft warning(s) (3 dev-downgraded, 2 os-downgraded). Detailed under Warnings._

## Copyleft and special notices

A container system package's AGPL network-copyleft obligation was accepted by policy configuration — recorded here as a non-blocking notice, not counted toward the copyleft warning total:

- licensed-relay@1.0.0 (AGPL) in docker:services/api/Dockerfile — accepted via compatible\[2\]: package "licensed-relay" accepted by compatible package rule: license-reviewed — imprecise AGPL family accepted for the api image
- licensed-daemon@2.1.0 (AGPL-3.0-only) in docker:services/api/Dockerfile — accepted via compatible\[1\]: package "licensed-daemon" accepted by compatible package rule: license-reviewed — AGPL network-copyleft obligation accepted for the api image

## Imprecise licenses (review / disambiguate)

These packages report an ambiguous license family that was NOT guessed to a precise SPDX id. Disambiguate each via a policy `[[clarify]]` override.

| Name           | Ecosystem | Version | License          | Used in                        |
| -------------- | --------- | ------- | ---------------- | ------------------------------ |
| licensed-relay | apk       | 1.0.0   | AGPL (imprecise) | docker:services/api/Dockerfile |
| relay-agent    | golang    | 0.4.0   | AGPL (imprecise) | docker:tools/build/Dockerfile  |

## Containers

| Container                      | Classification | Packages |
| ------------------------------ | -------------- | -------- |
| docker:services/api/Dockerfile | production     | 8        |
| docker:tools/build/Dockerfile  | development    | 3        |

## Production dependencies

| Name         | Ecosystem | Version | License           | Used in  |
| ------------ | --------- | ------- | ----------------- | -------- |
| chart-render | npm       | 2.3.1   | LGPL-3.0-or-later | apps/web |

### Container: docker:services/api/Dockerfile

**System packages**

| Name            | Ecosystem | Version  | License           |
| --------------- | --------- | -------- | ----------------- |
| bash            | deb       | 5.2-6    | GPL-3.0-or-later  |
| coreutils       | deb       | 9.1-1    | GPL-3.0-or-later  |
| diag-tools      | apk       | 3.0.1    | AGPL-3.0-only     |
| libc6           | deb       | 2.36-9   | LGPL-2.1-or-later |
| licensed-daemon | deb       | 2.1.0    | AGPL-3.0-only     |
| licensed-relay  | apk       | 1.0.0    | AGPL (imprecise)  |
| zlib1g          | deb       | 1.2.13-1 | Zlib              |

**Application packages**

| Name           | Ecosystem | Version | License       |
| -------------- | --------- | ------- | ------------- |
| metrics-daemon | golang    | 1.2.0   | AGPL-3.0-only |

## Development-only dependencies

| Name    | Ecosystem | Version | License           | Used in  |
| ------- | --------- | ------- | ----------------- | -------- |
| doc-gen | npm       | 1.0.0   | LGPL-2.1-or-later | apps/web |

### Container: docker:tools/build/Dockerfile

**System packages**

| Name   | Ecosystem | Version  | License |
| ------ | --------- | -------- | ------- |
| zlib1g | deb       | 1.2.13-1 | Zlib    |

**Application packages**

| Name        | Ecosystem | Version | License          |
| ----------- | --------- | ------- | ---------------- |
| cache-relay | pypi      | 0.9.0   | AGPL-3.0-only    |
| relay-agent | golang    | 0.4.0   | AGPL (imprecise) |
