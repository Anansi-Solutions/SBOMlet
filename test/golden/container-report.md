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

| Rule                       | Name        | Ecosystem | Version | License           | Used in                       | Why | Reason                                                                                                                                                                                                                                     |
| -------------------------- | ----------- | --------- | ------- | ----------------- | ----------------------------- | --- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| default:copyleft           | cache-relay | pypi      | 0.9.0   | AGPL-3.0-only     | docker:tools/build/Dockerfile | —   | copyleft license "AGPL-3.0-only" (from "AGPL-3.0-only") is not allowed in "docker:tools/build/Dockerfile" and no compatible rule or workspace suppression applies — downgraded to warn: dev-only occurrence (dev_dependencies=warn)        |
| default:copyleft           | doc-gen     | npm       | 1.0.0   | LGPL-2.1-or-later | apps/web                      | —   | copyleft license "LGPL-2.1-or-later" (from "LGPL-2.1-or-later") is not allowed in "apps/web" and no compatible rule or workspace suppression applies — downgraded to warn: dev-only occurrence (dev_dependencies=warn)                     |
| default:imprecise-copyleft | relay-agent | golang    | 0.4.0   | AGPL (imprecise)  | docker:tools/build/Dockerfile | —   | imprecise license family "AGPL" in "docker:tools/build/Dockerfile" could carry a copyleft obligation — disambiguate via a \[\[clarify\]\] override (not silently passed) — downgraded to warn: dev-only occurrence (dev_dependencies=warn) |

**System copyleft summary**

| Container                      | Classification | System packages | Licenses                                    | Unrecognized labels | Source                                  |
| ------------------------------ | -------------- | --------------- | ------------------------------------------- | ------------------- | --------------------------------------- |
| docker:services/api/Dockerfile | production     | 2               | GPL-3.0-or-later (1), LGPL-2.1-or-later (1) | 0                   | Debian 12: https://snapshot.debian.org/ |

One row per container: its system packages warned only by `default:copyleft` and without a row of their own under Warnings, counted per license. A package under two of these licenses counts under each. Unrecognized labels counts the packages whose license statement also holds labels the tool did not recognize; each package and its labels are listed in its container's System packages table.

If an image is distributed, its GPL and LGPL packages require the corresponding source to be available to whoever receives the image. Source names where the distribution publishes that source.

Not checked for these packages: whether your application code links a GPL system library, whether a system package was modified or rebuilt, and whether a system package comes from a repository other than the distribution's, in which case Source does not apply to it.

_Non-blocking: 5 copyleft warning(s) (3 dev-downgraded, 2 os-downgraded). Detailed under Warnings, 2 of them in the system copyleft summary._

## Copyleft and special notices

A container system package's AGPL network-copyleft obligation was accepted by policy configuration — recorded here as a non-blocking notice, not counted toward the copyleft warning total:

- licensed-relay@1.0.0 (AGPL) in docker:services/api/Dockerfile — accepted via compatible\[2\]: package "licensed-relay" accepted by compatible package rule: license-reviewed — imprecise AGPL family accepted for the api image
- licensed-daemon@2.1.0 (AGPL-3.0-only) in docker:services/api/Dockerfile — accepted via compatible\[1\]: package "licensed-daemon" accepted by compatible package rule: license-reviewed — AGPL network-copyleft obligation accepted for the api image

**System copyleft accepted by policy**

| Container                      | Classification | System packages | Licenses             | Unrecognized labels | Unassessed references | Rationale                 | Source                                  |
| ------------------------------ | -------------- | --------------- | -------------------- | ------------------- | --------------------- | ------------------------- | --------------------------------------- |
| docker:services/api/Dockerfile | production     | 1               | GPL-3.0-or-later (1) | 0                   | 0                     | os-package-unmodified (1) | Debian 12: https://snapshot.debian.org/ |

One row per container: its system packages under a copyleft license that `[[compatible]]` entries of the policy file accept, counted per license. They are not warnings. A license marked (imprecise) is known only by its family. Unrecognized labels counts the packages whose license statement also holds labels the tool did not recognize. Unassessed references counts the packages whose license requires a license reference the tool cannot assess, or offers one as an alternative that is not denied. Each package and its license are listed in its container's System packages table. Not counted: packages with an AGPL obligation, which have their own notice in this section unless they fail in another container.

If an image is distributed, its GPL and LGPL packages require the corresponding source to be available to whoever receives the image. Source names where the distribution publishes that source.

Not checked for these packages: whether your application code links a GPL system library, whether a system package was modified or rebuilt, and whether a system package comes from a repository other than the distribution's, in which case Source does not apply to it.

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
