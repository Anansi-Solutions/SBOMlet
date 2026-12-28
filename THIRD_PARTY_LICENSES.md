# SBOMlet — Third-Party Licenses

<!-- AUTO-GENERATED - do not edit. Regenerate with: task generate -->
This report was audited against the declared target: AGPL-3.0-only, network-deployed, distributed externally. Its findings assert license validity against that target and the declared configuration only.
Compatibility verdicts draw on the OSADL compatibility matrix and copyleft class table (snapshot 2026-08-04T15:39:00+0000, osadl.org) and the ScanCode LicenseDB category index (snapshot 2026-08-10T16:21:01Z, scancode-licensedb.aboutcode.org) - this is automated, data-driven output, not legal advice.

Copyleft notice rules are configured in .sbomlet.policy.toml.

**Package counts:**

- Total packages: 424
- apk: 17
- npm: 406
- pypi: 1
- Production packages: 14
- Development-only packages: 410
- Container packages: 19
- Unknown license: 0

## Policy verdicts

### Blocking

✅ No blocking policy violations.

### Warnings

| Rule                | Name                                | Ecosystem | Version | License              | Used in | Why | Reason                                                                                                                                                                                                                                                                                                               |
| ------------------- | ----------------------------------- | --------- | ------- | -------------------- | ------- | --- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| target:unknown-pair | @cspell/dict-en-au                  | npm       | 1.1.23  | LGPL-3.0-only        | .       | —   | elected "LGPL-3.0-only" under the "." target profile (AGPL-3.0-only, network-deployed, distributed externally) has no vetted compatibility data - OSADL: Check dependency - not silently passed; accept explicitly via \[\[compatible\]\] or correct the finding via \[\[clarify\]\]                                 |
| target:unknown-pair | @cspell/dict-en-ca                  | npm       | 1.0.61  | LGPL-3.0-only        | .       | —   | elected "LGPL-3.0-only" under the "." target profile (AGPL-3.0-only, network-deployed, distributed externally) has no vetted compatibility data - OSADL: Check dependency - not silently passed; accept explicitly via \[\[compatible\]\] or correct the finding via \[\[clarify\]\]                                 |
| target:unknown-pair | @cspell/dict-en-common-misspellings | npm       | 2.1.13  | CC-BY-SA-4.0 AND MIT | .       | —   | elected "CC-BY-SA-4.0 AND MIT" under the "." target profile (AGPL-3.0-only, network-deployed, distributed externally) has no vetted compatibility data - ScanCode LicenseDB: Copyleft Limited; OSADL: Yes - not silently passed; accept explicitly via \[\[compatible\]\] or correct the finding via \[\[clarify\]\] |
| target:unknown-pair | @cspell/dict-en-gb                  | npm       | 5.0.30  | LGPL-3.0-only        | .       | —   | elected "LGPL-3.0-only" under the "." target profile (AGPL-3.0-only, network-deployed, distributed externally) has no vetted compatibility data - OSADL: Check dependency - not silently passed; accept explicitly via \[\[compatible\]\] or correct the finding via \[\[clarify\]\]                                 |
| target:unknown-pair | @cspell/dict-en-gb-ise              | npm       | 1.0.30  | LGPL-3.0-only        | .       | —   | elected "LGPL-3.0-only" under the "." target profile (AGPL-3.0-only, network-deployed, distributed externally) has no vetted compatibility data - OSADL: Check dependency - not silently passed; accept explicitly via \[\[compatible\]\] or correct the finding via \[\[clarify\]\]                                 |
| target:unknown-pair | spdx-exceptions                     | npm       | 2.5.0   | CC-BY-3.0            | .       | —   | elected "CC-BY-3.0" under the "." target profile (AGPL-3.0-only, network-deployed, distributed externally) has no vetted compatibility data - OSADL copyleft class: No - not silently passed; accept explicitly via \[\[compatible\]\] or correct the finding via \[\[clarify\]\]                                    |
| target:unknown-pair | spdx-license-ids                    | npm       | 3.0.23  | CC0-1.0              | .       | —   | elected "CC0-1.0" under the "." target profile (AGPL-3.0-only, network-deployed, distributed externally) has no vetted compatibility data - ScanCode LicenseDB: Public Domain - not silently passed; accept explicitly via \[\[compatible\]\] or correct the finding via \[\[clarify\]\]                             |
| target:unknown-pair | spdx-license-list                   | npm       | 6.11.0  | CC0-1.0              | .       | —   | elected "CC0-1.0" under the "." target profile (AGPL-3.0-only, network-deployed, distributed externally) has no vetted compatibility data - ScanCode LicenseDB: Public Domain - not silently passed; accept explicitly via \[\[compatible\]\] or correct the finding via \[\[clarify\]\]                             |
| target:unknown-pair | spdx-ranges                         | npm       | 2.1.1   | CC-BY-3.0 AND MIT    | .       | —   | elected "CC-BY-3.0 AND MIT" under the "." target profile (AGPL-3.0-only, network-deployed, distributed externally) has no vetted compatibility data - OSADL copyleft class: No; OSADL: Yes - not silently passed; accept explicitly via \[\[compatible\]\] or correct the finding via \[\[clarify\]\]                |
| target:unknown-pair | uri-js                              | npm       | 4.4.1   | BSD-2-Clause-Views   | .       | —   | elected "BSD-2-Clause-Views" under the "." target profile (AGPL-3.0-only, network-deployed, distributed externally) has no vetted compatibility data - ScanCode LicenseDB: Permissive - not silently passed; accept explicitly via \[\[compatible\]\] or correct the finding via \[\[clarify\]\]                     |

_Non-blocking: 10 target warning(s). Detailed under Warnings._

## Copyleft and special notices

**System copyleft accepted by policy**

| Container                              | Classification | System packages | Licenses                                            | Unrecognized labels | Unassessed references | Rationale                                       | Source                                                                       |
| -------------------------------------- | -------------- | --------------- | --------------------------------------------------- | ------------------- | --------------------- | ----------------------------------------------- | ---------------------------------------------------------------------------- |
| docker:examples/docker-scan/Dockerfile | development    | 11              | GPL-2.0-only (8), GPL-2.0-or-later (1), MPL-2.0 (2) | 0                   | 0                     | license-reviewed (2), os-package-unmodified (9) | Alpine 3.22: https://gitlab.alpinelinux.org/alpine/aports/-/tree/3.22-stable |

One row per container: its system packages under a copyleft license that `[[compatible]]` entries of the policy file accept, counted per license. They are not warnings. A license marked (imprecise) is known only by its family. Unrecognized labels counts the packages whose license statement also holds labels the tool did not recognize. Unassessed references counts the packages whose license requires a license reference the tool cannot assess, or offers one as an alternative that is not denied. Each package and its license are listed in its container's System packages table. Not counted: packages with an AGPL obligation, which have their own notice in this section unless they fail in another container.

If an image is distributed, its GPL and LGPL packages require the corresponding source to be available to whoever receives the image. Source names where the distribution publishes that source.

Not checked for these packages: whether your application code links a GPL system library, whether a system package was modified or rebuilt, and whether a system package comes from a repository other than the distribution's, in which case Source does not apply to it.

## Containers

| Container                              | Classification | Packages |
| -------------------------------------- | -------------- | -------- |
| docker:examples/docker-scan/Dockerfile | development    | 19       |

## Production dependencies

| Name                  | Ecosystem | Version | License           | Used in |
| --------------------- | --------- | ------- | ----------------- | ------- |
| @ark/schema           | npm       | 0.56.0  | MIT               | .       |
| @ark/util             | npm       | 0.56.0  | MIT               | .       |
| arkregex              | npm       | 0.0.5   | MIT               | .       |
| arktype               | npm       | 2.2.0   | MIT               | .       |
| array-find-index      | npm       | 1.0.2   | MIT               | .       |
| smol-toml             | npm       | 1.7.1   | BSD-3-Clause      | .       |
| spdx-compare          | npm       | 1.0.0   | MIT               | .       |
| spdx-exceptions       | npm       | 2.5.0   | CC-BY-3.0         | .       |
| spdx-expression-parse | npm       | 3.0.1   | MIT               | .       |
| spdx-expression-parse | npm       | 4.0.0   | MIT               | .       |
| spdx-license-ids      | npm       | 3.0.23  | CC0-1.0           | .       |
| spdx-license-list     | npm       | 6.11.0  | CC0-1.0           | .       |
| spdx-ranges           | npm       | 2.1.1   | CC-BY-3.0 AND MIT | .       |
| spdx-satisfies        | npm       | 6.0.0   | MIT               | .       |

## Development-only dependencies

| Name                                              | Ecosystem | Version | License              | Used in |
| ------------------------------------------------- | --------- | ------- | -------------------- | ------- |
| @cspell/cspell-bundled-dicts                      | npm       | 10.0.1  | MIT                  | .       |
| @cspell/cspell-performance-monitor                | npm       | 10.0.1  | MIT                  | .       |
| @cspell/cspell-pipe                               | npm       | 10.0.1  | MIT                  | .       |
| @cspell/cspell-resolver                           | npm       | 10.0.1  | MIT                  | .       |
| @cspell/cspell-service-bus                        | npm       | 10.0.1  | MIT                  | .       |
| @cspell/cspell-types                              | npm       | 10.0.1  | MIT                  | .       |
| @cspell/dict-ada                                  | npm       | 4.1.1   | MIT                  | .       |
| @cspell/dict-al                                   | npm       | 1.1.1   | MIT                  | .       |
| @cspell/dict-aws                                  | npm       | 4.0.17  | MIT                  | .       |
| @cspell/dict-bash                                 | npm       | 4.2.3   | MIT                  | .       |
| @cspell/dict-companies                            | npm       | 3.2.12  | MIT                  | .       |
| @cspell/dict-cpp                                  | npm       | 7.0.2   | MIT                  | .       |
| @cspell/dict-cryptocurrencies                     | npm       | 5.0.5   | MIT                  | .       |
| @cspell/dict-csharp                               | npm       | 4.0.8   | MIT                  | .       |
| @cspell/dict-css                                  | npm       | 4.1.2   | MIT                  | .       |
| @cspell/dict-dart                                 | npm       | 2.3.2   | MIT                  | .       |
| @cspell/dict-data-science                         | npm       | 2.0.16  | MIT                  | .       |
| @cspell/dict-django                               | npm       | 4.1.6   | MIT AND WTFPL        | .       |
| @cspell/dict-docker                               | npm       | 1.1.17  | MIT                  | .       |
| @cspell/dict-dotnet                               | npm       | 5.0.13  | MIT                  | .       |
| @cspell/dict-elixir                               | npm       | 4.0.8   | MIT                  | .       |
| @cspell/dict-en-au                                | npm       | 1.1.23  | LGPL-3.0-only        | .       |
| @cspell/dict-en-ca                                | npm       | 1.0.61  | LGPL-3.0-only        | .       |
| @cspell/dict-en-common-misspellings               | npm       | 2.1.13  | CC-BY-SA-4.0 AND MIT | .       |
| @cspell/dict-en-gb                                | npm       | 5.0.30  | LGPL-3.0-only        | .       |
| @cspell/dict-en-gb-ise                            | npm       | 1.0.30  | LGPL-3.0-only        | .       |
| @cspell/dict-en-gb-legacy                         | npm       | 1.0.30  | MIT                  | .       |
| @cspell/dict-en-gb-mit                            | npm       | 3.1.25  | MIT                  | .       |
| @cspell/dict-en_us                                | npm       | 4.4.36  | MIT                  | .       |
| @cspell/dict-filetypes                            | npm       | 3.0.18  | MIT                  | .       |
| @cspell/dict-flutter                              | npm       | 1.1.1   | MIT                  | .       |
| @cspell/dict-fonts                                | npm       | 4.0.6   | MIT                  | .       |
| @cspell/dict-fsharp                               | npm       | 1.1.1   | MIT                  | .       |
| @cspell/dict-fullstack                            | npm       | 3.2.9   | MIT                  | .       |
| @cspell/dict-gaming-terms                         | npm       | 1.1.2   | MIT                  | .       |
| @cspell/dict-git                                  | npm       | 3.1.0   | MIT                  | .       |
| @cspell/dict-golang                               | npm       | 6.0.26  | MIT                  | .       |
| @cspell/dict-google                               | npm       | 1.0.9   | MIT                  | .       |
| @cspell/dict-haskell                              | npm       | 4.0.6   | MIT                  | .       |
| @cspell/dict-html                                 | npm       | 4.0.15  | MIT                  | .       |
| @cspell/dict-html-symbol-entities                 | npm       | 4.0.5   | MIT                  | .       |
| @cspell/dict-java                                 | npm       | 5.0.12  | MIT                  | .       |
| @cspell/dict-julia                                | npm       | 1.1.1   | MIT                  | .       |
| @cspell/dict-k8s                                  | npm       | 1.0.13  | MIT                  | .       |
| @cspell/dict-kotlin                               | npm       | 1.1.1   | MIT                  | .       |
| @cspell/dict-latex                                | npm       | 5.1.0   | MIT                  | .       |
| @cspell/dict-lorem-ipsum                          | npm       | 4.0.5   | MIT                  | .       |
| @cspell/dict-lua                                  | npm       | 4.0.8   | MIT                  | .       |
| @cspell/dict-makefile                             | npm       | 1.0.5   | MIT                  | .       |
| @cspell/dict-markdown                             | npm       | 2.0.17  | MIT                  | .       |
| @cspell/dict-mime-types                           | npm       | 1.0.1   | MIT                  | .       |
| @cspell/dict-mnemonics                            | npm       | 3.0.6   | MIT                  | .       |
| @cspell/dict-monkeyc                              | npm       | 1.0.12  | MIT                  | .       |
| @cspell/dict-node                                 | npm       | 5.0.9   | MIT                  | .       |
| @cspell/dict-npm                                  | npm       | 5.2.43  | MIT                  | .       |
| @cspell/dict-people-names                         | npm       | 1.1.16  | MIT                  | .       |
| @cspell/dict-php                                  | npm       | 4.1.1   | MIT                  | .       |
| @cspell/dict-powershell                           | npm       | 5.0.15  | MIT                  | .       |
| @cspell/dict-public-licenses                      | npm       | 2.0.16  | MIT                  | .       |
| @cspell/dict-python                               | npm       | 4.2.29  | MIT                  | .       |
| @cspell/dict-r                                    | npm       | 2.1.1   | MIT                  | .       |
| @cspell/dict-ruby                                 | npm       | 5.1.1   | MIT                  | .       |
| @cspell/dict-rust                                 | npm       | 4.1.2   | MIT                  | .       |
| @cspell/dict-scala                                | npm       | 5.0.9   | MIT                  | .       |
| @cspell/dict-scientific-terms-us                  | npm       | 3.1.0   | MIT                  | .       |
| @cspell/dict-shell                                | npm       | 1.2.0   | MIT                  | .       |
| @cspell/dict-software-terms                       | npm       | 5.2.4   | MIT                  | .       |
| @cspell/dict-sql                                  | npm       | 2.2.1   | MIT                  | .       |
| @cspell/dict-svelte                               | npm       | 1.0.7   | MIT                  | .       |
| @cspell/dict-swift                                | npm       | 2.0.6   | MIT                  | .       |
| @cspell/dict-terraform                            | npm       | 1.1.4   | MIT                  | .       |
| @cspell/dict-typescript                           | npm       | 3.2.3   | MIT                  | .       |
| @cspell/dict-vue                                  | npm       | 3.0.5   | MIT                  | .       |
| @cspell/dict-win32                                | npm       | 2.0.10  | MIT                  | .       |
| @cspell/dict-zig                                  | npm       | 1.0.0   | MIT                  | .       |
| @cspell/dynamic-import                            | npm       | 10.0.1  | MIT                  | .       |
| @cspell/filetypes                                 | npm       | 10.0.1  | MIT                  | .       |
| @cspell/rpc                                       | npm       | 10.0.1  | MIT                  | .       |
| @cspell/strong-weak-map                           | npm       | 10.0.1  | MIT                  | .       |
| @cspell/url                                       | npm       | 10.0.1  | MIT                  | .       |
| @emnapi/core                                      | npm       | 1.10.0  | MIT                  | .       |
| @emnapi/runtime                                   | npm       | 1.10.0  | MIT                  | .       |
| @emnapi/wasi-threads                              | npm       | 1.2.1   | MIT                  | .       |
| @eslint-community/eslint-utils                    | npm       | 4.9.1   | MIT                  | .       |
| @eslint-community/regexpp                         | npm       | 4.12.2  | MIT                  | .       |
| @eslint/config-array                              | npm       | 0.23.5  | Apache-2.0           | .       |
| @eslint/config-helpers                            | npm       | 0.6.0   | Apache-2.0           | .       |
| @eslint/core                                      | npm       | 1.2.1   | Apache-2.0           | .       |
| @eslint/js                                        | npm       | 10.0.1  | MIT                  | .       |
| @eslint/object-schema                             | npm       | 3.0.5   | Apache-2.0           | .       |
| @eslint/plugin-kit                                | npm       | 0.7.2   | Apache-2.0           | .       |
| @humanfs/core                                     | npm       | 0.19.2  | Apache-2.0           | .       |
| @humanfs/node                                     | npm       | 0.16.8  | Apache-2.0           | .       |
| @humanfs/types                                    | npm       | 0.15.0  | Apache-2.0           | .       |
| @humanwhocodes/module-importer                    | npm       | 1.0.1   | Apache-2.0           | .       |
| @humanwhocodes/retry                              | npm       | 0.4.3   | Apache-2.0           | .       |
| @microsoft/tsdoc                                  | npm       | 0.16.0  | MIT                  | .       |
| @microsoft/tsdoc-config                           | npm       | 0.18.1  | MIT                  | .       |
| @napi-rs/wasm-runtime                             | npm       | 1.1.5   | MIT                  | .       |
| @package-json/types                               | npm       | 0.0.12  | MIT                  | .       |
| @pkgr/core                                        | npm       | 0.3.6   | MIT                  | .       |
| @stylistic/eslint-plugin                          | npm       | 5.10.0  | MIT                  | .       |
| @tybys/wasm-util                                  | npm       | 0.10.2  | MIT                  | .       |
| @types/bun                                        | npm       | 1.3.14  | MIT                  | .       |
| @types/debug                                      | npm       | 4.1.13  | MIT                  | .       |
| @types/esrecurse                                  | npm       | 4.3.1   | MIT                  | .       |
| @types/estree                                     | npm       | 1.0.9   | MIT                  | .       |
| @types/json-schema                                | npm       | 7.0.15  | MIT                  | .       |
| @types/mdast                                      | npm       | 4.0.4   | MIT                  | .       |
| @types/ms                                         | npm       | 2.1.0   | MIT                  | .       |
| @types/nlcst                                      | npm       | 2.0.3   | MIT                  | .       |
| @types/node                                       | npm       | 25.9.2  | MIT                  | .       |
| @types/pluralize                                  | npm       | 0.0.29  | MIT                  | .       |
| @types/spdx-expression-parse                      | npm       | 4.0.0   | MIT                  | .       |
| @types/spdx-satisfies                             | npm       | 6.0.0   | MIT                  | .       |
| @types/unist                                      | npm       | 3.0.3   | MIT                  | .       |
| @typescript-eslint/eslint-plugin                  | npm       | 8.61.0  | MIT                  | .       |
| @typescript-eslint/parser                         | npm       | 8.61.0  | MIT                  | .       |
| @typescript-eslint/parser                         | npm       | 8.64.0  | MIT                  | .       |
| @typescript-eslint/project-service                | npm       | 8.56.1  | MIT                  | .       |
| @typescript-eslint/project-service                | npm       | 8.61.0  | MIT                  | .       |
| @typescript-eslint/project-service                | npm       | 8.64.0  | MIT                  | .       |
| @typescript-eslint/scope-manager                  | npm       | 8.56.1  | MIT                  | .       |
| @typescript-eslint/scope-manager                  | npm       | 8.61.0  | MIT                  | .       |
| @typescript-eslint/scope-manager                  | npm       | 8.64.0  | MIT                  | .       |
| @typescript-eslint/tsconfig-utils                 | npm       | 8.56.1  | MIT                  | .       |
| @typescript-eslint/tsconfig-utils                 | npm       | 8.61.0  | MIT                  | .       |
| @typescript-eslint/tsconfig-utils                 | npm       | 8.64.0  | MIT                  | .       |
| @typescript-eslint/type-utils                     | npm       | 8.61.0  | MIT                  | .       |
| @typescript-eslint/type-utils                     | npm       | 8.64.0  | MIT                  | .       |
| @typescript-eslint/types                          | npm       | 8.56.1  | MIT                  | .       |
| @typescript-eslint/types                          | npm       | 8.61.0  | MIT                  | .       |
| @typescript-eslint/types                          | npm       | 8.64.0  | MIT                  | .       |
| @typescript-eslint/typescript-estree              | npm       | 8.56.1  | MIT                  | .       |
| @typescript-eslint/typescript-estree              | npm       | 8.61.0  | MIT                  | .       |
| @typescript-eslint/typescript-estree              | npm       | 8.64.0  | MIT                  | .       |
| @typescript-eslint/utils                          | npm       | 8.56.1  | MIT                  | .       |
| @typescript-eslint/utils                          | npm       | 8.61.0  | MIT                  | .       |
| @typescript-eslint/utils                          | npm       | 8.64.0  | MIT                  | .       |
| @typescript-eslint/visitor-keys                   | npm       | 8.56.1  | MIT                  | .       |
| @typescript-eslint/visitor-keys                   | npm       | 8.61.0  | MIT                  | .       |
| @typescript-eslint/visitor-keys                   | npm       | 8.64.0  | MIT                  | .       |
| @unrs/resolver-binding-android-arm-eabi           | npm       | 1.12.2  | MIT                  | .       |
| @unrs/resolver-binding-android-arm64              | npm       | 1.12.2  | MIT                  | .       |
| @unrs/resolver-binding-darwin-arm64               | npm       | 1.12.2  | MIT                  | .       |
| @unrs/resolver-binding-darwin-x64                 | npm       | 1.12.2  | MIT                  | .       |
| @unrs/resolver-binding-freebsd-x64                | npm       | 1.12.2  | MIT                  | .       |
| @unrs/resolver-binding-linux-arm-gnueabihf        | npm       | 1.12.2  | MIT                  | .       |
| @unrs/resolver-binding-linux-arm-musleabihf       | npm       | 1.12.2  | MIT                  | .       |
| @unrs/resolver-binding-linux-arm64-gnu            | npm       | 1.12.2  | MIT                  | .       |
| @unrs/resolver-binding-linux-arm64-musl           | npm       | 1.12.2  | MIT                  | .       |
| @unrs/resolver-binding-linux-loong64-gnu          | npm       | 1.12.2  | MIT                  | .       |
| @unrs/resolver-binding-linux-loong64-musl         | npm       | 1.12.2  | MIT                  | .       |
| @unrs/resolver-binding-linux-ppc64-gnu            | npm       | 1.12.2  | MIT                  | .       |
| @unrs/resolver-binding-linux-riscv64-gnu          | npm       | 1.12.2  | MIT                  | .       |
| @unrs/resolver-binding-linux-riscv64-musl         | npm       | 1.12.2  | MIT                  | .       |
| @unrs/resolver-binding-linux-s390x-gnu            | npm       | 1.12.2  | MIT                  | .       |
| @unrs/resolver-binding-linux-x64-gnu              | npm       | 1.12.2  | MIT                  | .       |
| @unrs/resolver-binding-linux-x64-musl             | npm       | 1.12.2  | MIT                  | .       |
| @unrs/resolver-binding-openharmony-arm64          | npm       | 1.12.2  | MIT                  | .       |
| @unrs/resolver-binding-wasm32-wasi                | npm       | 1.12.2  | MIT                  | .       |
| @unrs/resolver-binding-win32-arm64-msvc           | npm       | 1.12.2  | MIT                  | .       |
| @unrs/resolver-binding-win32-ia32-msvc            | npm       | 1.12.2  | MIT                  | .       |
| @unrs/resolver-binding-win32-x64-msvc             | npm       | 1.12.2  | MIT                  | .       |
| acorn                                             | npm       | 8.17.0  | MIT                  | .       |
| acorn-jsx                                         | npm       | 5.3.2   | MIT                  | .       |
| adverb-where                                      | npm       | 0.2.6   | MIT                  | .       |
| ajv                                               | npm       | 6.15.0  | MIT                  | .       |
| ajv                                               | npm       | 8.18.0  | MIT                  | .       |
| array-iterate                                     | npm       | 2.0.1   | MIT                  | .       |
| array-timsort                                     | npm       | 1.0.3   | MIT                  | .       |
| automated-readability                             | npm       | 2.0.1   | MIT                  | .       |
| bail                                              | npm       | 2.0.2   | MIT                  | .       |
| balanced-match                                    | npm       | 4.0.4   | MIT                  | .       |
| brace-expansion                                   | npm       | 5.0.6   | MIT                  | .       |
| bun-types                                         | npm       | 1.3.14  | MIT                  | .       |
| ccount                                            | npm       | 2.0.1   | MIT                  | .       |
| character-entities                                | npm       | 2.0.2   | MIT                  | .       |
| coleman-liau                                      | npm       | 2.0.1   | MIT                  | .       |
| commander                                         | npm       | 2.20.3  | MIT                  | .       |
| comment-json                                      | npm       | 5.0.0   | MIT                  | .       |
| comment-parser                                    | npm       | 1.4.7   | MIT                  | .       |
| cross-spawn                                       | npm       | 7.0.6   | MIT                  | .       |
| cspell-config-lib                                 | npm       | 10.0.1  | MIT                  | .       |
| cspell-dictionary                                 | npm       | 10.0.1  | MIT                  | .       |
| cspell-glob                                       | npm       | 10.0.1  | MIT                  | .       |
| cspell-grammar                                    | npm       | 10.0.1  | MIT                  | .       |
| cspell-io                                         | npm       | 10.0.1  | MIT                  | .       |
| cspell-lib                                        | npm       | 10.0.1  | MIT                  | .       |
| cspell-trie-lib                                   | npm       | 10.0.1  | MIT                  | .       |
| cuss                                              | npm       | 2.2.0   | MIT                  | .       |
| dale-chall                                        | npm       | 2.0.1   | MIT                  | .       |
| dale-chall-formula                                | npm       | 2.0.1   | MIT                  | .       |
| debug                                             | npm       | 4.4.3   | MIT                  | .       |
| decode-named-character-reference                  | npm       | 1.3.0   | MIT                  | .       |
| deep-is                                           | npm       | 0.1.4   | MIT                  | .       |
| dequal                                            | npm       | 2.0.3   | MIT                  | .       |
| devlop                                            | npm       | 1.1.0   | MIT                  | .       |
| e-prime                                           | npm       | 0.10.4  | MIT                  | .       |
| env-paths                                         | npm       | 4.0.0   | MIT                  | .       |
| es-errors                                         | npm       | 1.3.0   | MIT                  | .       |
| escape-string-regexp                              | npm       | 4.0.0   | MIT                  | .       |
| escape-string-regexp                              | npm       | 5.0.0   | MIT                  | .       |
| eslint                                            | npm       | 10.7.0  | MIT                  | .       |
| eslint-config-prettier                            | npm       | 10.1.8  | MIT                  | .       |
| eslint-import-context                             | npm       | 0.1.9   | MIT                  | .       |
| eslint-plugin-comment-length                      | npm       | 2.3.1   | MIT                  | .       |
| eslint-plugin-import-x                            | npm       | 4.16.2  | MIT                  | .       |
| eslint-plugin-no-comment-slop                     | npm       | 0.2.0   | MIT                  | .       |
| eslint-plugin-prettier                            | npm       | 5.5.6   | MIT                  | .       |
| eslint-plugin-tsdoc                               | npm       | 0.5.2   | MIT                  | .       |
| eslint-plugin-write-good-comments-2               | npm       | 1.2.7   | MIT                  | .       |
| eslint-scope                                      | npm       | 9.1.2   | BSD-2-Clause         | .       |
| eslint-visitor-keys                               | npm       | 3.4.3   | Apache-2.0           | .       |
| eslint-visitor-keys                               | npm       | 4.2.1   | Apache-2.0           | .       |
| eslint-visitor-keys                               | npm       | 5.0.1   | Apache-2.0           | .       |
| espree                                            | npm       | 10.4.0  | BSD-2-Clause         | .       |
| espree                                            | npm       | 11.2.0  | BSD-2-Clause         | .       |
| esprima                                           | npm       | 4.0.1   | BSD-2-Clause         | .       |
| esquery                                           | npm       | 1.7.0   | BSD-3-Clause         | .       |
| esrecurse                                         | npm       | 4.3.0   | BSD-2-Clause         | .       |
| estraverse                                        | npm       | 5.3.0   | BSD-2-Clause         | .       |
| esutils                                           | npm       | 2.0.3   | BSD-2-Clause         | .       |
| extend                                            | npm       | 3.0.2   | MIT                  | .       |
| fast-deep-equal                                   | npm       | 3.1.3   | MIT                  | .       |
| fast-diff                                         | npm       | 1.3.0   | Apache-2.0           | .       |
| fast-equals                                       | npm       | 6.0.2   | MIT                  | .       |
| fast-json-stable-stringify                        | npm       | 2.1.0   | MIT                  | .       |
| fast-levenshtein                                  | npm       | 2.0.6   | MIT                  | .       |
| fast-uri                                          | npm       | 3.1.3   | BSD-3-Clause         | .       |
| fault                                             | npm       | 2.0.1   | MIT                  | .       |
| fdir                                              | npm       | 6.5.0   | MIT                  | .       |
| file-entry-cache                                  | npm       | 8.0.0   | MIT                  | .       |
| find-up                                           | npm       | 5.0.0   | MIT                  | .       |
| flat-cache                                        | npm       | 4.0.1   | MIT                  | .       |
| flatted                                           | npm       | 3.4.2   | ISC                  | .       |
| flesch                                            | npm       | 2.0.1   | MIT                  | .       |
| format                                            | npm       | 0.2.2   | MIT                  | .       |
| function-bind                                     | npm       | 1.1.2   | MIT                  | .       |
| gensequence                                       | npm       | 8.0.8   | MIT                  | .       |
| get-tsconfig                                      | npm       | 4.14.0  | MIT                  | .       |
| glob-parent                                       | npm       | 6.0.2   | ISC                  | .       |
| global-directory                                  | npm       | 5.0.0   | MIT                  | .       |
| gunning-fog                                       | npm       | 2.0.1   | MIT                  | .       |
| hasown                                            | npm       | 2.0.4   | MIT                  | .       |
| ignore                                            | npm       | 5.3.2   | MIT                  | .       |
| ignore                                            | npm       | 7.0.5   | MIT                  | .       |
| import-fresh                                      | npm       | 4.0.0   | MIT                  | .       |
| import-meta-resolve                               | npm       | 4.2.0   | MIT                  | .       |
| imurmurhash                                       | npm       | 0.1.4   | MIT                  | .       |
| ini                                               | npm       | 6.0.0   | ISC                  | .       |
| is-core-module                                    | npm       | 2.16.2  | MIT                  | .       |
| is-extglob                                        | npm       | 2.1.1   | MIT                  | .       |
| is-glob                                           | npm       | 4.0.3   | MIT                  | .       |
| is-plain-obj                                      | npm       | 4.1.0   | MIT                  | .       |
| is-safe-filename                                  | npm       | 0.1.1   | MIT                  | .       |
| isexe                                             | npm       | 2.0.0   | ISC                  | .       |
| jju                                               | npm       | 1.4.0   | MIT                  | .       |
| json-buffer                                       | npm       | 3.0.1   | MIT                  | .       |
| json-schema-traverse                              | npm       | 0.4.1   | MIT                  | .       |
| json-schema-traverse                              | npm       | 1.0.0   | MIT                  | .       |
| json-stable-stringify-without-jsonify             | npm       | 1.0.1   | MIT                  | .       |
| json5                                             | npm       | 2.2.3   | MIT                  | .       |
| keyv                                              | npm       | 4.5.4   | MIT                  | .       |
| levn                                              | npm       | 0.4.1   | MIT                  | .       |
| locate-path                                       | npm       | 6.0.0   | MIT                  | .       |
| longest-streak                                    | npm       | 3.1.0   | MIT                  | .       |
| markdown-table                                    | npm       | 3.0.4   | MIT                  | .       |
| mdast-util-find-and-replace                       | npm       | 3.0.2   | MIT                  | .       |
| mdast-util-from-markdown                          | npm       | 2.0.3   | MIT                  | .       |
| mdast-util-frontmatter                            | npm       | 2.0.1   | MIT                  | .       |
| mdast-util-gfm                                    | npm       | 3.1.0   | MIT                  | .       |
| mdast-util-gfm-autolink-literal                   | npm       | 2.0.1   | MIT                  | .       |
| mdast-util-gfm-footnote                           | npm       | 2.1.0   | MIT                  | .       |
| mdast-util-gfm-strikethrough                      | npm       | 2.0.0   | MIT                  | .       |
| mdast-util-gfm-table                              | npm       | 2.0.0   | MIT                  | .       |
| mdast-util-gfm-task-list-item                     | npm       | 2.0.0   | MIT                  | .       |
| mdast-util-phrasing                               | npm       | 4.1.0   | MIT                  | .       |
| mdast-util-to-markdown                            | npm       | 2.1.2   | MIT                  | .       |
| mdast-util-to-string                              | npm       | 4.0.0   | MIT                  | .       |
| micromark                                         | npm       | 4.0.2   | MIT                  | .       |
| micromark-core-commonmark                         | npm       | 2.0.3   | MIT                  | .       |
| micromark-extension-frontmatter                   | npm       | 2.0.0   | MIT                  | .       |
| micromark-extension-gfm                           | npm       | 3.0.0   | MIT                  | .       |
| micromark-extension-gfm-autolink-literal          | npm       | 2.1.0   | MIT                  | .       |
| micromark-extension-gfm-footnote                  | npm       | 2.1.0   | MIT                  | .       |
| micromark-extension-gfm-strikethrough             | npm       | 2.1.0   | MIT                  | .       |
| micromark-extension-gfm-table                     | npm       | 2.1.1   | MIT                  | .       |
| micromark-extension-gfm-tagfilter                 | npm       | 2.0.0   | MIT                  | .       |
| micromark-extension-gfm-task-list-item            | npm       | 2.1.0   | MIT                  | .       |
| micromark-factory-destination                     | npm       | 2.0.1   | MIT                  | .       |
| micromark-factory-label                           | npm       | 2.0.1   | MIT                  | .       |
| micromark-factory-space                           | npm       | 2.0.1   | MIT                  | .       |
| micromark-factory-title                           | npm       | 2.0.1   | MIT                  | .       |
| micromark-factory-whitespace                      | npm       | 2.0.1   | MIT                  | .       |
| micromark-util-character                          | npm       | 2.1.1   | MIT                  | .       |
| micromark-util-chunked                            | npm       | 2.0.1   | MIT                  | .       |
| micromark-util-classify-character                 | npm       | 2.0.1   | MIT                  | .       |
| micromark-util-combine-extensions                 | npm       | 2.0.1   | MIT                  | .       |
| micromark-util-decode-numeric-character-reference | npm       | 2.0.2   | MIT                  | .       |
| micromark-util-decode-string                      | npm       | 2.0.1   | MIT                  | .       |
| micromark-util-encode                             | npm       | 2.0.1   | MIT                  | .       |
| micromark-util-html-tag-name                      | npm       | 2.0.1   | MIT                  | .       |
| micromark-util-normalize-identifier               | npm       | 2.0.1   | MIT                  | .       |
| micromark-util-resolve-all                        | npm       | 2.0.1   | MIT                  | .       |
| micromark-util-sanitize-uri                       | npm       | 2.0.1   | MIT                  | .       |
| micromark-util-subtokenize                        | npm       | 2.1.0   | MIT                  | .       |
| micromark-util-symbol                             | npm       | 2.0.1   | MIT                  | .       |
| micromark-util-types                              | npm       | 2.0.2   | MIT                  | .       |
| minimatch                                         | npm       | 10.2.5  | BlueOak-1.0.0        | .       |
| ms                                                | npm       | 2.1.3   | MIT                  | .       |
| napi-postinstall                                  | npm       | 0.3.4   | MIT                  | .       |
| natural-compare                                   | npm       | 1.4.0   | MIT                  | .       |
| nlcst-is-literal                                  | npm       | 3.0.0   | MIT                  | .       |
| nlcst-normalize                                   | npm       | 4.0.0   | MIT                  | .       |
| nlcst-search                                      | npm       | 4.0.0   | MIT                  | .       |
| nlcst-to-string                                   | npm       | 4.0.0   | MIT                  | .       |
| no-cliches                                        | npm       | 0.3.6   | MIT                  | .       |
| normalize-strings                                 | npm       | 1.1.1   | MIT                  | .       |
| optionator                                        | npm       | 0.9.4   | MIT                  | .       |
| p-limit                                           | npm       | 3.1.0   | MIT                  | .       |
| p-locate                                          | npm       | 5.0.0   | MIT                  | .       |
| parse-english                                     | npm       | 7.0.0   | MIT                  | .       |
| parse-latin                                       | npm       | 7.0.0   | MIT                  | .       |
| passive-voice                                     | npm       | 0.1.0   | MIT                  | .       |
| path-exists                                       | npm       | 4.0.0   | MIT                  | .       |
| path-key                                          | npm       | 3.1.1   | MIT                  | .       |
| path-parse                                        | npm       | 1.0.7   | MIT                  | .       |
| picomatch                                         | npm       | 4.0.4   | MIT                  | .       |
| pluralize                                         | npm       | 8.0.0   | MIT                  | .       |
| prelude-ls                                        | npm       | 1.2.1   | MIT                  | .       |
| prettier                                          | npm       | 3.8.4   | MIT                  | .       |
| prettier-linter-helpers                           | npm       | 1.0.1   | MIT                  | .       |
| punycode                                          | npm       | 2.3.1   | MIT                  | .       |
| quotation                                         | npm       | 2.0.3   | MIT                  | .       |
| remark-frontmatter                                | npm       | 5.0.0   | MIT                  | .       |
| remark-gfm                                        | npm       | 4.0.1   | MIT                  | .       |
| remark-parse                                      | npm       | 11.0.0  | MIT                  | .       |
| remark-stringify                                  | npm       | 11.0.0  | MIT                  | .       |
| require-from-string                               | npm       | 2.0.2   | MIT                  | .       |
| resolve                                           | npm       | 1.22.12 | MIT                  | .       |
| resolve-from                                      | npm       | 5.0.0   | MIT                  | .       |
| resolve-pkg-maps                                  | npm       | 1.0.0   | MIT                  | .       |
| retext-english                                    | npm       | 5.0.0   | MIT                  | .       |
| retext-equality                                   | npm       | 7.1.0   | MIT                  | .       |
| retext-profanities                                | npm       | 8.0.0   | MIT                  | .       |
| retext-readability                                | npm       | 8.0.0   | MIT                  | .       |
| semver                                            | npm       | 7.8.4   | ISC                  | .       |
| shebang-command                                   | npm       | 2.0.0   | MIT                  | .       |
| shebang-regex                                     | npm       | 3.0.0   | MIT                  | .       |
| smog-formula                                      | npm       | 2.0.1   | MIT                  | .       |
| spache                                            | npm       | 2.0.1   | MIT                  | .       |
| spache-formula                                    | npm       | 2.0.1   | MIT                  | .       |
| stable-hash-x                                     | npm       | 0.2.0   | MIT                  | .       |
| supports-preserve-symlinks-flag                   | npm       | 1.0.0   | MIT                  | .       |
| syllable                                          | npm       | 5.0.1   | MIT                  | .       |
| synckit                                           | npm       | 0.11.13 | MIT                  | .       |
| tagged-tag                                        | npm       | 1.0.0   | MIT                  | .       |
| tinyglobby                                        | npm       | 0.2.17  | MIT                  | .       |
| too-wordy                                         | npm       | 0.3.6   | MIT                  | .       |
| trough                                            | npm       | 2.2.0   | MIT                  | .       |
| ts-api-utils                                      | npm       | 2.5.0   | MIT                  | .       |
| ts-extras                                         | npm       | 1.2.0   | MIT                  | .       |
| tslib                                             | npm       | 2.8.1   | 0BSD                 | .       |
| type-check                                        | npm       | 0.4.0   | MIT                  | .       |
| type-fest                                         | npm       | 5.8.0   | CC0-1.0 OR MIT       | .       |
| typescript                                        | npm       | 5.9.3   | Apache-2.0           | .       |
| typescript-eslint                                 | npm       | 8.61.0  | MIT                  | .       |
| undici-types                                      | npm       | 7.24.6  | MIT                  | .       |
| unified                                           | npm       | 11.0.5  | MIT                  | .       |
| unist-util-is                                     | npm       | 6.0.1   | MIT                  | .       |
| unist-util-modify-children                        | npm       | 4.0.0   | MIT                  | .       |
| unist-util-position                               | npm       | 5.0.0   | MIT                  | .       |
| unist-util-stringify-position                     | npm       | 4.0.0   | MIT                  | .       |
| unist-util-visit                                  | npm       | 5.1.0   | MIT                  | .       |
| unist-util-visit-children                         | npm       | 3.0.0   | MIT                  | .       |
| unist-util-visit-parents                          | npm       | 6.0.2   | MIT                  | .       |
| unrs-resolver                                     | npm       | 1.12.2  | MIT                  | .       |
| uri-js                                            | npm       | 4.4.1   | BSD-2-Clause-Views   | .       |
| vfile                                             | npm       | 6.0.3   | MIT                  | .       |
| vfile-message                                     | npm       | 4.0.3   | MIT                  | .       |
| vscode-languageserver-textdocument                | npm       | 1.0.12  | MIT                  | .       |
| vscode-uri                                        | npm       | 3.1.0   | MIT                  | .       |
| weasel-words                                      | npm       | 0.1.1   | MIT                  | .       |
| which                                             | npm       | 2.0.2   | ISC                  | .       |
| word-wrap                                         | npm       | 1.2.5   | MIT                  | .       |
| write-good                                        | npm       | 1.0.8   | MIT                  | .       |
| xdg-basedir                                       | npm       | 5.1.0   | MIT                  | .       |
| yaml                                              | npm       | 2.9.0   | ISC                  | .       |
| yocto-queue                                       | npm       | 0.1.0   | MIT                  | .       |
| zwitch                                            | npm       | 2.0.4   | MIT                  | .       |

### Container: docker:examples/docker-scan/Dockerfile

**System packages**

| Name                   | Ecosystem | Version     | License                                   |
| ---------------------- | --------- | ----------- | ----------------------------------------- |
| alpine-baselayout      | apk       | 3.7.0-r0    | GPL-2.0-only                              |
| alpine-baselayout-data | apk       | 3.7.0-r0    | GPL-2.0-only                              |
| alpine-keys            | apk       | 2.5-r0      | MIT                                       |
| alpine-release         | apk       | 3.22.8-r0   | MIT                                       |
| apk-tools              | apk       | 2.14.13-r0  | GPL-2.0-only                              |
| busybox                | apk       | 1.37.0-r20  | GPL-2.0-only                              |
| busybox-binsh          | apk       | 1.37.0-r20  | GPL-2.0-only                              |
| ca-certificates        | apk       | 20261020-r0 | MIT AND MPL-2.0                           |
| ca-certificates-bundle | apk       | 20261020-r0 | MIT AND MPL-2.0                           |
| libapk2                | apk       | 2.14.13-r0  | GPL-2.0-only                              |
| libcrypto3             | apk       | 3.5.9-r0    | Apache-2.0                                |
| libssl3                | apk       | 3.5.9-r0    | Apache-2.0                                |
| musl                   | apk       | 1.2.5-r13   | MIT                                       |
| musl-utils             | apk       | 1.2.5-r13   | BSD-2-Clause AND GPL-2.0-or-later AND MIT |
| scanelf                | apk       | 1.3.8-r1    | GPL-2.0-only                              |
| ssl_client             | apk       | 1.37.0-r20  | GPL-2.0-only                              |
| zlib                   | apk       | 1.3.2-r1    | Zlib                                      |

**Application packages**

| Name                | Ecosystem | Version | License    |
| ------------------- | --------- | ------- | ---------- |
| demo-npm-package    | npm       | 0.0.0   | MIT        |
| demo-python-package | pypi      | 0.0.0   | Apache-2.0 |
