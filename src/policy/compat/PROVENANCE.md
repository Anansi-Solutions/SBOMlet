# Provenance: vendored license-compatibility data

The OSADL files and scancode-licensedb-index.json in this directory, and the
license names in src/normalize/label/data, are third-party data. This file
records where each came from, when, and under what license. The files in this
directory are committed byte-for-byte as downloaded; update them with the
maintainer-only `compat:data:update` task
(`task compat:data:update --summary` explains its checks).
scancode-license-names.json and ort-license-names.json are derived, as their
sections below state, and license-name-table.json beside them is generated from
them and the SPDX license list by the `license-names:table` task. Nothing in the
automated test or build pipeline fetches these files over the network.

The OSADL and ScanCode data is licensed under CC-BY-4.0, whose text is at
https://creativecommons.org/licenses/by/4.0/legalcode. The ORT data is licensed
under Apache-2.0, whose text is in src/normalize/label/data/ort-LICENSE.txt.

## osadl-matrix.json

- **Retrieval URL:** https://www.osadl.org/fileadmin/checklists/matrix.json
- **Retrieval timestamp:** 2026-08-14T00:10:00Z
- **Upstream data timestamp:** 2026-08-04T15:39:00+0000 (the file's own
  top-level `timestamp` field)
- **sha256:** `c5e8b4be3aac00681432ee9ccfd95c532db48b87f304e0fd28a4834b86109477`
- **Data license:** Creative Commons Attribution 4.0 International
  (CC-BY-4.0), as stated for all OSADL checklist raw data at
  https://www.osadl.org/Access-to-raw-data.oss-compliance-raw-data-access.0.html
- **Attribution:** matrix.json carries no embedded attribution text of its
  own; the OSADL checklist project's required attribution string is the one
  embedded in osadl-copyleft.json below, and applies to this file equally
  (both are published by the same OSADL checklist project under the same
  license).
- **Modifications:** none - committed byte-identical to the download.

Pairwise absorption verdicts between 119 SPDX-parseable license ids: for a
leading license T and a subordinate license L, the cell answers "can a work
under L be integrated into a combined work distributed under T." Values are
`Same`, `Yes`, `No`, `Unknown`, or `Check dependency` (a condition, such as an
`-or-later` upgrade clause, can resolve the pair - SBOMlet's loader routes
this to the same honest-residual handling as `Unknown`, never a guess).

## osadl-copyleft.json

- **Retrieval URL:** https://www.osadl.org/fileadmin/checklists/copyleft.json
- **Retrieval timestamp:** 2026-08-14T00:10:00Z
- **Upstream data timestamp:** 2026-08-04T15:39:00+0000 (the file's own
  top-level `timestamp` field)
- **sha256:** `285b8268c219abdd04daf6ca1e44004ea9fd986a96ace5fc44d48c5c1af33098`
- **Data license:** Creative Commons Attribution 4.0 International
  (CC-BY-4.0) - the file's own embedded `license` field reads "Creative
  Commons Attribution 4.0 International license (CC-BY-4.0)".
- **Attribution (verbatim, embedded in the file's `attribution` field):**
  "A project by the Open Source Automation Development Lab (OSADL) eG. For
  further information about the project see the description at
  www.osadl.org/checklists."
- **Copyright (verbatim, embedded in the file's `copyright` field):**
  "(C) 2017 - 2024 Open Source Automation Development Lab (OSADL) eG and
  contributors, info@osadl.org"
- **Disclaimer (verbatim, embedded in the file's `disclaimer` field):** "The
  checklists and particularly the copyleft data have been assembled with
  maximum diligence and care; however, the authors do not warrant nor can be
  held liable in any way for its correctness, usefulness, merchantibility or
  fitness for a particular purpose as far as permissible by applicable law.
  Anyone who uses the information does this on his or her sole
  responsibility. For any individual legal advice, it is recommended to
  contact a lawyer."
- **Modifications:** none - committed byte-identical to the download.

Per-license copyleft class for 125 SPDX-parseable license ids, under the
top-level `copyleft` key. Values are `No`, `Yes`, `Yes (restricted)`, or
`Questionable`. This is the axis a proprietary target uses: a permissive
dependency classes `No`, a strong/network copyleft dependency classes `Yes`,
a boundary-dependent weak copyleft (MPL/LGPL/EPL-2.0-shaped) classes
`Yes (restricted)`, and an unsettled case classes `Questionable`.

## scancode-licensedb-index.json

- **Retrieval URL:** https://scancode-licensedb.aboutcode.org/index.json
- **Retrieval timestamp:** 2026-08-14T00:11:42Z
- **Upstream data timestamp:** 2026-08-10T16:21:01Z (the HTTP `Last-Modified`
  response header observed at retrieval time - the index itself carries no
  embedded timestamp field, unlike the two OSADL files above)
- **sha256:** `af662e3b47f3c8ad76009a5581196ab7c36d796628e1eb463bbfcbccfc39a30a`
- **Data license:** Creative Commons Attribution 4.0 International
  (CC-BY-4.0), as stated at https://scancode-licensedb.aboutcode.org/help.html
- **Attribution:** ScanCode LicenseDB, part of the AboutCode project
  (https://scancode-licensedb.aboutcode.org/).
- **Modifications:** none - committed byte-identical to the download.

Per-license category for 2,733 entries (AboutCode's own curated license list,
broader than the OSADL tables but pairwise-uncovered): `Permissive`,
`Copyleft`, `Copyleft Limited`, `Proprietary Free`, `Source-available`, and
several narrower categories. SBOMlet uses this as the breadth fallback tier
when a dependency's license id is absent from both OSADL tables.

## scancode-license-names.json

- **Retrieval URL:** https://scancode-licensedb.aboutcode.org/<license_key>.json, one request per entry of
  scancode-licensedb-index.json that carries a registered SPDX license id
- **Retrieval timestamp:** 2026-12-27T10:38:34.360Z
- **Index retrieval timestamp:** 2026-08-14T00:11:42Z (of the
  scancode-licensedb-index.json that listed the licenses)
- **sha256:** `8d5cccc8d798175268cd2c8f795258015895f05ebccf1c7cbe62d7f3ac6aa36c` (of the derived file)
- **Data license:** Creative Commons Attribution 4.0 International
  (CC-BY-4.0), as stated at https://scancode-licensedb.aboutcode.org/help.html
- **Attribution:** ScanCode LicenseDB, part of the AboutCode project
  (https://scancode-licensedb.aboutcode.org/).
- **Modifications:** derived - only the `name` and `short_name` fields are
  kept, grouped by SPDX id, deduplicated and sorted; records ScanCode marks
  deprecated are left out.

The names ScanCode records for each SPDX license id. SBOMlet resolves a
declared license name to its SPDX id through them. Update the file with the
maintainer-only `license-names:update` task.

## ort-license-names.json

- **Retrieval URLs:** two files at commit
  `80f87ff0523a8c706d2209a6b1c0685c42c32d67` of
  https://github.com/oss-review-toolkit/ort:
  - https://raw.githubusercontent.com/oss-review-toolkit/ort/80f87ff0523a8c706d2209a6b1c0685c42c32d67/utils/spdx-expression/src/main/resources/declared-license-mapping.yml
  - https://raw.githubusercontent.com/oss-review-toolkit/ort/80f87ff0523a8c706d2209a6b1c0685c42c32d67/utils/spdx-expression/src/main/resources/simple-license-mapping.yml
- **Retrieval timestamp:** 2026-12-27T15:23:22.704Z
- **sha256:** `aaf13cd54f0efe016ca3fc0b80302c870255b9279672ed2ac233d1bef6f2fbe5` (of the derived file)
- **Data license:** Apache License, Version 2.0 (Apache-2.0); the upstream
  license text is in ort-LICENSE.txt
  (sha256 `f5070e490b88d592839d8fb3c903b9fba5dd38ce0462d9119b7b3fab47e48ef7`)
- **Copyright (verbatim, from the header of both files):** "Copyright (C) 2022
  The ORT Project Copyright Holders
  <https://github.com/oss-review-toolkit/ort/blob/main/NOTICE>"
- **Attribution notices:** the upstream NOTICE file is in ort-NOTICE.txt
  (sha256 `7b47c2cd73d19586db818ab047b0f52994ef1a8e3104a992f37d0c687f63b8c8`)
- **Modifications:** derived - converted from YAML to one JSON object, both
  files merged, whitespace inside a name collapsed, names sorted, comments
  dropped. The names SBOMlet does not use stay in the file:
  src/normalize/label/licenseNames.ts skips them by rule and
  src/normalize/label/excludedLicenseNames.ts lists the others, each with a reason.

The SPDX expression the OSS Review Toolkit maps each declared license name to.
The upstream commit is pinned in scripts/ort-license-names.ts; change it there,
then run the maintainer-only `license-names:update` task.
