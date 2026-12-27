# ADR-0028: Resolve license names from published tables; guess only as a last resort

- **Status:** Accepted
- **Date:** 2026-12-27

## Context and problem

Package registries often describe a license in words, such as "Apache License
2.0", where the report needs the SPDX id `Apache-2.0`. Until now `spdx-correct`,
a library that guesses the closest id, did all of that translation.

Its last step looks for a family word anywhere in the text. It reads "MIT No
Attribution" as `MIT` and "Eclipse Public License 2.0" as `EPL-1.0`. The tool
already rejects a guess that loses something the text states, which turns a
wrong answer into "unknown" but never into the right one. The library has had no
functional change since March 2023.

This record settles where the translation comes from.

## Decision drivers

- A precise id in the report should mean the source named that license
  ([ADR-0007](0007-honest-residual.md)).
- The data must be maintained by someone, and refreshable.
- No new runtime dependency.

## Considered options

1. **Keep guessing, with the guard.** Every new kind of wrong guess needs another
   hand-written exception.
2. **Switch to another library.** The one other guesser found on npm,
   `license-expressions`, calls `spdx-correct` itself and inherits its guesses.
   The remaining candidates know few or no names.
3. **Copy `spdx-correct`'s own alias table.** The wrong guesses come from its
   family-word step. Without that step the table resolves too few names to be
   useful.
4. **Look names up in published tables,** and guess only when they have no entry.

## Decision

We look the name up. The names come from two maintained lists: SPDX's own, which
the tool already installs, and ScanCode LicenseDB's, of which we commit a copy.
Differences in case, punctuation, and words such as "the" and "version" are
ignored. Anything else has to match in full.

`spdx-correct` stays as the last step, still guarded, because the lists do not
cover every spelling in use: "New BSD License" is in neither. Only its results
carry the `(corrected from "…")` note in the report, so the note now marks a
guess worth checking.

When two lists give one name to two licenses, the name resolves to neither until
a maintainer records which entry to leave out, with a reason. A test fails while
such a conflict is open.

The OSS Review Toolkit's hand-curated mapping would add more spellings. It is
left out for now: some of its entries contradict readings the tool has already
settled, so each needs a review of its own.

## Consequences

- **Good:** the names SPDX publishes resolve to the license they name, and only a
  spelling outside every table still depends on a guess.
- **Bad / cost:** one more vendored file, refreshed by the monthly data workflow
  with about 700 small requests, and a short list of excluded names to review
  when the data changes.
- **Neutral:** a GNU license name that states a version but no "or later" is the
  `-only` id, as both lists have it. The guesser chose `-or-later` for version 3.

## See also

- Related: [ADR-0007](0007-honest-residual.md),
  [ADR-0015](0015-abstain-over-fragile-parsing.md)
- Data: `src/policy/compat/PROVENANCE.md`
- Code: `src/normalize/licenseNames.ts`, `src/normalize/normalize.ts`,
  `scripts/update-license-names.ts`
