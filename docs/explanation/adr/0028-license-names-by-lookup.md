# ADR-0028: Resolve license names from published tables; guess only as a last resort

- **Status:** Accepted
- **Date:** 2026-12-27

## Context and problem

Package registries often describe a license in words, such as "Apache License
2.0", where the report needs the SPDX id `Apache-2.0`. Until now `spdx-correct`,
a library that guesses the closest id, did all of that translation.

Its last step looks for a family word anywhere in the text. It reads "MIT No
Attribution" as `MIT` and "Eclipse Public License 2.0" as `EPL-1.0`. The tool
already rejects a guess that loses something the text states, which makes a wrong
answer "unknown" but never right. The library has had no functional change since
March 2023.

## Decision drivers

- A precise id in the report should mean the source named that license
  ([ADR-0007](0007-honest-residual.md)).
- The data must be maintained by someone, and refreshable.
- No new runtime dependency.

## Considered options

1. **Keep guessing, with the guard.** Each kind of wrong guess needs an exception.
2. **Switch to another library.** `license-expressions`, the one other guesser
   found on npm, calls `spdx-correct` itself. The rest know few or no names.
3. **Copy `spdx-correct`'s own alias table.** Without the family-word step it
   resolves too few names to be useful.
4. **Look names up in published tables,** and guess only when they have no entry.

## Decision

We look the name up, in two lists whose authority decides their place:

- **SPDX's ids and names** come first. SPDX assigns the ids, so its name for a
  license settles the matter, even one that says "NonCommercial" or "variant".
- **ScanCode LicenseDB's names** describe a license text. They come after the
  use-restriction and hedge guards; a name those stop ("CMU Style") is not listed.

A list of licenses is never looked up. A registry key such as `License ::` is
dropped first, and "X (Y)" is a license when X and Y both name it. In "GPL 2.0
with Classpath exception" the license is looked up alone, and the exception is
attached only when it names one registered exception.
`spdx-correct` stays last, still guarded, for spellings such as "New BSD
License". Only its results carry the `(corrected from "…")` note.

Two spellings are one name when they differ in case, separators, "the", a final
"license", the "version" before a number, or a final `.0`. "or any later version"
and "or later versions" read as "or later", and a `+` at the end of a name joins
the version number before it. Any other character counts, so "MIT (CMU)" is not
`MIT-CMU`.

Tests keep the table honest. They fail when a name stands for two licenses,
states a term its license does not carry, or leaves open which version it means.
Such a name is left out, with a reason, and never guessed. The resolved table is
committed, so new data shows as a diff of the names it changes.

## Consequences

- **Good:** a name SPDX publishes resolves to its license, and only spellings
  outside both lists depend on a guess.
- **Bad / cost:** upgrading changes outcomes. Labels that were unknown now
  resolve, so a `[[clarify]]` entry justified by `license-not-found` can become
  stale, which rejects the policy. "GPLv3", guessed as `-or-later` before, is now
  `-only`. "Apache License", guessed as `Apache-2.0`, is now an imprecise family.
- **Bad / cost:** a vendored file, refreshed monthly with about 700 requests, and
  exclusions to review. Some leave out a correct name, such as "WTFPL 2.0".
- **Neutral:** a listed GNU name with a version but no "or later" is the `-only`
  id. An unlisted one, such as "GNU GPLv3", is still guessed as `-or-later`.

## See also

- Related: [ADR-0007](0007-honest-residual.md),
  [ADR-0015](0015-abstain-over-fragile-parsing.md)
- Data: `src/policy/compat/license-name-table.json`
- Code: `src/normalize/licenseNames.ts`,
  `src/normalize/excludedLicenseNames.ts`, `src/normalize/normalize.ts`
