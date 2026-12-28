/**
 * The stderr policy summary and the log sanitizer it depends on: every untrusted string printed to
 * stderr passes through sanitizeForLog here, so the fixed summary line shapes cannot be forged or
 * erased.
 */

import {
  conjunctionOf,
  statesSeveralParts,
  type CanonicalDependencies,
  type Verdict,
} from "../model/dependencies";
import {
  DEV_DOWNGRADE_REASON_SUFFIX,
  OS_DOWNGRADE_REASON_SUFFIX,
  unusedRuleIds,
} from "../policy/engine/evaluate";
import { clarifyCitation } from "../policy/schema/clarify";
import { ruleReason } from "../policy/schema/diagnostics";
import type { Policy } from "../policy/schema";

/**
 * Reason text of an unused rule id - surfaced in the unused-entry warning so the stale policy line
 * is self-explanatory. A clarify id is resolved by citation rather than by position: an imported
 * entry is numbered within its own file, not within the combined list. Defensive empty string for
 * an unrecognized id shape (unusedRuleIds only emits these four shapes).
 */
function unusedRuleReason(policy: Policy, ruleId: string): string {
  const denied = /^denied\[(\d+)\]$/.exec(ruleId);

  if (denied !== null) {
    return policy.deny[Number(denied[1])]?.reason ?? "";
  }

  const compatible = /^compatible\[(\d+)\]$/.exec(ruleId);
  const rule =
    compatible === null
      ? policy.clarify.find((entry) => clarifyCitation(entry) === ruleId)
      : policy.compatible[Number(compatible[1])];

  if (rule === undefined) {
    return "";
  }

  return "rationale" in rule
    ? ruleReason(rule.rationale, rule.comment)
    : ruleReason(rule.justification, rule.comment);
}

/**
 * Maximum printed length of one untrusted field on stderr: long enough for any legitimate
 * reason/purl, short enough that a crafted megabyte policy reason cannot flood CI logs.
 */
const MAX_LOG_FIELD = 500;

/**
 * Sanitize one untrusted string at the stderr print boundary.
 *
 * TOML basic strings decode \n, \r, and \uXXXX escapes, so policy-authored reasons/descriptions
 * - and SBOM-derived names, versions, and purls baked into engine reasons - can carry control
 * characters. Unsanitized, a crafted reason forges summary lines (newline injection) or erases real
 * fail lines in ANSI-aware terminals (ESC[2K / ESC[1A). Every C0 control character (incl. \n, \r,
 * \t, and ESC 0x1B), DEL (0x7F), and the C1 range (0x80-0x9F) is replaced with a space, then the
 * field is length-capped. Plain printable text passes through unchanged, so the fixed summary
 * shapes below are unaffected. Exported for direct unit testing.
 */
export function sanitizeForLog(value: string): string {
  const flattened = value.replace(
    // eslint-disable-next-line no-control-regex -- deliberate control-character class: sanitizer
    /[\u0000-\u001f\u007f-\u009f]/g,
    " ",
  );

  return flattened.length > MAX_LOG_FIELD
    ? `${flattened.slice(0, MAX_LOG_FIELD)} ...[truncated]`
    : flattened;
}

/**
 * The stderr verdict summary - the CLI owns stderr; the pure engine modules stay silent. Shape
 * (locked by test/cli.test.ts):
 *   policy: N fail, N warn, N suppressed, N ok (M verdicts) policy: N imprecise (review /
 *   disambiguate via [[clarify]]) (only when N>0)
 *   policy fail: <purl> in <target> - <rule>: <reason>   (per fail/warn,
 *                                                          verdict order)
 *   policy warning: unused entry <ruleId> - <reason>      (per unused rule)
 * Reasons are policy-authored text printed as plain text - no shell interpolation exists anywhere
 * (argv-array exec only). Every interpolated untrusted field (purl, occurrence target, rule id,
 * reason) passes through sanitizeForLog so the line structure of this summary cannot be forged or
 * erased.
 */
export function writePolicySummary(
  policy: Policy,
  model: CanonicalDependencies,
  verdicts: ReadonlyArray<Verdict>,
  usedClarifyIndices: ReadonlySet<number>,
): void {
  const counts = { ok: 0, warn: 0, fail: 0, suppressed: 0 };

  for (const verdict of verdicts) {
    counts[verdict.status] += 1;
  }

  process.stderr.write(
    `policy: ${counts.fail} fail, ${counts.warn} warn, ` +
      `${counts.suppressed} suppressed, ${counts.ok} ok ` +
      `(${verdicts.length} verdicts)\n`,
  );
  // Surface the imprecise count on its OWN line (the counts-line shape above is unchanged).
  // Imprecise verdicts need clarify-disambiguation. A family beside another license counts
  // whichever part decided the verdict. Printed only when any exist, so policies with no imprecise
  // findings keep byte-identical output.
  //
  // This count is PER-OCCURRENCE (one per package×target verdict), matching the `(M verdicts)`
  // denominator above - NOT the per-package markdown review section. The "(N verdicts)" suffix
  // mirrors the counts-line above so the denominator is unambiguous and never read as a package
  // count.
  const mixed = new Set(
    model.packages
      .filter(
        ({ finding }) => statesSeveralParts(finding) && conjunctionOf(finding).families.length > 0,
      )
      .map(({ purl }) => purl),
  );
  const impreciseCount = verdicts.filter(
    ({ purl, rule }) => rule.startsWith("default:imprecise") || mixed.has(purl),
  ).length;

  if (impreciseCount > 0) {
    process.stderr.write(
      `policy: ${impreciseCount} imprecise (review / disambiguate via ` +
        `[[clarify]]) (${impreciseCount} verdicts)\n`,
    );
  }

  // Surface the assessment-conflict count on its OWN line (the counts-line shape above is
  // unchanged). Every conflict:* verdict is a FAIL (a subset of the fail count) - the in-depth scan
  // disagrees with the quick check, or images disagree on the declared license - and a human must
  // resolve it via [[clarify]]. Printed only when any exist, so policies with no conflicts keep
  // byte-identical output.
  const conflictCount = verdicts.filter((v) => v.rule.startsWith("conflict:")).length;

  if (conflictCount > 0) {
    process.stderr.write(
      `policy: ${conflictCount} assessment conflict(s) — resolve via ` +
        `[[clarify]] (${conflictCount} verdicts)\n`,
    );
  }

  // Surface how many would-be fails were dev-downgraded to warn on their own line (the counts-line
  // shape above is unchanged). These are a subset of the warn count - a build-time-only
  // copyleft/unknown that carries no distribution obligation. Printed only when any exist, so
  // policies with no dev downgrades keep byte-identical output. Matched on the auditable
  // dev-downgrade marker that evaluate.applyDevScope appends to the reason.
  const devDowngradedCount = verdicts.filter(
    (v) => v.status === "warn" && v.reason.includes(DEV_DOWNGRADE_REASON_SUFFIX),
  ).length;

  if (devDowngradedCount > 0) {
    process.stderr.write(
      `policy: ${devDowngradedCount} dev-downgraded (would-be fail on a ` +
        `dev-only occurrence → warn) (${devDowngradedCount} verdicts)\n`,
    );
  }

  const osDowngradedCount = verdicts.filter(
    (v) => v.status === "warn" && v.reason.includes(OS_DOWNGRADE_REASON_SUFFIX),
  ).length;

  if (osDowngradedCount > 0) {
    process.stderr.write(
      `policy: ${osDowngradedCount} os-downgraded (would-be fail on an ` +
        `os-scope base-image package → warn) (${osDowngradedCount} verdicts)\n`,
    );
  }

  // Verdicts are already sorted compareCodeUnits on (purl, occurrenceTarget) - print fail/warn
  // lines in that deterministic order.
  for (const verdict of verdicts) {
    if (verdict.status === "fail" || verdict.status === "warn") {
      process.stderr.write(
        `policy ${verdict.status}: ${sanitizeForLog(verdict.purl)} in ` +
          `${sanitizeForLog(verdict.occurrenceTarget)} — ` +
          `${sanitizeForLog(verdict.rule)}: ${sanitizeForLog(verdict.reason)}\n`,
      );
    }
  }

  for (const ruleId of unusedRuleIds(policy, model, verdicts, usedClarifyIndices)) {
    process.stderr.write(
      `policy warning: unused entry ${sanitizeForLog(ruleId)} — ` +
        `${sanitizeForLog(unusedRuleReason(policy, ruleId))}\n`,
    );
  }
}
