import parse from "spdx-expression-parse";

import { asRawLicense, type CanonicalLicense } from "../model/dependencies";
import { canonicalizeExpression, leafTexts, type ExpressionNode } from "../normalize/expression";
import { isInFamily } from "../normalize/family";
import type { LabelReading } from "../normalize/label";

/** What a label states about one license: every reading but a combination of several. */
export type LabelPart = Exclude<LabelReading, { kind: "combination" }>;

/** The parts a label states, each as a label of its own would state it. */
export function partsOf(reading: LabelReading): readonly LabelPart[] {
  if (reading.kind !== "combination") {
    return [reading];
  }

  const { expression, families } = reading;
  const precise: LabelPart[] =
    expression === null ? [] : [{ kind: "license", expression, statedAs: "name" }];

  return [...precise, ...families.map((family): LabelPart => ({ kind: "family", family }))];
}

/**
 * The license `part` states, held against `asserted`: a family it offers as a choice stands for the
 * licenses of that family `asserted` names. `MIT or BSD` is `BSD-3-Clause OR MIT` against
 * `BSD-3-Clause`, and `MIT` against `ISC`.
 */
export function expressionAgainst(
  { expression, alternativeFamilies = [] }: Extract<LabelPart, { kind: "license" }>,
  asserted: CanonicalLicense,
): CanonicalLicense {
  if (alternativeFamilies.length === 0) {
    return expression;
  }

  const offered = leafTexts(parse(asserted) as ExpressionNode).filter((license) =>
    alternativeFamilies.some((family) => isInFamily(license, family)),
  );

  return canonicalizeExpression(
    asRawLicense([expression, ...offered].map((license) => `(${license})`).join(" OR ")),
  );
}
