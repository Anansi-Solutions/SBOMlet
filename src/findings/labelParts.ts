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
