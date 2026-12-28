/**
 * Resolves the exception a license label states (`with the Classpath Exception`) to the one
 * registered SPDX exception id it names, from the words of the registered ids themselves.
 */
import { CANONICAL_EXCEPTION_ID } from "../spdxCasing";
import { withoutTrailingZeros } from "./version";

/** An exception a label attaches: `with Classpath Exception`, `-with-LLVM-exception`, `w/ CPE`. */
const STATED_EXCEPTION = /\bexceptions?\b|\bwith\b|\bw\//i;

/** True when `label` attaches an exception to the license it names. */
export function statesException(label: string): boolean {
  return STATED_EXCEPTION.test(label);
}

/** What a registered exception id names: `GCC-exception-3.1` is the word gcc at version 3.1. */
export interface RegisteredExceptionTerms {
  /** The id's lowercased words other than `exception` and its version: `u-boot` is u and boot. */
  words: readonly string[];
  /** The exception's version without trailing `.0`; absent when the id states none. */
  version?: string;
}

/** A version token: `2.0`, `v1.0`, `2005`. */
const VERSION_TOKEN = /^v?(\d+(?:\.\d+)*)$/;

/**
 * One word or version of a label, `Exception,` is exception and `v1.0` is v1.0; or a character that
 * is neither one nor a separator, such as `+`.
 */
const LABEL_TOKEN = /[a-z0-9]+(?:\.\d+)*|[^\s\-_,."'“”‘’();:]/gu;

/**
 * A mark that ends a name, so that what follows it is something else: `linking exception, GPL-3.0`.
 * The dot of a version or at the very end is none.
 */
const LIST_MARK = /[,;:()]|\.(?!\d|\s*$)/;

/** True when `phrase` holds a mark that no name of an exception has. */
export function holdsListMark(phrase: string): boolean {
  return LIST_MARK.test(phrase);
}

/**
 * A version set off from the exception before it, and nothing after: `Exception, version 2.0`,
 * `Exception (v2.0)`, `Exception v. 2.0`.
 */
const SET_OFF_VERSION =
  /(?<=\bexceptions?) ?(?:,? ?(?:version|v\.?)? ?(\d+(?:\.\d+)*)|\( ?(?:version|v\.?)? ?(\d+(?:\.\d+)*) ?\))$/i;

/** True when `phrase` is exactly a registered exception id, in any case. */
export function isExceptionId(phrase: string): boolean {
  return CANONICAL_EXCEPTION_ID.has(phrase.toLowerCase());
}

/** A version token without its `v` and trailing `.0` (`v2.0` is 2), or undefined for a word. */
function versionOf(token: string): string | undefined {
  const version = VERSION_TOKEN.exec(token)?.[1];

  return version === undefined ? undefined : withoutTrailingZeros(version);
}

/**
 * The words and version a registered exception id names. The version is the number right after
 * `exception`, else a trailing number; any other number is a word (`389-exception` is the word 389,
 * `GPL-3.0-linking-exception` the words gpl, 3 and linking).
 */
export function registeredExceptionTerms(id: string): RegisteredExceptionTerms {
  const tokens = id.toLowerCase().split("-");
  const marker = tokens.indexOf("exception");
  const versionAt = [marker + 1, tokens.length - 1].find(
    (at) => at > 0 && versionOf(tokens[at] ?? "") !== undefined,
  );
  const words = tokens
    .filter((token, at) => token !== "exception" && at !== versionAt)
    .map((token) => versionOf(token) ?? token);
  const version = versionAt === undefined ? undefined : versionOf(tokens[versionAt]!);

  return version === undefined ? { words } : { words, version };
}

/**
 * The phrases that name the exception `id`, as {@link phraseKey} writes them. With its version:
 * `classpath exception 2`, `classpath 2 exception`, `classpath 2` and the id itself; without it:
 * `classpath exception` and `classpath`.
 */
function phrasesNaming(id: string): ReadonlySet<string> {
  const { words, version } = registeredExceptionTerms(id);
  const name = words.join(" ");
  const own = id.toLowerCase().split("-").map(withoutTrailingZeros);
  const unversioned = [`${name} exception`, name, own.filter((word) => word !== version).join(" ")];
  const versioned = [`${name} exception ${version}`, `${name} ${version} exception`];

  return new Set(
    version === undefined
      ? unversioned
      : [...unversioned, ...versioned, `${name} ${version}`, own.join(" ")],
  );
}

/** Every phrase that names a registered exception, with the ids it can stand for. */
const IDS_BY_PHRASE = [...new Set(CANONICAL_EXCEPTION_ID.values())].reduce((byPhrase, id) => {
  for (const phrase of phrasesNaming(id)) {
    byPhrase.set(phrase, [...(byPhrase.get(phrase) ?? []), id]);
  }

  return byPhrase;
}, new Map<string, readonly string[]>());

/**
 * The words of `phrase` in their order, without a leading article, a trailing `license` and the
 * `version` before a number. `the Classpath Exceptions v2.0` is `classpath exception 2`.
 */
function phraseKey(phrase: string): string {
  return Array.from(
    phrase.toLowerCase().matchAll(LABEL_TOKEN),
    ([token]) => versionOf(token) ?? token,
  )
    .join(" ")
    .replace(/^(?:the|an?) /, "")
    .replace(/ licen[cs]e$/, "")
    .replace(/\bexceptions\b/g, "exception")
    .replace(/\bv(?:ersion)? (?=\d)/g, "");
}

/**
 * The one registered exception id whose name `phrase` is, or undefined when it is none or could be
 * several: an unversioned GCC exception is neither GCC-exception-2.0 nor GCC-exception-3.1. The
 * words must stand in the order of the name with no others among them, but for a leading `GNU`. An
 * exact id names itself.
 */
export function registeredExceptionNamedBy(phrase: string): string | undefined {
  const exact = CANONICAL_EXCEPTION_ID.get(phrase.toLowerCase());
  const plain = phrase.replace(/\s+/g, " ").replace(SET_OFF_VERSION, " $1$2");

  if (exact !== undefined || holdsListMark(plain)) {
    return exact;
  }

  const key = phraseKey(plain);
  const [id, ...others] =
    IDS_BY_PHRASE.get(key) ?? IDS_BY_PHRASE.get(key.replace(/^gnu /, "")) ?? [];

  return others.length === 0 ? id : undefined;
}
