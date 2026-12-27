/**
 * Resolves the exception a license label states (`with the Classpath Exception`) to the one
 * registered SPDX exception id it names, from the words of the registered ids themselves.
 */
import { CANONICAL_EXCEPTION_ID } from "./spdxCasing";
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

/** Words that add nothing to the name of an exception, wherever they stand in it. */
const EMPTY_WORDS: ReadonlySet<string> = new Set(["exception", "exceptions", "version", "v"]);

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

const wordsKey = (words: readonly string[]): string => [...words].sort().join(" ");

const REGISTERED_EXCEPTIONS = [...new Set(CANONICAL_EXCEPTION_ID.values())].map((id) => ({
  id,
  ...registeredExceptionTerms(id),
}));

/** How many registered ids share each set of words: two for gcc (2.0 and 3.1), one for llvm. */
const IDS_SHARING_WORDS = REGISTERED_EXCEPTIONS.reduce(
  (counts, { words }) => counts.set(wordsKey(words), (counts.get(wordsKey(words)) ?? 0) + 1),
  new Map<string, number>(),
);

/**
 * The words and versions of an exception's name, without a leading `the`, a trailing `license` and
 * the words that add nothing.
 */
function exceptionWords(phrase: string): readonly string[] {
  const tokens = Array.from(phrase.toLowerCase().matchAll(LABEL_TOKEN), ([token]) => token);
  const start = tokens[0] === "the" ? 1 : 0;
  const end = /^licen[cs]e$/.test(tokens.at(-1) ?? "") ? -1 : undefined;

  return tokens
    .slice(start, end)
    .filter((token) => !EMPTY_WORDS.has(token))
    .map((token) => versionOf(token) ?? token);
}

/**
 * The one registered exception id whose name `phrase` is, or undefined when it is none or could be
 * several. The phrase must hold the id's words and no others, but for a leading `GNU`. Without a
 * version it is an id only when no other id has its words, so an unversioned GCC exception is
 * neither GCC-exception-2.0 nor GCC-exception-3.1.
 */
export function registeredExceptionNamedBy(phrase: string): string | undefined {
  const words = exceptionWords(phrase);
  const spellings = [words, words[0] === "gnu" ? words.slice(1) : words].map(wordsKey);
  const matches = REGISTERED_EXCEPTIONS.filter(({ words: idWords, version }) => {
    const unversioned = wordsKey(idWords);

    return (
      (version !== undefined && spellings.includes(wordsKey([...idWords, version]))) ||
      (spellings.includes(unversioned) && IDS_SHARING_WORDS.get(unversioned) === 1)
    );
  });

  return matches.length === 1 ? matches[0]!.id : undefined;
}
