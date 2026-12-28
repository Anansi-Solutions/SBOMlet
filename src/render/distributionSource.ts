/**
 * Where a Linux distribution publishes the source of its packages, from a closed table.
 *
 * A purl comes from a scanned image, so it only selects a table row; the one part of it that
 * reaches an address is a release number that matched a digits-only pattern.
 */
import {
  compareCodeUnits,
  purlEcosystem,
  purlNamespace,
  purlQualifier,
} from "../model/dependencies";

/** A distribution release and the address where its package source is published. */
export interface DistributionSource {
  /** The distribution with its release when known, e.g. "Debian 13". */
  readonly label: string;
  readonly address: string;
}

/** The published source of a set of packages. */
export interface PackageSources {
  /** The distinct distributions with a known address, sorted by label. */
  readonly sources: ReadonlyArray<DistributionSource>;
  /** How many of the packages have no known address. */
  readonly withoutAddress: number;
}

const NUMERIC_RELEASE = /^\d{1,4}(?:\.\d{1,4}){0,2}$/;

/** A distribution that publishes every release at one address. */
function singleArchive(name: string, address: string) {
  return (release: string | undefined): DistributionSource | undefined => {
    if (release === undefined) {
      return { label: name, address };
    }

    return NUMERIC_RELEASE.test(release) ? { label: `${name} ${release}`, address } : undefined;
  };
}

const ALPINE_APORTS = "https://gitlab.alpinelinux.org/alpine/aports";

/** Alpine keeps one branch per minor release; its rolling edge release has none. */
function alpineSource(release: string | undefined): DistributionSource | undefined {
  if (release === undefined) {
    return undefined;
  }

  if (release === "edge" || /^\d{1,4}\.\d{1,4}\.\d{1,4}_alpha\d{1,8}$/.test(release)) {
    return { label: "Alpine edge", address: ALPINE_APORTS };
  }

  const [major, minor] = NUMERIC_RELEASE.test(release) ? release.split(".") : [];

  return major === undefined || minor === undefined
    ? undefined
    : {
        label: `Alpine ${major}.${minor}`,
        address: `${ALPINE_APORTS}/-/tree/${major}.${minor}-stable`,
      };
}

/** Keyed on the purl type and namespace, joined by a slash. */
const SOURCES: ReadonlyMap<string, (release?: string) => DistributionSource | undefined> = new Map([
  ["deb/debian", singleArchive("Debian", "https://snapshot.debian.org/")],
  ["deb/ubuntu", singleArchive("Ubuntu", "https://launchpad.net/ubuntu")],
  ["apk/alpine", alpineSource],
]);

/** Undefined when the table has no row, or the `distro` qualifier is absent or malformed. */
function distributionSource(purl: string): DistributionSource | undefined {
  const namespace = purlNamespace(purl);
  const distro = purlQualifier(purl, "distro");

  if (namespace === undefined || distro === undefined) {
    return undefined;
  }

  const sourceFor = SOURCES.get(`${purlEcosystem(purl)}/${namespace}`);

  if (distro === namespace) {
    return sourceFor?.();
  }

  return distro.startsWith(`${namespace}-`)
    ? sourceFor?.(distro.slice(namespace.length + 1))
    : undefined;
}

/** Where the distributions of these packages publish their source. */
export function distributionSources(purls: ReadonlyArray<string>): PackageSources {
  const byLabel = new Map<string, DistributionSource>();
  let withoutAddress = 0;

  for (const purl of purls) {
    const source = distributionSource(purl);

    if (source === undefined) {
      withoutAddress += 1;
    } else {
      byLabel.set(source.label, source);
    }
  }

  const sources = [...byLabel.values()].sort((a, b) => compareCodeUnits(a.label, b.label));

  return { sources, withoutAddress };
}
