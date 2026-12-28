import { describe, expect, test } from "bun:test";

import { distributionSources } from "./distributionSource";

/** The rendered pointer of one purl: "label address", or undefined when it has none. */
function sourceOf(purl: string): string | undefined {
  const [source] = distributionSources([purl]).sources;

  return source === undefined ? undefined : `${source.label} ${source.address}`;
}

const APORTS = "https://gitlab.alpinelinux.org/alpine/aports";

describe("distributionSources", () => {
  test.each([
    [
      "pkg:deb/debian/bash@5.2?arch=amd64&distro=debian-13",
      "Debian 13 https://snapshot.debian.org/",
    ],
    ["pkg:deb/debian/bash@5.2?distro=debian%2D13#usr", "Debian 13 https://snapshot.debian.org/"],
    ["pkg:deb/debian/bash@5.2?distro=debian", "Debian https://snapshot.debian.org/"],
    ["pkg:deb/ubuntu/bash@5.2?distro=ubuntu", "Ubuntu https://launchpad.net/ubuntu"],
    ["pkg:deb/ubuntu/bash@5.2?distro=ubuntu-24.04", "Ubuntu 24.04 https://launchpad.net/ubuntu"],
    [
      "pkg:apk/alpine/busybox@1.37?distro=alpine-3.22.8&upstream=busybox",
      `Alpine 3.22 ${APORTS}/-/tree/3.22-stable`,
    ],
    ["pkg:apk/alpine/busybox@1.37?distro=alpine-3.22", `Alpine 3.22 ${APORTS}/-/tree/3.22-stable`],
    ["pkg:apk/alpine/busybox@1.37?distro=alpine-3.23.0_alpha20250612", `Alpine edge ${APORTS}`],
    ["pkg:apk/alpine/busybox@1.37?distro=alpine-edge", `Alpine edge ${APORTS}`],
  ])("%s points at its distribution", (purl, expected) => {
    expect(sourceOf(purl)).toBe(expected);
  });

  test.each([
    ["an RPM-based distribution", "pkg:rpm/fedora/bash@5.2?distro=fedora-41"],
    ["a distribution outside the table", "pkg:deb/raspbian/bash@5.2?distro=raspbian-12"],
    ["no qualifiers", "pkg:deb/debian/bash@5.2"],
    ["no distro qualifier", "pkg:apk/alpine/busybox@1.37?arch=x86_64"],
    ["a distro that contradicts the namespace", "pkg:deb/debian/bash@5.2?distro=ubuntu-24.04"],
    ["a Debian release that is not a number", "pkg:deb/debian/bash@5.2?distro=debian-sid"],
    ["Alpine without a release", "pkg:apk/alpine/busybox@1?distro=alpine"],
    ["an Alpine release without a minor version", "pkg:apk/alpine/busybox@1?distro=alpine-3"],
    ["no namespace", "pkg:deb/bash@5.2?distro=debian-13"],
    ["an inherited object key as namespace", "pkg:deb/constructor/x@1?distro=constructor-1"],
  ])("%s has no address", (_case, purl) => {
    expect(sourceOf(purl)).toBeUndefined();
  });

  test.each([
    "alpine-3.22/../../evil",
    "alpine-3.22%2F..%2Fevil",
    "alpine-3.22-stable",
    "alpine-3.22\n3.22",
    "alpine-3.22)[x](https://example.invalid",
    "alpine-%ZZ",
    "alpine-",
  ])("the crafted release %j has no address", (distro) => {
    expect(sourceOf(`pkg:apk/alpine/busybox@1?distro=${distro}`)).toBeUndefined();
  });

  test("one entry per distribution, sorted, whatever the package order", () => {
    const purls = [
      "pkg:deb/ubuntu/bash@5.2?distro=ubuntu-24.04",
      "pkg:deb/debian/zlib@1?distro=debian-13",
      "pkg:rpm/fedora/bash@5.2?distro=fedora-41",
      "pkg:deb/debian/bash@5.2?distro=debian-13",
    ];
    const labels = ["Debian 13", "Ubuntu 24.04"];

    for (const ordered of [purls, [...purls].reverse()]) {
      const { sources, withoutAddress } = distributionSources(ordered);

      expect(sources.map(({ label }) => label)).toEqual(labels);
      expect(withoutAddress).toBe(1);
    }
  });
});
