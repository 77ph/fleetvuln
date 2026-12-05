# Importing CycloneDX SBOMs

fleetvuln accepts a [CycloneDX](https://cyclonedx.org) JSON SBOM anywhere it accepts an inventory. You
can produce the SBOM with Syft, Trivy, Docker or your build pipeline. fleetvuln scans nothing itself: it
reads the SBOM and adds correlation, triage and the briefing.

```sh
syft registry.example.internal/shop/api:1.4 -o cyclonedx-json > api.cdx.json   # or: trivy image --format cyclonedx
fleetvuln collect --file api.cdx.json --host-id shop-api                       # admin/agent, CLI
curl -H "Authorization: Bearer $TOKEN" --data-binary @api.cdx.json \
     https://fleetvuln.example.internal/api/v1/inventory                       # inventory token bound to the host
```

## What is read

| SBOM content | fleetvuln |
|---|---|
| `operating-system` component (or the purl `distro=` qualifier) | the host's OS, which selects the distro advisories |
| `pkg:deb`, `pkg:rpm`, `pkg:apk` | distro packages. The source package comes from Trivy's `SrcName`/`SrcVersion` properties or the purl `upstream=` qualifier. The rpm epoch comes from `epoch=`. |
| `pkg:pypi`, `npm`, `golang`, `maven`, `cargo`, `gem`, `nuget`, `composer`, `hex`, `pub` | language dependencies, matched against the OSV ecosystems PyPI, npm, Go, Maven, crates.io, RubyGems, NuGet, Packagist, Hex and Pub. OSV syncs these ecosystems automatically once the inventory has them. |
| other components with a CPE | `source-build`, identified as `vendor:product` |
| other components without a CPE | `source-build` without an identity, listed under coverage gaps |
| `file` and data components | ignored |
| subject of type `container` | the host becomes an image: no running kernel; `kind=image` for a new host imported by admin/agent |

## How SBOMs coexist with other inventory

- **Through the CLI or an agent token:** each SBOM subject has its own origin (`sbom:<subject name>`).
  Importing the same SBOM again replaces its earlier components. The collector's components and other
  SBOMs on the same host are kept.
- **Through an `inventory` token** (push): an SBOM replaces only the components of earlier SBOMs, never
  the collector's. The token cannot choose an origin, a kind or labels.

## Limits

- An SBOM is untrusted input, validated like collector output:
  - at most 200,000 components;
  - nesting capped;
  - control characters stripped;
  - field length capped.
- An SBOM without an operating system still gives language and CPE findings, but distro packages
  cannot be matched to distro advisories. A warning says so.
- SPDX is not read yet.
