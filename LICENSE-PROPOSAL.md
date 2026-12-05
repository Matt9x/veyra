# License Proposal

The private Veyra 0.1.0rc2 candidate remains on license hold. The root omits an operative
license and its wheel omits a license declaration. This proposal records a configuration for
the owner to approve before public distribution.

1. Confirm rights to license the Veyra-owned and migrated code by source revision, including
   any contributor terms. Confirm the holder and intended scope for Memory Graph and any
   identified MIT-derived material. Record the approved scope with the source mapping.
2. For the approved Apache-2.0 scope, add the official license text and identify the covered
   code and any exclusions. Preserve original notices and include any applicable upstream
   NOTICE attribution. Retain the MIT terms and approved copyright information for Memory
   Graph and any other code whose origin requires them.
3. Set the root and scoped package SPDX expressions and `project.license-files` for files
   distributed with each package, using a PEP 639-capable backend. Packages with mixed terms
   need expressions and notice files that reflect their actual contents. Preserve the
   existing Memory Graph MIT declaration until that package's approval and notice update.
4. Rebuild every wheel and source distribution. Compare its `License-Expression`,
   `License-File` and included notice contents to the approved source mapping. Update the
   private-preview wording and rerun the license, publication hygiene and cross-platform
   gates before making the repository public.

See the [source and wheel review](docs/provenance/LICENSE-REVIEW.md), [third-party and historical
attributions](THIRD-PARTY-NOTICES.md), and [PyPA license metadata specification](https://packaging.python.org/en/latest/specifications/core-metadata/#license-expression).
