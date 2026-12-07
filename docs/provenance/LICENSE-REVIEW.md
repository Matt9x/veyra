# License and Copyright Review

Matt9x approved the first public release on 2026-12-06. The approval covers
Veyra-owned material and the corresponding versions in the repository's reachable
Git history, including migrated packages, CLI, experiments, examples, tests and
research documentation. It covers AI-assisted material within the maintainer's rights.
Code, documentation, original synthetic fixtures, preregistrations and included synthetic
results are within that grant. The source archive and withheld research records remain
outside the release. [Asset migration record](ASSET-MIGRATION-RECORD.md)

The earlier release hold is documented in the [historical license decision](HISTORICAL-LICENSE-DECISION.md).

## Distribution terms

| Distribution | SPDX expression | License material |
|---|---|---|
| `veyra-harness` | `Apache-2.0` | [License](../../LICENSE) and [notice](../../NOTICE) |
| `veyra-core` | `Apache-2.0 AND MIT` | [Apache text](../../packages/core/LICENSE), [original MIT text](../../packages/core/LICENSE.veritas-mit), and [notice](../../packages/core/NOTICE) |
| `veyra-memory-graph` | `MIT` | [MIT text](../../packages/memory-graph/LICENSE) and [source notice](../../packages/memory-graph/NOTICE.md) |
| `veyra-runtime`, `veyra-bench`, `veyra-retrieval-policy`, `veyra-skillforge`, `veyra-toolbridge`, `veyra-model-cache` | `Apache-2.0` | License and notice in each package directory |

VeyraBench's original `c6ee4ff279440bc1249a00886c60179e04e21aea` metadata
said `Proprietary`. Matt9x expressly relicensed the migrated code, documentation,
tests, fixtures and corresponding Veyra history under Apache-2.0. The Memory Graph
source at `fb544027ce65a123999f6dd1ec037e562912ddf9` carried MIT metadata. The
maintainer supplied the MIT grant and the copyright attribution `Copyright (c) 2026 Matt9x`
for the migrated material and its corresponding Veyra history.

The historical public Veritas snapshot was extracted from the author's original source.
Local source comparison found surviving historical portions in Core. The original
MIT license and `Copyright (c) 2026 Veritas contributors` attribution are preserved for
those portions. [Historical provenance](https://github.com/Matt9x/veritas-agent/blob/ca6274284c6bd7a4e7f7199deffdc5c1f640bcc5/PROVENANCE.md)

Comparative research references and externally installed dependencies retain their own terms.
[Third-party notices](../../THIRD-PARTY-NOTICES.md)
