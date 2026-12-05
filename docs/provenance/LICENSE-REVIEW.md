# License and Copyright Review

The private Veyra 0.1.0rc2 candidate is on license hold. The source tree has no binding root
`LICENSE` file. The root wheel explicitly excludes this proposal from its license files.

## Package declarations

| Distribution | Current declaration | In-tree license material |
|---|---|---|
| `veyra-harness` | Pending owner approval | Proposal only |
| `veyra-core` | Pending owner approval | No license file |
| `veyra-runtime` | Pending owner approval | No license file |
| `veritasbench` | Pending owner approval | No license file |
| `veritas-memory-graph` | MIT metadata | `NOTICE.md` with source revision; no MIT text or holder line |
| `veritas-retrieval-policy` | Pending owner approval | No license file |
| `veritas-skillforge` | Pending owner approval | No license file |
| `veritas-toolbridge` | Pending owner approval | No license file |
| `zonghe-model-cache` | Pending owner approval | No license file |

## Source checks and open decisions

- The private archive `Matt9x/zonghe-veritas-archive` remained archived at
  `0fe455290a18a3e913ad2fb5c5838494e47118f5`. The migration record maps the candidate's
  packages to their source heads and documents omitted private payloads. Git authorship and
  source mapping establish provenance. The owner must confirm licensing authority and any
  contributor terms. [Asset migration record](ASSET-MIGRATION-RECORD.md)
- The archived Memory Graph revision `fb544027ce65a123999f6dd1ec037e562912ddf9` declares
  MIT in metadata. No full license text or copyright holder line was found in that source
  tree. The repository-specific notice describes the declared metadata. Confirm the
  correct rights holder before adding the MIT notice and text. [Memory Graph notice](../../packages/memory-graph/NOTICE.md)
- The historical public `Matt9x/veritas-agent` tree at
  `ca6274284c6bd7a4e7f7199deffdc5c1f640bcc5` carries an MIT license. Its Git blob IDs have
  no exact matches in the candidate baseline. Modified derivatives can escape exact-blob
  comparison. Preserve the original MIT notice wherever the owner confirms a derivative
  was migrated. [Historical source tree](https://github.com/Matt9x/veritas-agent/tree/ca6274284c6bd7a4e7f7199deffdc5c1f640bcc5)
- Comparative reports are adapted prose. The sampled upstream revisions and remaining
  historical citation limitations are recorded in the [third-party notices](../../THIRD-PARTY-NOTICES.md).

The release configuration and wheel metadata checks are in the [license proposal](../../LICENSE-PROPOSAL.md).
