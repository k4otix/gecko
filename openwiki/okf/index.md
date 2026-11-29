# Files

- [OKF Bundles and the Parser](bundle-format-and-parser.md) - How GECKO reads an OKF bundle by the v0.3 consumer rules — which Markdown files are concepts, the frontmatter keys it types or refuses, the shared path resolver, links and sources-to-citation resolution, footnote checks, root index metadata, warnings, and the salted change hash.
- [Bundle Sync into TypeDB](graph-sync.md) - How sync_bundle writes a parsed OKF bundle into TypeDB in one guarded, parameterized write transaction — content-hash planning, in-place updates, collision and retype refusals, garbage collection with release and retirement, extension writes in the same transaction, and the belief-tier fingerprint that refuses any belief change.
