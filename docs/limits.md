# Technical limits
- Scanning defaults to 25,000 entries, 1 MiB per file, a 32 MiB budget for secret/duplicate reads, no symlink/reparse traversal and deliberate cache exclusions. Do not scan a concurrently changing or adversarial filesystem. A partial or empty report does not imply safety.
- Release reporting formats authored JSON. Test status in that JSON is not independently verified. Keep any real logs or reports private unless reviewed.
- Scan findings are heuristics. Review locally with official Android lint and bundletool and an independent secret/history scanner before release. Gradle expressions, flavor merges, embedded assets, nested archives and many engine references cannot be resolved reliably here. Privacy reports use sorted file identifiers, not secret-bearing paths.
- No online certificate validation, Play policies fetched by the CLI, live billing/ads checks, Git history scanning in the CLI, or execution of projects.
