# Security and evidence handling

TraceGuard operates on saved data and runs two bundled teaching executables for its controlled study. It does not attach to an existing application, execute imported binaries, or install a driver or service. The study is a local experiment and offers no isolation for running untrusted software. Only use builds and manifests you trust.

Windows supplies Authenticode status and may consult its configured certificate services. Signature status is evidence about the signed file. It is not a classification of intent. Sysmon signature fields come from the supplied log. The analysis does not query binaries named by a log.

Treat a baseline as a reviewed input. Include only known-good runs of the same host and application release. Missing hash information may leave a comparison unresolved. An unfamiliar path or hash is a reason for review. Legitimate updates, plugins and differing installations commonly cause discrepancies.

SQLite and exported reports can include process names, machine identifiers, paths, hashes and notes. Local files are not encrypted by TraceGuard. Keep raw logs, dumps, workspaces, exports and GUI captures private unless independently reviewed for disclosure. The reduced research CSV contains only the benign study fields enumerated in scripts/research.py.

For a suspected defect, record the affected version, platform, input type, observed behavior and expected behavior. Share a small synthetic reproducer privately with the maintainer. Avoid public issue attachments containing real crash dumps, customer binaries, private logs, credentials or sensitive paths. A public reporting channel has not been configured for this local project.

## Studio 3

Use trusted dumps, symbol files and SDK expressions. Windows SDK CDB runs in a separate process as the current user. Public symbol lookup is opt-in. The local cache, dump fixtures, screenshots, telemetry, source paths and project files may contain private information. The worker limits syntax, inputs and runtime and has no separate Windows identity. Review installed plugin code. Only the bundled expression example is shipped. The offline importers do not install sensors or attach to games.

## Studio workspaces

Sysmon fields can include command lines, usernames and identifiers. Screenshots are saved in work, even if the draft is discarded. Attachments are copied into project storage on save. Archives include report contents, revision history and attachments. A checksum detects accidental changes but does not authenticate the author. Import only trusted projects. The attachment limit is 8 MiB each and project export is bounded to 100 MiB of records and objects. Check standalone Markdown before rendering it with an external viewer.

The optional Coreutils reproduction script downloads fixed package inputs and launches only the listed utilities. The desktop application reads the reduced series locally. Keep dependencies, the WebView profile and the installation folder under the user's control. Use an isolated environment for material you do not trust.
