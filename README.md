# CVE Watch

CVE Watch is a local vulnerability research dashboard. It indexes public NVD data in SQLite, combines it with source-attributed vulnerability records, and offers optional local Ollama analysis. It is intended for defensive research and education.

## Quick start

Requirements are Ubuntu 24.04 or another Linux system with Python 3.12+, SQLite compiled with FTS5, and network access for the public vulnerability feeds. No Python packages are required for the core application.

```sh
git clone https://github.com/<your-user>/cve-watch.git
cd cve-watch
python3 dev.py
```

Open `http://127.0.0.1:8765`. The first launch builds the local vulnerability index and can take time. The database and saved notes stay in the ignored `data/` directory. To stop the server, press Ctrl+C. `python3 cve_watch.py --no-browser` starts the server without opening a browser.

### Optional local AI

Install Ollama separately, start its local service, and pull a model such as `qwen2.5-coder:7b`. CVE Watch discovers models with `ollama list` and uses only `127.0.0.1:11434`. AI analysis is optional and generated only on request.

### Checks

```sh
python3 -m unittest -q
node test_dashboard.js
```

Node.js is needed only for the dashboard interaction test. The viewport test simulates geometry and interaction; it is not a pixel rendering test.

## Public data, safety, and privacy

CVE Watch retrieves public vulnerability metadata from NVD, CVE.org, CISA, FIRST, and selected vendor and package sources. The application binds to localhost. It has no user authentication, so other users on the same computer who can reach the port may see the dashboard and local notes. Do not expose the server to a network. SQLite records, saved research notes, generated AI analysis, and caches are local user data and are excluded from this repository.

External advisory descriptions and model output are treated as untrusted text. The application does not execute linked PoC code or model generated code. PoC catalog links and search results are leads, not confirmation that an exploit works. Review third party material and its license at its source.

AI requests use local Ollama. Private notebook notes and credentials are not sent to the model. Public vulnerability context is sent to the local Ollama service on the same machine. Verify generated analysis against vendor advisories before using it for decisions.

## License and attribution

The CVE Watch application code in this repository is licensed under the MIT License. Vulnerability data and linked third party material remain under the terms of their respective providers. This repository does not include PoC Index source code or datasets. See `REPOSITORY_REVIEW.md` for the prior review and attribution notes. NVD and other data source names are used for identification; CVE Watch is not endorsed by those providers.

Run from this folder on Ubuntu with Python 3.12 and its standard library.

```sh
python3 dev.py
```

Open [CVE Watch](http://127.0.0.1:8765). The development launcher checks the web and storage modules every two seconds and restarts the process after valid Python edits. Refresh the browser after a restart. Background synchronization resumes from the last committed page after a restart. For normal use run `python3 cve_watch.py` or add `--no-browser`. Stop with Ctrl+C. Run one launcher at a time. The application requires permission to create a loopback socket and binds only to 127.0.0.1.

## Review workflow

- Enter a CVE ID, a vendor, a product or an alias. Add personal aliases to ~/.cve-watch-aliases.txt, one per line, e.g. `Log4j issue=CVE-2021-44228`.
- Choose **Browse all CVEs and filters** or enter a search. Results use local SQLite FTS5 across CVE IDs, descriptions and affected platforms. Terms are prefix-matched and combined with AND. Windows and Palo Alto have aliases. Description matches can mention unrelated systems.
- Filter affected vendor and product using prefixes on the same CPE pair or the KEV-only platform. Spaces and punctuation are ignored in these fields. Some recent records lack CPE metadata. Year uses publication date. Patch means NVD supplies a Patch-tagged reference without a Broken Link tag. No means no such tag was indexed on an NVD record. Unassessed summaries are excluded from both patch choices. KEV membership uses the most recent successful catalog. If it has never loaded, both KEV choices return zero.
- SQL sorts the complete indexed result set before selecting each 25-row page. Undated results sort last by date, and unscored results sort last by severity. KEV addition dates are never substituted for NVD publication dates. Refresh results to see new records. Pages may shift while ingestion continues.
- Open a record for CVSS, EPSS, CISA status, remediation and evidence. Save it with an optional plain-text note. Use Saved to review entries. Removing a saved record deletes its note.
- Local binding limits inbound access. Search terms stay on this machine. Report IDs go to the listed public data providers. External links open third-party sites. Notes stay in the local database unless shared, including via an MCP client. Other local users with browser access to this port can view notes. There is no login or database encryption.

## Data freshness and storage

The server checks the CISA KEV catalog at startup and every five minutes, fetching when 30 minutes old. It tries the CISA GitHub mirror on failure and keeps the last valid copy. The open dashboard polls the local feed every 30 minutes. Check its UTC timestamp. Individual reports refresh on access after 30 minutes.

### Persistent index

The first launch imports legacy summaries, local NVD report data and KEV-only records. Full NVD search documents replace provisional rows by CVE ID. The index retains publication date, modification date, English description, vulnerable platforms, CVSS score and patch indicator separately from temporary API responses. Rejected IDs are withdrawn. The status panel refreshes every 15 seconds and shows source counts, logical database size, most recent completed window, current progress and provider status. A completed window does not imply full historical coverage.

The single background NVD worker starts with the most recent 48 hours, then works backwards in 7-, 30- and 119-day windows to 1988. Pages within each window follow NVD's API order. On completion, last-modified windows resume from the initial start time to include updates made during the backfill. The normal incremental interval is two hours. Shared request pacing spaces NVD requests by at least 6.2 seconds in the server process. The worker backs off on errors and honors numeric Retry-After on throttling. A process lock prevents overlapping synchronizers. Each page commits together with its cursor, so an interrupted page can be retried safely.

SQLite with FTS5 uses WAL mode under data/watch.sqlite3. Set CVE_WATCH_DB to an absolute path for an alternate database. The 400-response cache limit excludes the KEV catalog and persistent search records. Saved items do not expire. Use SQLite's backup API for live backups, or stop both dashboard and MCP processes before copying the entire data directory. Keep backups private.

The original Downloads scripts are preserved under backup/. Verify them with
`(cd backup && sha256sum -c SHA256SUMS)`. To launch the prior version after stopping the current one use `python3 backup/cve_watch_v3.py`.

## Optional Codex CLI integration

Run in the project directory to register a local stdio server with your user configuration.

```sh
codex mcp add cve-watch -- python3 "$PWD/watch_mcp.py"
codex mcp get cve-watch
```

Start a new Codex session. The tools are read-only. `cached_search` takes a local full-text query and optional page (starting at 1). `saved_cves` returns up to 50 entries including notes with optional offset. Tool results can enter model context. Treat imported descriptions as untrusted data. No HTTP listener or upstream requests are needed for MCP. To unregister run `codex mcp remove cve-watch`.

## Verification

Run `python3 -m unittest -v` here. Run `python3 benchmark.py` for a local SQLite and FTS integrity check, coverage breakdown and 100 warmed first-page searches per term on a private temporary database copy. Ensure enough temporary space for the database. Tests use temporary databases, simulated feeds, in-memory HTTP requests and a subprocess for MCP. The failure tests intentionally log simulated errors. For a live check, launch the app, verify the catalog timestamp, search a product twice, then save a note and confirm it survives a restart.

## Report navigation

Use the section links below a CVE ID to jump to the overview, remediation, package fixes, PoC references, notes or library. Version ranges summarize CVE.org data. Verify applicability against vendor guidance. The PoC section shows exploit-tag counts by source and links to official records. It does not verify exploit code or provide direct code links. Missing reference data is distinguished from a source returning no exploit tags.

## Optional local Metasploit references

Place an existing metadata snapshot at `data/modules_metadata_base.json` beside the default database, or set `CVE_WATCH_METADATA` to its absolute path before starting the dashboard. The server checks for file changes at startup and about every five minutes. It does not download updates. Replace the file with a newer snapshot when available.

The importer accepts a UTF-8 JSON object up to 64 MiB whose values are objects with optional arrays of reference strings, for example `{"example":{"references":["CVE-2020-1234"]}}`. It indexes only distinct CVE IDs. Module names, URLs and code are excluded. A missing, unreadable, malformed or empty replacement leaves the last successful snapshot in use. The dashboard flags files modified more than 30 days ago. The modification time is a freshness hint, not a verified publication date.

See the dashboard for import status and each report's PoC references section for citation status. A citation cannot establish exploit availability, effectiveness or applicability. Use the NVD and CVE.org links for official record details.

## Report loading and CVSS

NVD search rows show a numeric CVSS badge and a severity label. The dashboard uses the same display bands for all versions (critical 9+, high 7+, medium 4+, low above zero, none at zero). Unscored means no score was returned. These are display bands, particularly for older CVSS versions.

Reports can show the latest local NVD search snapshot while providers respond. A search description may be truncated. Check the updating indicator and any stale-data warning before relying on the results. JavaScript refreshes only the report, leaving the notes editor intact. Without JavaScript, reload to see completed responses. Concurrent tabs share provider requests and a short-lived in-memory result. Upstream rate limits still apply.

## Navigation and contextual help

Use Dashboard to return home, Library to filter research resources, and Saved to manage saved records. The sidebar button switches between full labels and an icon rail. Browser local storage keeps separate desktop and mobile preferences. At 720 px and below, expanded navigation overlays the content. Tap outside or press Escape to close it.

Search results keep sorting visible above the collapsible filters. A filter count indicates active constraints. In reports, the research library retains CVE-specific links. Hover over, focus, or tap a circular question mark for help. Click outside or press Escape to dismiss it. Add glossary entries in `ui.HELP` and place a `help_button(term)` beside the relevant label, outside links and labels.

The page shell is in ui.py. Styles and interactions live in dashboard.css and dashboard.js. The server inlines these local assets. The development launcher watches all three. Run `node test_dashboard.js` for simulated viewport and event checks in addition to the Python suite. The Node checks exercise logic with simulated geometry and do not render pixels.

## PoC references on CVE reports

When NVD or CVE.org tags a reference as an exploit, the report lists the external HTTPS link and the tagging source. Duplicate links appear once. The dashboard never downloads, previews, embeds, or runs the linked content. Links open in a separate browser tab. Treat the tag as a lead for research, since it does not verify the code or its relevance to your environment. Invalid URLs and local network addresses are omitted. The existing Metasploit import remains a CVE citation indicator without module content.

## Technical Analysis

Each CVE detail page displays Technical Analysis near the top of the report. It uses two columns when verified patch material is available and expands the analysis when no source diff exists. It shows verified vendor changes when available, source attribution, the local AI analysis controls, and links to private notes. The follow-up chat within the panel can be expanded separately. Source code appears only when a short defensive excerpt has been verified, with line numbers and a fullscreen control. External descriptions and model responses are escaped as text.

Use AI Settings to choose an installed local Ollama model. Generate AI Analysis appears on each CVE page. The request goes only to `127.0.0.1:11434` and includes selected public CVE records. It sends no private research notes, linked code, or credentials. Verify model output against vendor guidance.

## Exploit mechanism summaries

The PoC reference section includes a vetted, read-only mechanism summary and defensive checks for CVE-2017-0144. It links to the official NVD record and Microsoft's MS17-010 guidance. The section does not embed exploit code or instructions. Other CVEs retain their source-tagged reference links and technical analysis panel.

## Research workspace

Opening a CVE retains the current sidebar, search, report and notes. The workspace includes source-attributed record details, affected products, defensive technical analysis, patch references, PoC evidence labels, detection considerations, remediation, and a private notebook. Missing CVSS vectors, affected versions, patch tags and verified detection rules are shown as unavailable. Source code is shown only when attributed to a verified defensive patch. The back link remembers the most recent search within the same browser tab.

Saved notebooks accept Markdown text, tags, progress and remediation status. The notes are displayed in a plain-text editor. Exports at `/export` create local Markdown or basic multipage PDF files containing the CVE summary, source links and saved notes. The PDF uses a standard built-in font, so non-ASCII characters are transliterated to question marks in that export. Markdown preserves Unicode. Neither export runs imported content. See [REPOSITORY_REVIEW.md](REPOSITORY_REVIEW.md) for the PoC Index architecture and licensing review.

## Technical Analysis evidence policy

Technical Analysis uses verified vendor advisory summaries for CVE-2014-0160 (OpenSSL), CVE-2021-44228 (Apache Log4j), and CVE-2017-0144 (Microsoft SMBv1). It shows a short defensive bounds check excerpt from an OpenSSL patch with a link to the complete vendor commit. Other vendor changes are described at the behavior level with advisory links. For other CVEs, the panel uses CVE.org/NVD descriptions, affected product metadata, CWE values and source-tagged advisory links. It does not show code or assert a programming language or root cause without evidence. NVD-tagged links are labeled as such, not independently verified vendor fixes.

The optional AI provider is **local Ollama**. The current endpoint is `http://127.0.0.1:11434/api/chat`; the model is selected on the AI Settings page and saved in SQLite. `CVE_WATCH_MODEL` is an optional startup preference. Run `python3 diagnose_ai.py` to check the local service without exposing credentials. AI output is labeled and should be checked against vendor sources.


## Local Ollama integration

CVE Watch uses the supplied `ollama_cve.py` connector, adapted for streaming chat and local model discovery. AI Settings in the sidebar runs `ollama list`, confirms installed tags with the local API, and prefers `qwen2.5-coder:7b` when present. It never selects a cloud model. The app uses `127.0.0.1:11434` only and needs no OpenAI key.

Choose a model and a keep-alive duration in AI Settings. Set `0` to unload after each response, or choose 1–10 minutes for faster follow-up questions. Analysis and chat run only after a click or submitted question. Responses stream into the page. Completed analysis is cached by CVE, model, and a hash of the public source records. Regenerate bypasses that cache. The cache is discarded automatically when relevant records change. Clearing AI cache leaves notes and conversations intact. Each CVE keeps a separate, bounded conversation history, which can be cleared from its page.

The model receives the CVE ID and selected public NVD, CVE.org, CISA, vendor and package records. Private notes, credentials, and linked code are excluded. Model output is escaped before safe Markdown formatting and is never executed. Review generated claims against source records.

If AI Settings reports an unavailable endpoint, verify that Ollama is running on the Ubuntu host. This development session may be unable to open loopback sockets even when the host terminal can. In that case, start CVE Watch with `python3 dev.py` from the host terminal. No network permissions or external provider are required by the application.

## CVE context in AI chat

Each analysis and follow-up prompt repeats the selected CVE ID and a compact, source-labeled summary from the persistent NVD index, cached NVD/CVE.org records, CISA KEV, and available vendor data. The summary prioritizes descriptions, affected versions, CVSS/CWE, and patch references. Recent conversation turns follow that context. Private notebook content is excluded. If a directly opened CVE has no local facts yet, CVE Watch waits briefly for its already-running NVD/CVE.org lookups and reports that data is unavailable if neither source responds. It does not ask Ollama to guess about an empty record.

## PoC and detection research links

Each CVE report surfaces NVD and CVE.org exploit-tagged HTTPS references and links to that CVE's page on PoC Index. The detection panel offers a CVE-specific SigmaHQ search and Suricata rule documentation. These are research starting points. CVE Watch does not download or execute linked code, and a search result is not a validated detection rule. Review public research for observable behavior, then confirm candidate indicators in your own logs and network telemetry before using them operationally.

## Additional PoC source searches

The PoC Intelligence section links to CVE-specific searches on PoC Index, Exploit Database, the Metasploit Framework repository, Nuclei templates, Vulhub, and GitHub code search. Links open external sites in new tabs. CVE Watch does not fetch, store or execute their code. Search results and repository presence are research leads, not proof that a PoC works or that exploitation occurred.

## Evidence extraction and report layout

`evidence.py` extracts explicit product, language, version, root-cause, precondition, impact, and remediation statements from available descriptions. Structured CVE.org, NVD CPE, GitHub advisory, and OSV records have higher display priority than description-derived facts. Each fact retains its source. Conflicting values remain visible. An exclusive affected-version upper bound is **not** treated as a confirmed fixed release. Vendor-tagged links are references for review, not proof that the linked advisory was fetched or that a patch is applicable.

The report has Overview, Affected Products, Technical Analysis, PoC Intelligence, Remediation, Detection, References, and Notebook navigation. The current section is highlighted while scrolling. Longer PoC and Detection sections can be collapsed independently. A fixed version explicitly stated in a description appears in the remediation card with a description-derived label. The card also includes package and dependency checks and deployed-version verification. CVSS scores use severity colors and show the severity label. Technical Analysis expands to full width when there is no vendor source diff to compare.

The References section distinguishes returned records, empty responses, failed and rate-limited lookups, the local NVD index, and external search shortcuts. Missing data is not evidence that no fix or PoC exists. The AI panel shows the selected model, connection state, streamed response progress, and elapsed generation time. Completed responses remain in the existing SQLite cache. The source-labeled extracted facts are included in the local AI context, along with the selected CVE ID. Browser script tests simulate eight viewport sizes; they do not replace a pixel-level browser review.
