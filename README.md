# Cyber Hub

Self-hosted cybersecurity news, vulnerability intelligence, and research. 
Start with the operations overview, then follow stories into local article analysis and CVE reports. The application runs in a dark theme and stores data locally. See [publisher coverage](docs/NEWS_SOURCE_VALIDATION.md).

## Quick start

Use Python 3.12 or newer with SQLite FTS5. The core dashboard uses the Python standard library. Internet access is needed to download news and vulnerability records.

```sh
git clone https://github.com/tmjackson97/Cyber-Hub.git
cd Cyber-Hub
```

Choose the command for your shell. Run it in the project directory.

| Platform | Start the dashboard | Development launcher | Verification status |
| --- | --- | --- | --- |
| Ubuntu 24.04 | `python3 cve_watch.py --no-browser` | `python3 dev.py` | Tested on Ubuntu. The latest lock revision passed native process tests. This revision’s HTTP startup check was restricted by the sandbox. |
| macOS (Terminal) | `python3 cve_watch.py --no-browser` | `python3 dev.py` | Expected to work. Lock selection tested with a macOS mock. Native startup unverified. |
| Windows (PowerShell) | `py -3 cve_watch.py --no-browser` | `py -3 dev.py` | Expected to work. Windows byte-range locking tested with a mock. Native startup unverified. |

Open `http://127.0.0.1:8765` on the same computer. Stop the launcher with Ctrl+C. The first launch creates the SQLite database under `data/` and begins populating it in the background.

### Startup troubleshooting

- **Windows:** Check `py -3 --version`. If the Python launcher is missing, use `python --version` and substitute `python` when it identifies Python 3.12+. Keep the project and database in a writable local directory.
- **macOS:** Check `python3 --version` in the terminal used to launch the app. If it selects an older system interpreter, use the path to your Python 3.12+ installation.
- **Ubuntu:** Check `python3 --version` and use the same interpreter to verify FTS5. For any platform, run `python3 -c "import sqlite3; sqlite3.connect(':memory:').execute('CREATE VIRTUAL TABLE probe USING fts5(body)')"` (use `py -3` on Windows). Success exits silently. If the module is missing, select a Python distribution with FTS5 enabled.
- **Port already in use:** Check for a running Cyber Hub instance before launching another. Only one dashboard can listen on the local port.
- **Synchronization after an interruption:** The operating system releases the synchronization lock when its owner exits. The empty `.sync.lock` file can remain and should be left in place. Restarting resumes from the saved database cursor.

### Optional local AI

Install Ollama separately, start its local service, and pull a model such as `qwen2.5-coder:7b`. Cyber Hub discovers models with `ollama list` and uses only `127.0.0.1:11434`. AI analysis is optional and generated only on request.

### Checks

```sh
python3 -m unittest -q
node tests/test_dashboard.js
```

Node.js is needed only for the dashboard interaction test. The viewport test simulates geometry and interaction; it is not a pixel rendering test.

## Public data, safety, and privacy

Cyber Hub retrieves public vulnerability metadata from NVD, CVE.org, CISA, FIRST, and selected vendor and package sources. The application binds to localhost. It has no user authentication, so other users on the same computer who can reach the port may see the dashboard and local notes. Do not expose the server to a network. SQLite records, saved research notes, generated AI analysis, and caches are local user data and are excluded from this repository.

External advisory descriptions and model output are treated as untrusted text. The application does not execute linked PoC code or model generated code. PoC catalog links and search results are leads, not confirmation that an exploit works. Review third party material and its license at its source.

AI requests use local Ollama. Private notebook notes and credentials are not sent to the model. Public vulnerability context is sent to the local Ollama service on the same machine. Verify generated analysis against vendor advisories before using it for decisions.

## License and attribution

The Cyber Hub application code in this repository is licensed under the MIT License. Vulnerability data and linked third party material remain under the terms of their respective providers. This repository does not include PoC Index source code or datasets. See `docs/REPOSITORY_REVIEW.md` for the prior review and attribution notes. NVD and other data source names are used for identification; NVD does not endorse or certify Cyber Hub.

Navigation icons are bundled locally from [Lucide](https://github.com/lucide-icons/lucide). Keep the [Lucide and Feather notices](lucide/LICENSE) with redistributed assets.

For development, run `python3 dev.py`. The launcher restarts after valid edits. Refresh the browser to see changes. Run only one launcher at a time.

## News and source management

Home uses a 12-column operations grid and four linked summaries. News Activity shows stories from the past 24 hours. Vulnerability Risk shows critical CVEs published in 24 hours and new KEVs across seven UTC calendar dates. Those counts can overlap. Watchlist Activity counts each matching story and CVE once in 24 hours. The System Health ring shows the healthy share of enabled feeds, with NVD and CISA indicators based on local synchronization metadata. Other rings identify categories, with no arbitrary progress target. Use each question mark for the metric definition.

Priority Intelligence and Recent Vulnerability Activity each show three items at most. The first favors a mix of KEV additions, critical CVEs and active exploitation reports, then watchlist activity and breaking news. Watchlist Activity links to matching stories and disclosures. Trending Topics ranks five topics by article count during the selected period. Daily Intelligence Briefing is the first Home panel. It presents a compact source-linked posture, top priorities, vulnerability activity, threat news, watchlist impact, and next actions. View detailed briefing opens a scrollable side panel. Close it with Escape or the Close button to return to the summary. Saved history remains in CVE Library. Settings → Local AI → Diagnostics shows sanitized generation status. Home also starts the background job when today’s briefing is missing. A completed news refresh with a healthy source can start it too. The job uses local Ollama and keeps one automatic briefing per local day. An existing briefing remains visible while it runs. Regenerate and Retry are available on Home. Briefing history and exports remain in CVE Library. Open News Feed below Home to browse full cards.

For developers, Home-specific styles are in overview.css. The Widget declarations in overview.py and cve_watch.news_home define spans, status, actions and content. Inactive entries generate no markup or requests. Use a local, bounded data source and activate a slot only when its integration is available.

Search across articles, vendor advisories, vulnerabilities, KEVs, sources, watchlists and saved items. The News Feed opens to All time and Newest first. The Reset Filters link returns to those defaults and clears publisher and category selections. The feed supports multiple topics, publisher, time ranges, ordering, unread state, compact display and pagination. Explicit CVE mentions link to the existing reports. Watchlists are opt-in.

**Settings → Source Management** lists feed health and article counts. Open **Source Details → Technical details** for the last attempt, last successful update, a plain-language reason and a suggested action. Seventeen built-in feeds are configured by default. The [source validation report](docs/NEWS_SOURCE_VALIDATION.md) distinguishes synchronized feeds from manual entries. Existing untouched directory stubs are upgraded in place. **Enable all supported feeds** preserves individual opt-outs. Use the publisher row to re-enable an opted-out feed. **Test** checks a feed without subscribing or importing stories. You can also add a public RSS or Atom URL.

**Refresh News** starts a background refresh. The scheduler checks for missing data at startup and refreshes every 30 minutes by default while the application runs. Settings controls frequency and retention. Each publisher has independent retries and HTTP validators. Cached news remains usable offline. The dashboard shows progress during an update and keeps cached stories available. The updated count reflects each enabled feed’s most recent result, including checks that found no new items. A failed feed stays flagged until a successful refresh. Offline indicates connection failures across every enabled source. A connection test does not change the last refresh time.

Developer diagnostics are off by default. To troubleshoot locally, start one instance with `CYBER_HUB_DIAGNOSTICS=1 python3 cve_watch.py --no-browser`. The server writes only the operation, error class and optional status code to its local terminal. It excludes request URLs, exception messages, tracebacks and content. The interface stays sanitized in both modes.

## Article analysis and privacy

Open a headline for its detail view. Cyber Hub requests the publisher page from the server, so the publisher can see your network address. Requests use a bounded public-address transport, including on redirects. The reader checks robots rules, common access barriers and publisher directives. It runs no page scripts, supplies no login cookies and does not unlock restricted articles. Use permitted sources only. Automated checks cannot determine every publisher's terms.

The page shows the feed excerpt, attribution and a direct publisher link. Read the original there. **Full article available** indicates that the parser detected a complete article boundary. **Partial article available** indicates uncertain boundaries or incomplete prose. Neither can certify that every paragraph was captured. **RSS excerpt only**, **Publisher access restricted** and **Retrieval failed** identify fallback conditions. The analysis control is disabled when there is no usable material.

Choose a task and explanation level or ask a question. Local Ollama uses the selected article and can reference the previous reply. It processes long articles in bounded segments and combines intermediate summaries. More than 128 segments, incomplete model streams and summaries that fail to shrink produce explicit errors. Verify claims against the publisher. No external tools are available to the model.

Extracted bodies stay in the server process. A shared 50 MiB least-recently-used cache holds text, publisher rules and temporary responses for up to 30 minutes. **Settings → Clear article cache** releases cached entries. Closing the server clears them too. The browser receives the coverage and generated answer, without the extracted body. Cyber Hub does not write extracted text into its database, application logs or chat history. Feed metadata and short excerpts persist. Only **Save to CVE Library** persists an article answer. CVE chat and saved daily briefings have separate storage.

## CVE Library and Reports

CVE Library includes bookmarked CVEs, articles, explicitly saved news analysis and saved daily briefings. Generate and save a briefing from Home. Review it in CVE Library and export Markdown, HTML or PDF. Reports is reserved for future investigations and assessments. No external investigation providers are connected.

## Verification on Ubuntu

For a live check, keep Cyber Hub running and use a normal desktop terminal in the project directory. Run `/usr/bin/python3 -B -m tools.verify_ubuntu`. This uses Ubuntu's optional PyGObject, GTK 3 and WebKit2 4.1 bindings. It checks the latest cached article URLs from five publishers, requests one short deterministic answer from a locally installed Qwen model and opens the running dashboard in an ephemeral WebKit browser window. It validates the Home overview, opens News Feed, follows a visible article link, checks the dark palette and sidebar, and opens CVE-2021-44228 to test metric cards and help. The browser closes when the checks finish. Publisher restrictions or partial coverage produce an incomplete result. No article text is printed.

Run from the project directory. Browser checks need Chrome or Chromium and permission to start its normal sandbox. A local article ID is the number after `/news?article=` in the address bar.

```sh
python3 -m tools.verify_news --cached
python3 -m tools.verify_news
python3 -m tools.diagnose_ai
python3 -m tools.verify_article
python3 -m tools.verify_article 123 --analyze
python3 -m tools.verify_browser
```

Replace 123 with a current article ID. The default news verifier downloads enabled feeds into a temporary database. The cached check uses existing data. Use `python3 -m tools.verify_news --sync` only with the dashboard stopped to refresh its actual database. The article verifier prints coverage and lengths without printing article text. The Chrome verifier renders Home and report fixtures at seven window sizes, checks for overflow and measures the desktop fold. The separate Node tests simulate nine viewports and estimate the layout budget.


## Review workflow

- Enter a CVE ID, a vendor, a product or an alias. Add personal aliases to ~/.cve-watch-aliases.txt, one per line, e.g. `Log4j issue=CVE-2021-44228`.
- Choose **Browse all CVEs and filters** or enter a search. Results use local SQLite FTS5 across CVE IDs, descriptions and affected platforms. Terms are prefix-matched and combined with AND. Windows and Palo Alto have aliases. Description matches can mention unrelated systems.
- Filter affected vendor and product using prefixes on the same CPE pair or the KEV-only platform. Spaces and punctuation are ignored in these fields. Some recent records lack CPE metadata. Year uses publication date. Patch means NVD supplies a Patch-tagged reference without a Broken Link tag. No means no such tag was indexed on an NVD record. Unassessed summaries are excluded from both patch choices. KEV membership uses the most recent successful catalog. If it has never loaded, both KEV choices return zero.
- SQL sorts the complete indexed result set before selecting each 25-row page. Undated results sort last by date, and unscored results sort last by severity. KEV addition dates are never substituted for NVD publication dates. Refresh results to see new records. Pages may shift while ingestion continues.
- Open a record for CVSS, EPSS, CISA status, remediation and evidence. Choose Bookmark CVE and review it in CVE Library. Removing a bookmark retains legacy data.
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

Run `python3 -m unittest -v` here. Run `python3 -m tools.benchmark` for a local SQLite and FTS integrity check, coverage breakdown and 100 warmed first-page searches per term on a private temporary database copy. Ensure enough temporary space for the database. Tests use temporary databases, simulated feeds, in-memory HTTP requests and a subprocess for MCP. The failure tests simulate offline and retry conditions. For a live check, launch the app, verify the catalog timestamp, search a product twice, then bookmark a CVE and confirm it survives a restart.

## Report navigation

Use the section links below a CVE ID to jump to the overview, remediation, package fixes, PoC references, references or related news. Version ranges summarize CVE.org data. Verify applicability against vendor guidance. The PoC section shows exploit-tag counts by source and links to official records. It does not verify exploit code or provide direct code links. Missing reference data is distinguished from a source returning no exploit tags.

## Optional local Metasploit references

Place an existing metadata snapshot at `data/modules_metadata_base.json` beside the default database, or set `CVE_WATCH_METADATA` to its absolute path before starting the dashboard. The server checks for file changes at startup and about every five minutes. It does not download updates. Replace the file with a newer snapshot when available.

The importer accepts a UTF-8 JSON object up to 64 MiB whose values are objects with optional arrays of reference strings, for example `{"example":{"references":["CVE-2020-1234"]}}`. It indexes only distinct CVE IDs. Module names, URLs and code are excluded. A missing, unreadable, malformed or empty replacement leaves the last successful snapshot in use. The dashboard flags files modified more than 30 days ago. The modification time is a freshness hint, not a verified publication date.

See the dashboard for import status and each report's PoC references section for citation status. A citation cannot establish exploit availability, effectiveness or applicability. Use the NVD and CVE.org links for official record details.

## Report loading and CVSS

NVD search rows show a numeric CVSS badge and a severity label. The dashboard uses the same display bands for all versions (critical 9+, high 7+, medium 4+, low above zero, none at zero). Unscored means no score was returned. These are display bands, particularly for older CVSS versions.

Reports can show the latest local NVD search snapshot while providers respond. A search description may be truncated. Check the updating indicator and any stale-data warning before relying on the results. JavaScript refreshes only the report, keeping the bookmark and export controls in place. Without JavaScript, reload to see completed responses. Concurrent tabs share provider requests and a short-lived in-memory result. Upstream rate limits still apply.

## Navigation and contextual help

Use Home for the overview, News Feed for stories, CVE Explorer for advanced searches and CVE Library for saved records. The sidebar button switches between full labels and an icon rail. Browser local storage keeps separate desktop and mobile preferences. At 720 px and below, expanded navigation overlays the content. Tap outside or press Escape to close it.

Search results keep sorting visible above the collapsible filters. A filter count indicates active constraints. In reports, the research library retains CVE-specific links. Hover over, focus, or tap a circular question mark for help. Click outside or press Escape to dismiss it. Add glossary entries in `ui.HELP` and place a `help_button(term)` beside the relevant label, outside links and labels.

The page shell is in ui.py. Styles and interactions live in dashboard.css and dashboard.js. The server inlines these local assets. The development launcher watches all three. Run `node tests/test_dashboard.js` for simulated viewport and event checks in addition to the Python suite. The Node checks exercise logic with simulated geometry and do not render pixels.

## PoC references on CVE reports

When NVD or CVE.org tags a reference as an exploit, the report lists the external HTTPS link and the tagging source. Duplicate links appear once. The dashboard never downloads, previews, embeds, or runs the linked content. Links open in a separate browser tab. Treat the tag as a lead for research, since it does not verify the code or its relevance to your environment. Invalid URLs and local network addresses are omitted. The existing Metasploit import remains a CVE citation indicator without module content.

## Technical Analysis

Each CVE detail page displays Technical Analysis near the top of the report. It uses two columns when verified patch material is available and expands the analysis when no source diff exists. It shows verified vendor changes when available, source attribution, and local AI analysis controls. The follow-up chat within the panel can be expanded separately. Source code appears only when a short defensive excerpt has been verified, with line numbers and a fullscreen control. External descriptions and model responses are escaped as text.

Use AI Settings to choose an installed local Ollama model. Generate AI Analysis appears on each CVE page. The request goes only to `127.0.0.1:11434` and includes selected public CVE records. It sends no private research notes, linked code, or credentials. Verify model output against vendor guidance.

## Exploit mechanism summaries

The PoC reference section includes a vetted, read-only mechanism summary and defensive checks for CVE-2017-0144. It links to the official NVD record and Microsoft's MS17-010 guidance. The section does not embed exploit code or instructions. Other CVEs retain their source-tagged reference links and technical analysis panel.

## Research workspace

Opening a CVE retains the current sidebar, search and report. The workspace includes source-attributed record details, affected products, defensive technical analysis, patch references, PoC evidence labels, detection considerations, remediation and related news. Missing CVSS vectors, affected versions, patch tags and verified detection rules are shown as unavailable. Source code is shown only when attributed to a verified defensive patch. The back link remembers the most recent search within the same browser tab.

The notebook interface and note search have been retired. Existing private entries remain in SQLite. Review legacy exports before sharing them. Exports at `/export` create local Markdown or basic multipage PDF files containing the CVE summary, source links and saved notes. The PDF uses a standard built-in font, so non-ASCII characters are transliterated to question marks in that export. Markdown preserves Unicode. Neither export runs imported content. See [docs/REPOSITORY_REVIEW.md](docs/REPOSITORY_REVIEW.md) for the PoC Index architecture and licensing review.

## Technical Analysis evidence policy

Technical Analysis uses verified vendor advisory summaries for CVE-2014-0160 (OpenSSL), CVE-2021-44228 (Apache Log4j), and CVE-2017-0144 (Microsoft SMBv1). It shows a short defensive bounds check excerpt from an OpenSSL patch with a link to the complete vendor commit. Other vendor changes are described at the behavior level with advisory links. For other CVEs, the panel uses CVE.org/NVD descriptions, affected product metadata, CWE values and source-tagged advisory links. It does not show code or assert a programming language or root cause without evidence. NVD-tagged links are labeled as such, not independently verified vendor fixes.

The optional AI provider is **local Ollama**. The current endpoint is `http://127.0.0.1:11434/api/chat`; the model is selected on the AI Settings page and saved in SQLite. `CVE_WATCH_MODEL` is an optional startup preference. Run `python3 -m tools.diagnose_ai` to check the local service without exposing credentials. AI output is labeled and should be checked against vendor sources.


## Local Ollama integration

Cyber Hub uses the supplied `ollama_cve.py` connector, adapted for streaming chat and local model discovery. AI Assistant in the sidebar runs `ollama list`, confirms installed tags with the local API, and prefers `qwen2.5-coder:7b` when present. It never selects a cloud model. The app uses `127.0.0.1:11434` only and needs no OpenAI key.

Choose a model and a keep-alive duration in AI Settings. Set `0` to unload after each response, or choose 1–10 minutes for faster follow-up questions. Analysis and chat run only after a click or submitted question. Responses stream into the page. Completed analysis is cached by CVE, model, and a hash of the public source records. Regenerate bypasses that cache. The cache is discarded automatically when relevant records change. Clearing AI cache leaves notes and conversations intact. Each CVE keeps a separate, bounded conversation history, which can be cleared from its page.

The model receives the CVE ID and selected public NVD, CVE.org, CISA, vendor and package records. Private notes, credentials, and linked code are excluded. Model output is escaped before safe Markdown formatting and is never executed. Review generated claims against source records.

If AI Settings reports an unavailable endpoint, verify that Ollama is running on the Ubuntu host. This development session may be unable to open loopback sockets even when the host terminal can. In that case, start Cyber Hub with `python3 dev.py` from the host terminal. Ollama requires local loopback access. Public feed synchronization requires network access.

## CVE context in AI chat

Each analysis and follow-up prompt repeats the selected CVE ID and a compact, source-labeled summary from the persistent NVD index, cached NVD/CVE.org records, CISA KEV, and available vendor data. The summary prioritizes descriptions, affected versions, CVSS/CWE, and patch references. Recent conversation turns follow that context. Private notebook content is excluded. If a directly opened CVE has no local facts yet, Cyber Hub waits briefly for its already-running NVD/CVE.org lookups and reports that data is unavailable if neither source responds. It does not ask Ollama to guess about an empty record.

## PoC and detection research links

Each CVE report surfaces NVD and CVE.org exploit-tagged HTTPS references and links to that CVE's page on PoC Index. The detection panel offers a CVE-specific SigmaHQ search and Suricata rule documentation. These are research starting points. Cyber Hub does not download or execute linked code, and a search result is not a validated detection rule. Review public research for observable behavior, then confirm candidate indicators in your own logs and network telemetry before using them operationally.

## Additional PoC source searches

The PoC Intelligence section links to CVE-specific searches on PoC Index, Exploit Database, the Metasploit Framework repository, Nuclei templates, Vulhub, and GitHub code search. Links open external sites in new tabs. Cyber Hub does not fetch, store or execute their code. Search results and repository presence are research leads, not proof that a PoC works or that exploitation occurred.

## Evidence extraction and report layout

`evidence.py` extracts explicit product, language, version, root-cause, precondition, impact, and remediation statements from available descriptions. Structured CVE.org, NVD CPE, GitHub advisory, and OSV records have higher display priority than description-derived facts. Each fact retains its source. Conflicting values remain visible. An exclusive affected-version upper bound is **not** treated as a confirmed fixed release. Vendor-tagged links are references for review, not proof that the linked advisory was fetched or that a patch is applicable.

The report has Overview, Affected Products, Technical Analysis, PoC Intelligence, Remediation, Detection, References, and Related News navigation. The current section is highlighted while scrolling. Longer PoC and Detection sections can be collapsed independently. A fixed version explicitly stated in a description appears in the remediation card with a description-derived label. The card also includes package and dependency checks and deployed-version verification. CVSS scores use severity colors and show the severity label. Technical Analysis expands to full width when there is no vendor source diff to compare.

The References section distinguishes returned records, empty responses, failed and rate-limited lookups, the local NVD index, and external search shortcuts. Missing data is not evidence that no fix or PoC exists. The AI panel shows the selected model, connection state, streamed response progress, and elapsed generation time. Completed responses remain in the existing SQLite cache. The source-labeled extracted facts are included in the local AI context, along with the selected CVE ID. Browser script tests simulate nine viewport sizes; they do not replace a pixel-level browser review.


## Roadmap

Verify additional publisher feeds and article layouts, improve coverage reporting and test local-model performance across longer articles. Future investigation providers will require separate design and authorization.

Threat Intelligence is a Coming Soon workspace for investigation integrations. Settings contains Source Management, Local AI and Integrations. The AI Assistant sidebar item has been removed. Contextual AI actions remain on CVEs, articles and briefings.

To verify a real 24-hour briefing with the installed local model from the Ubuntu host, run `/usr/bin/python3 -B -m tools.verify_daily`. This creates a saved briefing and prints only model, source count, duration and save status.

Daily briefing presentation groups explicit CVE mentions and closely matching incident headlines. The Home preview shows distinct priorities with small confidence badges and source labels. Expanded sections cap priorities at three and vulnerability and news items at five each. Source details stay behind an expandable citation list. Stored briefing records are preserved. Older evidence-only briefings are reformatted for display and export.

For an optional model preference, review and source `config/local-settings.example.sh` in the shell before startup.
