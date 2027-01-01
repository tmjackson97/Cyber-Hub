# Cyber Hub

Cyber Hub is a self-hosted dashboard for cybersecurity news and vulnerability research. Read publisher feeds, search CVEs by product or vendor, follow a watchlist, and save items for later review. The core dashboard works without AI.

## Quick Start

You need Git and Python 3.12 or newer with SQLite FTS5 enabled. The core application uses the Python standard library. Internet access is needed to collect news and vulnerability updates.

1. Clone the repository and enter the project directory.

   ```sh
   git clone https://github.com/tmjackson97/Cyber-Hub.git
   cd Cyber-Hub
   ```

2. Start Cyber Hub. Keep this terminal open while you use the dashboard.

   | Platform | Command | Verification |
   | --- | --- | --- |
   | Ubuntu | `python3 dev.py` | Tested on Ubuntu 24.04 with Python 3.12 and SQLite FTS5. |
   | macOS | `python3 dev.py` | Compatibility included. Native end-to-end startup remains unverified. |
   | Windows (PowerShell) | `py -3 dev.py` | Compatibility included. Native end-to-end startup remains unverified. |

3. Open [the local dashboard](http://127.0.0.1:8765) in a browser on the same computer. Press **Ctrl+C** in the terminal to stop Cyber Hub.

Each installation creates its own SQLite database at `data/watch.sqlite3` by default. On first launch, news and CVE records arrive in the background. Searches can return few results while the index fills.

## Using the dashboard

- **Home** shows priority items, recent vulnerability activity, watchlist matches, trending topics, and source health.
- **News Feed** opens with all dates selected and newest articles first. Filter by publisher or category, bookmark a story, or follow its link to the original publication.
- **CVE Explorer** searches the local index. Open a record for affected products, severity, known exploitation status, and remediation evidence when available. Check the linked vendor guidance before acting.
- **Watchlists** opens on **Watchlist matches** for the topics you monitor. **Saved CVEs** holds your bookmarked vulnerability reports. **Saved news** includes bookmarked articles, saved analyses, and briefings with export links. Existing bookmarks and saved items appear here automatically.
- **Settings → Source Management** lets you enable, test, and refresh feeds. Enabled feeds refresh every 30 minutes by default while Cyber Hub runs. Previously collected articles remain readable if a source is offline. See the [publisher coverage report](docs/NEWS_SOURCE_VALIDATION.md).

## Optional local AI
Cyber Hub can use a local AI model for article analysis, CVE explanations, and daily intelligence briefings. Local AI is optional and the dashboard works without it.

The current built-in integration uses Ollama, which lets you choose and run a compatible local model on your own computer. Cyber Hub does not bundle model files, weights, or AI API keys.
Ollama is required only for local AI analysis and automatic daily intelligence briefings. Install Ollama separately, then choose and download a compatible local chat model that fits your hardware. The repository includes no models, model weights, or AI API key. Local inference needs no cloud AI account or key.

Start Ollama on the same computer at `127.0.0.1:11434`. In **Settings → Local AI**, select your installed model and test the connection. You can then request analysis from an article or CVE report. With recent source data and a working model, Cyber Hub can prepare a daily briefing automatically. Check generated claims against the cited sources.

## Local data and privacy

- Databases, caches, backups, credentials, API keys, and local AI content such as saved analyses and conversations are excluded from the public repository. To back up your installation, stop Cyber Hub and any clients using its database, then copy the entire data directory to a private location.
- The dashboard listens only on the loopback address. It has no login, and the database is unencrypted. Other users on the same machine may be able to access it. Keep the port private and review exports for personal notes before sharing.
- Feed refreshes, CVE lookups, and article retrieval contact external providers. Publishers can see your network address. Article analysis uses available publisher text or a feed excerpt when access is restricted. Extracted article bodies are cached temporarily in memory.
- External references and model output are untrusted. Cyber Hub does not execute linked code or generated commands. A proof-of-concept reference alone cannot confirm active exploitation.

## Troubleshooting

- **Python or FTS5 error:** Check `python3 --version` (Windows: `py -3 --version`). To test FTS5 in that interpreter, run `python3 -c "import sqlite3; sqlite3.connect(':memory:').execute('CREATE VIRTUAL TABLE probe USING fts5(body)')"`. On Windows, replace `python3` with `py -3`. Success exits silently. If FTS5 is missing, use a Python distribution that includes it.
- **Dashboard won’t open:** Keep the launcher running and check whether another Cyber Hub instance already occupies port 8765. On Windows, if the Python launcher is unavailable, use `python dev.py` after confirming `python --version` reports 3.12 or newer.
- **News or AI unavailable:** Check individual feeds in **Settings → Source Management**. For AI, check the service and installed model in **Settings → Local AI**.

## Development and contributing

Run the Python tests from the project directory with `python3 -m unittest -q` (Windows: `py -3 -m unittest -q`). With Node.js installed, `node tests/test_dashboard.js` runs simulated dashboard interaction and layout checks.

Codex is optional and is not required to install or run Cyber Hub. Contributors who use an MCP client can inspect the [local read-only integration](watch_mcp.py) before enabling it. Results can include saved notes and enter the client’s model context.

## License and attribution

Cyber Hub is distributed under the [MIT License](LICENSE). Bundled icons carry the [Lucide and Feather notices](lucide/LICENSE). Publisher content and vulnerability data remain subject to their providers’ terms. Use of NVD data does not imply NVD endorsement.
