# Domain Intel Engine (DIE) v3 🛡️

**Domain Intel Engine** is a desktop forensic scanner built with Electron and Node.js. It automates the process of finding security gaps (missing SPF, DMARC, DNS misconfigurations, expiring certs) and turns them into actionable sales leads for digital agencies.

*From one-time audit tool → recurring-revenue forensic platform.*

## 🚀 Features (Current)
- **Bulk Domain Scanner:** Quickly scan multiple domains for security misconfigurations.
- **Forensic Analysis:** Checks SPF, DMARC, DNS, and SSL/TLS configurations.
- **Lead Finder:** (In Progress) Automatically find local businesses with weak security footprints.
- **Cluster Analysis:** Groups domains by infrastructure/agency to find larger targets.

## 🗺️ Roadmap
We are actively building towards **"Sentinel Mode"** — a recurring-revenue monitoring platform.
- [ ] **Phase 1:** SQLite persistence, Watchlist/Re-scans, Branded PDF Reports.
- [ ] **Phase 2:** Wire up Lead Finder, Competitor Comparison, Deliverability Scores.
- [ ] **Phase 3:** Fix redirects/DMARC accuracy, add DKIM/DNSSEC checks.
- [ ] **Phase 4:** Code-signing, Auto-updates, Custom UI.

See the full [Roadmap here](die-v3-roadmap.md).

## 🛠️ Tech Stack
- **Framework:** Electron
- **Runtime:** Node.js
- **Core:** JavaScript
- **DNS/Network:** `dns`, `https`, `tls` (Node built-ins)

## 💻 Run Locally
```bash
# Clone the repository
git clone https://github.com/grey007/domain-intel-engine-v3.git

# Navigate into the directory
cd domain-intel-engine-v3

# Install dependencies
npm install

# Start the app
npm start
