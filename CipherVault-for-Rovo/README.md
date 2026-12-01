# CipherVault for Rovo
**AI agents see the work, not the secrets.**

Built on **Atlassian Forge** (`rovo:mcp`, `rovo:agent`, `jira:issuePanel`, Jira issue triggers, and `@forge/kvs`) for **Atlassian Codegeist 2026** (*Category: Apps for Software Teams · Bonus Eligibility: Best App with Atlassian MCP, Best Agents*).

---

## Core Thesis
> **The same record should look different to a human and to an AI agent.**  
> Permitted humans keep the original record inside Jira, JSM, and Confluence. Rovo agents and external MCP clients (Claude Desktop, Cursor) receive a **reversible tokenized view** (`{{VAULT_PHONE_1}}`, `{{VAULT_CREDENTIAL_AWS_2}}`), while raw token mappings remain encrypted inside Forge KVS and never leave Atlassian's cloud.

### Why Redaction Alone Falls Short
Atlassian Guard Premium permanently redacts secrets from content and history—essential for leaked API keys, but destructive for operational PII (such as a customer phone number needed by a JSM support engineer). **CipherVault for Rovo complements Guard** by keeping operational records intact for humans while stripping sensitive values from AI contexts.

---

## Architecture (`manifest.yml` & `src/`)

```mermaid
flowchart LR
    U["Human User"] -->|"Original Record"| J["Jira / JSM / Confluence"]
    J -->|"avi:jira:created/updated"| T["onIssueChanged Trigger"]
    T -->|"Credential Exposed"| R["Auto Rotation Task\n[CipherVault Rotation]"]
    J --> F["src/dlp/engine.mjs\n(Regex · Luhn · NLP NER · Entropy)"]
    F <--> K[("Forge KVS Secret Vault\nNever Leaves Atlassian")]
    F -->|"Tokenized {{VAULT_*}}"| MCP["rovo:mcp Server\n(get-issue-safe, search-issues-safe, get-page-safe)"]
    F -->|"Tokenized Actions Only"| RA["rovo:agent\nCipherVault Privacy Guard"]
    MCP --> EXT["External MCP Clients\n(Claude, Cursor)"]
    K -.->|"asUser EDIT_ISSUES Check\n+ Audit Log"| P["jira:issuePanel\nHuman Reveal UI"]
```

---

## Included Modules
- **`manifest.yml`:** Declares `rovo:mcp` (`ciphervault-mcp-server`), `rovo:agent` (`ciphervault-agent`), `action` schemas, `jira:issuePanel`, Jira lifecycle `trigger`, and `asUser` scopes.
- **`src/dlp/engine.mjs`:** Zero-egress ESM DLP engine ported from the shared detection core (provider API keys, ISO/IEC 7812 Luhn cards, BD NID & phone formats, contextual NLP for passphrases/CVV/SSN/names/PHI/RFC1918 IPs, and Shannon Entropy $H \ge 4.3$).
- **`src/index.mjs`:** Forge serverless handlers implementing `getIssueSafe`, `searchIssuesSafe`, `getPageSafe`, `onIssueChanged` (auto key-rotation tasks for immutable Jira history), and `issuePanelResolver` (permission-checked reveal with audit trail).
- **`test_engine.mjs`:** Automated Node.js test suite verifying detection, reversible round-trip tokenization, cross-comment token stability, clean-baseline zero false positives, and rotation severity classification.

---

## Local Verification & Forge Setup

### 1. Run Engine Verification Tests (Zero-Dependency Node Test)
```bash
node test_engine.mjs
```

### 2. Deploy to an Atlassian Cloud Dev Site
1. Install Atlassian Forge CLI: `npm install -g @forge/cli` and run `forge login`.
2. Install Forge SDK dependencies: `npm install`.
3. Register & deploy:
   ```bash
   forge register
   forge deploy
   forge install
   ```

---

## Team
- **Equal Co-Leads (50/50 — Saleheen Aurpon & Saad):** Joint ownership across system architecture, Atlassian Forge engineering, DLP detection engine design, product strategy, and demo delivery.
- **Official Devpost Submission:** **Saleheen Aurpon** serves as the official Devpost Registrant & Submission Lead for the Codegeist 2026 entry.
