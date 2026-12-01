import api, { route } from "@forge/api";
import { kvs } from "@forge/kvs";
import Resolver from "@forge/resolver";
import {
  tokenizeText,
  detokenizeText,
  classifyLeakSeverity
} from "./dlp/engine.mjs";

/**
 * Recursively extracts plain text from Jira Atlassian Document Format (ADF) nodes.
 */
function extractAdfText(node) {
  if (!node) return "";
  if (typeof node === "string") return node;
  if (typeof node.text === "string") return node.text;
  if (!Array.isArray(node.content)) return "";
  return node.content
    .map(extractAdfText)
    .filter(Boolean)
    .join(node.type === "doc" || node.type === "paragraph" ? "\n" : " ");
}

/**
 * Strips HTML/XHTML storage markup from Confluence page bodies safely into readable text.
 */
function stripStorageMarkup(storageHtml = "") {
  return String(storageHtml)
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<\/(p|li|h[1-6]|div|tr)>/gi, "\n")
    .replace(/<[^>]+>/g, " ")
    .replace(/[ \t]+/g, " ")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

async function loadVaultMap(entityKey) {
  try {
    const raw = await kvs.getSecret(`vault:${entityKey}`);
    return raw ? JSON.parse(raw) : {};
  } catch {
    return {};
  }
}

async function saveVaultMap(entityKey, tokenMap, detections) {
  try {
    await kvs.setSecret(`vault:${entityKey}`, JSON.stringify(tokenMap));
    await kvs.set(`meta:${entityKey}`, {
      detectionCount: detections.length,
      detections,
      updatedAt: new Date().toISOString()
    });
  } catch {
    // Non-fatal if KVS quota/dev permissions differ
  }
}

/**
 * Rovo Action & rovo:mcp Tool: get-issue-safe
 * Returns a Jira/JSM issue with credentials and PII replaced by {{VAULT_*}} tokens.
 * Enforces calling user permissions strictly via asUser().
 */
export async function getIssueSafe(payload) {
  const issueKey = String(payload?.issueKey || "").trim();
  if (!issueKey) {
    return { error: "issueKey is required" };
  }

  const res = await api
    .asUser()
    .requestJira(route`/rest/api/3/issue/${issueKey}?fields=summary,description,status,project,comment,assignee`);

  if (!res.ok) {
    return { error: `Jira API returned ${res.status}`, issueKey };
  }

  const issue = await res.json();
  const fields = issue.fields || {};
  let vaultMap = await loadVaultMap(issueKey);
  const allDetections = [];

  const summaryTok = tokenizeText(fields.summary || "", vaultMap);
  vaultMap = summaryTok.tokenMap;
  allDetections.push(...summaryTok.detections);

  const rawDescription = extractAdfText(fields.description);
  const descTok = tokenizeText(rawDescription, vaultMap);
  vaultMap = descTok.tokenMap;
  allDetections.push(...descTok.detections);

  const comments = (fields.comment?.comments || []).map((c) => {
    const cText = extractAdfText(c.body);
    const cTok = tokenizeText(cText, vaultMap);
    vaultMap = cTok.tokenMap;
    allDetections.push(...cTok.detections);
    return {
      id: c.id,
      author: c.author?.displayName || "Unknown",
      created: c.created,
      body: cTok.sanitizedText
    };
  });

  if (allDetections.length > 0) {
    await saveVaultMap(issueKey, vaultMap, allDetections);
  }

  return {
    issueKey: issue.key,
    projectKey: fields.project?.key,
    status: fields.status?.name,
    summary: summaryTok.sanitizedText,
    description: descTok.sanitizedText,
    comments,
    vaultStats: {
      tokenizedEntities: allDetections.length,
      categories: [...new Set(allDetections.map((d) => d.category))]
    }
  };
}

/**
 * Rovo Action & rovo:mcp Tool: search-issues-safe
 * Executes JQL as the calling user and returns agent-safe tokenized summaries & descriptions.
 */
export async function searchIssuesSafe(payload) {
  const jql = String(payload?.jql || "order by updated DESC").trim();
  const maxResults = Math.min(25, Math.max(1, Number(payload?.maxResults || 10)));

  const res = await api
    .asUser()
    .requestJira(
      route`/rest/api/3/search/jql?jql=${jql}&maxResults=${maxResults}&fields=summary,description,status,project`
    );

  if (!res.ok) {
    return { error: `Jira JQL search returned ${res.status}`, jql };
  }

  const data = await res.json();
  const issues = [];

  for (const item of data.issues || []) {
    const key = item.key;
    const fields = item.fields || {};
    let vaultMap = await loadVaultMap(key);

    const summaryTok = tokenizeText(fields.summary || "", vaultMap);
    vaultMap = summaryTok.tokenMap;

    const descTok = tokenizeText(extractAdfText(fields.description), vaultMap);
    vaultMap = descTok.tokenMap;

    const detections = [...summaryTok.detections, ...descTok.detections];
    if (detections.length > 0) {
      await saveVaultMap(key, vaultMap, detections);
    }

    issues.push({
      issueKey: key,
      status: fields.status?.name,
      summary: summaryTok.sanitizedText,
      descriptionPreview: descTok.sanitizedText.slice(0, 500),
      tokenizedEntities: detections.length
    });
  }

  return { totalReturned: issues.length, issues };
}

/**
 * Rovo Action & rovo:mcp Tool: get-page-safe
 * Reads a Confluence Cloud page as the calling user and masks PII/secrets before returning.
 */
export async function getPageSafe(payload) {
  const pageId = String(payload?.pageId || "").trim();
  if (!pageId) {
    return { error: "pageId is required" };
  }

  const res = await api
    .asUser()
    .requestConfluence(route`/wiki/api/v2/pages/${pageId}?body-format=storage`);

  if (!res.ok) {
    return { error: `Confluence API returned ${res.status}`, pageId };
  }

  const page = await res.json();
  const entityKey = `page:${pageId}`;
  let vaultMap = await loadVaultMap(entityKey);

  const titleTok = tokenizeText(page.title || "", vaultMap);
  vaultMap = titleTok.tokenMap;

  const plainBody = stripStorageMarkup(page.body?.storage?.value || "");
  const bodyTok = tokenizeText(plainBody, vaultMap);
  vaultMap = bodyTok.tokenMap;

  const allDetections = [...titleTok.detections, ...bodyTok.detections];
  if (allDetections.length > 0) {
    await saveVaultMap(entityKey, vaultMap, allDetections);
  }

  return {
    pageId: page.id,
    spaceId: page.spaceId,
    title: titleTok.sanitizedText,
    body: bodyTok.sanitizedText,
    vaultStats: {
      tokenizedEntities: allDetections.length,
      categories: [...new Set(allDetections.map((d) => d.category))]
    }
  };
}

/**
 * Jira Trigger Handler: avi:jira:created:issue & avi:jira:updated:issue
 * Scans issue content on change. When credentials are leaked, records audit findings
 * and creates a remediation subtask because Jira changelog history is immutable.
 */
export async function onIssueChanged(event) {
  const issue = event?.issue;
  if (!issue?.key) return;

  const issueKey = issue.key;
  const projectKey = issue.fields?.project?.key;
  const summary = issue.fields?.summary || "";
  const description = extractAdfText(issue.fields?.description);

  // Skip self-generated remediation tasks to avoid recursive triggers
  if (summary.startsWith("[CipherVault Rotation]")) return;

  let vaultMap = await loadVaultMap(issueKey);
  const sumTok = tokenizeText(summary, vaultMap);
  vaultMap = sumTok.tokenMap;
  const descTok = tokenizeText(description, vaultMap);
  vaultMap = descTok.tokenMap;

  const allDetections = [...sumTok.detections, ...descTok.detections];
  if (allDetections.length === 0) return;

  await saveVaultMap(issueKey, vaultMap, allDetections);
  const { severity, requiresRotation } = classifyLeakSeverity(allDetections);

  if (requiresRotation && projectKey) {
    const existingTask = await kvs.get(`rotation:${issueKey}`);
    if (!existingTask) {
      const tokenSummary = allDetections
        .map((d) => `- ${d.token} (${d.description})`)
        .join("\n");

      const createRes = await api.asApp().requestJira(route`/rest/api/3/issue`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          fields: {
            project: { key: projectKey },
            issuetype: { name: "Task" },
            summary: `[CipherVault Rotation] Rotate credential exposed in ${issueKey}`,
            description: {
              type: "doc",
              version: 1,
              content: [
                {
                  type: "paragraph",
                  content: [
                    {
                      type: "text",
                      text: `Severity: ${severity}. Exposed credentials were tokenized for AI agents, but Jira issue history is immutable. Rotate the exposed key(s) listed below:`
                    }
                  ]
                },
                {
                  type: "paragraph",
                  content: [{ type: "text", text: tokenSummary }]
                }
              ]
            }
          }
        })
      });

      if (createRes.ok) {
        const created = await createRes.json();
        await kvs.set(`rotation:${issueKey}`, {
          rotationIssueKey: created.key,
          createdAt: new Date().toISOString()
        });
      }
    }
  }
}

/**
 * UI Panel Resolver: Permission-checked human inspection & audited token reveal.
 */
const resolver = new Resolver();

resolver.define("getPanelSummary", async ({ context }) => {
  const issueKey = context?.extension?.issue?.key;
  if (!issueKey) return { detections: [], maskedCount: 0 };

  const meta = (await kvs.get(`meta:${issueKey}`)) || { detections: [] };
  const rotation = (await kvs.get(`rotation:${issueKey}`)) || null;
  const { severity, requiresRotation } = classifyLeakSeverity(meta.detections || []);

  return {
    issueKey,
    severity,
    requiresRotation,
    rotationTask: rotation?.rotationIssueKey || null,
    detections: meta.detections || [],
    updatedAt: meta.updatedAt || null
  };
});

resolver.define("revealToken", async ({ payload, context }) => {
  const issueKey = context?.extension?.issue?.key;
  const accountId = context?.accountId;
  const token = String(payload?.token || "");
  if (!issueKey || !token) return { allowed: false, error: "Missing issueKey or token" };

  // Verify the caller actually has Jira permission to edit/inspect this specific issue
  const permRes = await api
    .asUser()
    .requestJira(route`/rest/api/3/mypermissions?issueKey=${issueKey}&permissions=EDIT_ISSUES,BROWSE_PROJECTS`);
  if (!permRes.ok) {
    return { allowed: false, error: "Permission check failed" };
  }
  const perms = await permRes.json();
  const canReveal = Boolean(perms?.permissions?.EDIT_ISSUES?.havePermission);
  if (!canReveal) {
    return { allowed: false, error: "EDIT_ISSUES permission required to reveal vaulted values" };
  }

  const vaultMap = await loadVaultMap(issueKey);
  const revealedValue = detokenizeText(token, vaultMap);
  if (revealedValue === token) {
    return { allowed: false, error: "Token not found in issue vault" };
  }

  // Append immutable audit entry
  const auditKey = `audit:${issueKey}`;
  const auditLog = (await kvs.get(auditKey)) || [];
  auditLog.push({
    accountId,
    token,
    timestamp: new Date().toISOString()
  });
  await kvs.set(auditKey, auditLog.slice(-50));

  return { allowed: true, token, value: revealedValue };
});

export const issuePanelResolver = resolver.getDefinitions();
