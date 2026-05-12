const emailInput = document.querySelector("#emailInput");
const analyzeButton = document.querySelector("#analyzeButton");
const clearButton = document.querySelector("#clearButton");
const sampleButton = document.querySelector("#sampleButton");
const scoreRing = document.querySelector("#scoreRing");
const scoreValue = document.querySelector("#scoreValue");
const riskLabel = document.querySelector("#riskLabel");
const riskCopy = document.querySelector("#riskCopy");
const linkCount = document.querySelector("#linkCount");
const flagCount = document.querySelector("#flagCount");
const domainCount = document.querySelector("#domainCount");
const findingsList = document.querySelector("#findingsList");
const linkList = document.querySelector("#linkList");
const headerList = document.querySelector("#headerList");
const statusPill = document.querySelector("#statusPill");
const decisionBox = document.querySelector("#decisionBox");

const sampleEmail = `From: Microsoft Security <alerts@micros0ft-support.com>
Reply-To: verify-account@secure-login-check.ru
Subject: URGENT: Your mailbox will be suspended today

Dear user,

We detected unusual sign-in activity and your mailbox storage is full.
To avoid permanent account suspension, verify your password immediately:

https://microsoft-security-login.example.ru/session?id=9921

Failure to act within 2 hours will result in account closure.

Microsoft Support Team`;

const rules = [
  {
    id: "urgent-language",
    title: "Urgent or threatening language",
    severity: "high",
    weight: 22,
    test: text => /\b(urgent|immediately|suspended|closure|verify now|within \d+ hours|final warning|act now)\b/i.test(text),
    detail: "Phishing emails often pressure people into acting before they can think or verify."
  },
  {
    id: "credential-request",
    title: "Credential or verification request",
    severity: "high",
    weight: 24,
    test: text => /\b(password|login|sign in|verify your account|confirm your account|credentials?)\b/i.test(text),
    detail: "Requests to enter passwords or verify accounts from an email link are a major warning sign."
  },
  {
    id: "money-data",
    title: "Sensitive action requested",
    severity: "medium",
    weight: 14,
    test: text => /\b(invoice|payment|wire|gift card|bank|tax|social security|payroll|direct deposit)\b/i.test(text),
    detail: "Attackers commonly target payments, payroll, invoices, and personal information."
  },
  {
    id: "shortener",
    title: "Shortened URL detected",
    severity: "medium",
    weight: 15,
    test: text => /\b(bit\.ly|tinyurl\.com|t\.co|goo\.gl|ow\.ly|is\.gd|buff\.ly)\b/i.test(text),
    detail: "URL shorteners hide the real destination and make link inspection harder."
  },
  {
    id: "attachment",
    title: "Attachment language detected",
    severity: "medium",
    weight: 12,
    test: text => /\b(attachment|attached|open the file|download the document|enable macros)\b/i.test(text),
    detail: "Unexpected attachments or macro prompts are a common malware delivery method."
  },
  {
    id: "generic-greeting",
    title: "Generic greeting",
    severity: "low",
    weight: 8,
    test: text => /\b(dear user|dear customer|hello customer|valued customer)\b/i.test(text),
    detail: "Generic greetings can indicate a broad campaign rather than a legitimate personal message."
  }
];

function extractHeaders(text) {
  const headerValue = name => {
    const match = text.match(new RegExp(`^${name}:\\s*(.+)$`, "im"));
    return match ? match[1].trim() : "Not detected";
  };

  return {
    from: headerValue("From"),
    replyTo: headerValue("Reply-To"),
    subject: headerValue("Subject")
  };
}

function getEmailDomain(value) {
  const match = value.match(/[A-Z0-9._%+-]+@([A-Z0-9.-]+\.[A-Z]{2,})/i);
  return match ? normalizeHost(match[1]) : "";
}

function normalizeHost(host) {
  return host.toLowerCase().replace(/^www\./, "");
}

function extractLinks(text) {
  const urlPattern = /\bhttps?:\/\/[^\s<>"')]+/gi;
  const matches = text.match(urlPattern) || [];

  return [...new Set(matches)].map(url => {
    try {
      const parsed = new URL(url);
      return {
        url,
        host: normalizeHost(parsed.hostname),
        protocol: parsed.protocol
      };
    } catch {
      return {
        url,
        host: "Invalid URL",
        protocol: ""
      };
    }
  });
}

function hasLookalikeDomain(host) {
  return /0|1|rn|vv|-support|-secure|secure-|login-|verify-|account-/i.test(host);
}

function analyzeEmail() {
  const text = emailInput.value.trim();

  if (!text) {
    resetResults();
    emailInput.focus();
    return;
  }

  const headers = extractHeaders(text);
  const links = extractLinks(text);
  const senderDomain = getEmailDomain(headers.from);
  const replyToDomain = getEmailDomain(headers.replyTo);
  const uniqueDomains = [...new Set(links.map(link => link.host).filter(Boolean))];

  const findings = rules
    .filter(rule => rule.test(text))
    .map(rule => ({
      title: rule.title,
      severity: rule.severity,
      detail: rule.detail,
      weight: rule.weight
    }));

  if (senderDomain && replyToDomain && senderDomain !== replyToDomain) {
    findings.push({
      title: "Sender and Reply-To domains do not match",
      severity: "high",
      detail: `The sender domain is ${senderDomain}, but replies go to ${replyToDomain}.`,
      weight: 24
    });
  }

  links.forEach(link => {
    if (hasLookalikeDomain(link.host)) {
      findings.push({
        title: "Suspicious-looking link domain",
        severity: "high",
        detail: `${link.host} contains patterns often used in impersonation domains.`,
        weight: 18
      });
    }

    if (link.protocol !== "https:") {
      findings.push({
        title: "Non-HTTPS link",
        severity: "medium",
        detail: `${link.url} does not use HTTPS.`,
        weight: 12
      });
    }
  });

  if (links.length > 0 && senderDomain && uniqueDomains.every(domain => !domain.endsWith(senderDomain))) {
    findings.push({
      title: "Links point away from sender domain",
      severity: "medium",
      detail: "None of the extracted links use the same domain as the apparent sender.",
      weight: 14
    });
  }

  const score = Math.min(100, findings.reduce((sum, finding) => sum + finding.weight, 0));

  renderResults({
    score,
    findings,
    links,
    headers,
    uniqueDomains
  });
}

function renderResults({ score, findings, links, headers, uniqueDomains }) {
  const risk = getRisk(score);
  const riskColor = getComputedStyle(document.documentElement).getPropertyValue(risk.colorVar).trim();

  scoreRing.style.setProperty("--score", score);
  scoreRing.style.setProperty("--risk-color", riskColor);
  scoreValue.textContent = score;
  riskLabel.textContent = risk.label;
  riskCopy.textContent = risk.copy;
  statusPill.textContent = `${findings.length} indicator${findings.length === 1 ? "" : "s"}`;
  statusPill.style.background = risk.badgeBackground;
  statusPill.style.color = risk.badgeColor;

  linkCount.textContent = links.length;
  flagCount.textContent = findings.length;
  domainCount.textContent = uniqueDomains.length;

  findingsList.innerHTML = findings.length
    ? findings.map(finding => `
      <div class="finding">
        <div class="finding-header">
          <strong>${escapeHtml(finding.title)}</strong>
          <span class="severity ${finding.severity}">${finding.severity}</span>
        </div>
        <p>${escapeHtml(finding.detail)}</p>
      </div>
    `).join("")
    : `
      <div class="empty-state">
        <strong>No obvious phishing indicators</strong>
        <p>This does not guarantee safety. Always verify unusual requests through a trusted channel.</p>
      </div>
    `;

  linkList.innerHTML = links.length
    ? links.map(link => `
      <div class="link-item">
        <span class="link-host">${escapeHtml(link.host)}</span>
        <strong>${escapeHtml(link.url)}</strong>
      </div>
    `).join("")
    : `
      <div class="empty-state compact">
        <strong>No links found</strong>
        <p>This message did not include visible web links.</p>
      </div>
    `;

  headerList.innerHTML = `
    <div>
      <dt>From</dt>
      <dd>${escapeHtml(headers.from)}</dd>
    </div>
    <div>
      <dt>Reply-To</dt>
      <dd>${escapeHtml(headers.replyTo)}</dd>
    </div>
    <div>
      <dt>Subject</dt>
      <dd>${escapeHtml(headers.subject)}</dd>
    </div>
  `;

  decisionBox.className = `decision-box ${risk.decisionClass}`;
  decisionBox.innerHTML = `
    <strong>${escapeHtml(risk.decisionTitle)}</strong>
    <p>${escapeHtml(risk.decision)}</p>
  `;
}

function getRisk(score) {
  if (score >= 70) {
    return {
      label: "High risk",
      copy: "This message shows several phishing patterns. Treat it as unsafe until verified.",
      colorVar: "--coral",
      badgeBackground: "rgba(223, 91, 70, 0.13)",
      badgeColor: "#a62e20",
      decisionClass: "danger",
      decisionTitle: "Do not interact with this email.",
      decision: "Do not click links, download attachments, or reply. Report it and verify through an official website or known phone number."
    };
  }

  if (score >= 35) {
    return {
      label: "Moderate risk",
      copy: "Some warning signs were detected. Verify the message before taking action.",
      colorVar: "--amber",
      badgeBackground: "rgba(240, 162, 2, 0.18)",
      badgeColor: "#805600",
      decisionClass: "caution",
      decisionTitle: "Pause and verify first.",
      decision: "Contact the sender through a separate trusted channel before clicking links or sharing information."
    };
  }

  return {
    label: score > 0 ? "Low risk" : "No major flags",
    copy: "Few or no obvious phishing indicators were found by this rule-based scan.",
    colorVar: "--green",
    badgeBackground: "rgba(32, 138, 79, 0.12)",
    badgeColor: "#16633b",
    decisionClass: "safe",
    decisionTitle: "Looks cleaner, but stay alert.",
    decision: "If the request is unexpected or sensitive, verify it independently before acting."
  };
}

function resetResults() {
  scoreRing.style.setProperty("--score", 0);
  scoreRing.style.setProperty("--risk-color", "var(--teal)");
  scoreValue.textContent = "0";
  riskLabel.textContent = "Ready to scan";
  riskCopy.textContent = "Paste an email to inspect links, sender signals, urgency language, and header clues.";
  linkCount.textContent = "0";
  flagCount.textContent = "0";
  domainCount.textContent = "0";
  statusPill.textContent = "No scan yet";
  statusPill.removeAttribute("style");
  findingsList.innerHTML = `
    <div class="empty-state">
      <strong>No results yet</strong>
      <p>Run an analysis to see suspicious patterns and plain-English explanations.</p>
    </div>
  `;
  linkList.innerHTML = `
    <div class="empty-state compact">
      <strong>No links found</strong>
      <p>Links from the email will appear here.</p>
    </div>
  `;
  headerList.innerHTML = `
    <div>
      <dt>From</dt>
      <dd>Not detected</dd>
    </div>
    <div>
      <dt>Reply-To</dt>
      <dd>Not detected</dd>
    </div>
    <div>
      <dt>Subject</dt>
      <dd>Not detected</dd>
    </div>
  `;
  decisionBox.className = "decision-box";
  decisionBox.innerHTML = `
    <strong>Waiting for input</strong>
    <p>Paste an email and scan it to receive a practical recommendation.</p>
  `;
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

analyzeButton.addEventListener("click", analyzeEmail);
clearButton.addEventListener("click", () => {
  emailInput.value = "";
  resetResults();
});
sampleButton.addEventListener("click", () => {
  emailInput.value = sampleEmail;
  analyzeEmail();
});
emailInput.addEventListener("keydown", event => {
  if ((event.ctrlKey || event.metaKey) && event.key === "Enter") {
    analyzeEmail();
  }
});
