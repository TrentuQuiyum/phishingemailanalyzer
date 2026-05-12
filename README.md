# Phishing Email Analyzer

A clean, dependency-free web app that scans raw email text for common phishing indicators. It extracts sender headers, URLs, suspicious language, domain mismatches, and risky link patterns, then turns those signals into a simple risk score and recommendation.

## Features

- Paste raw email content, including headers if available.
- Detect urgency, credential requests, attachment language, generic greetings, shortened URLs, and sensitive action requests.
- Extract links and domains from the message.
- Compare `From` and `Reply-To` domains for mismatch signals.
- Produce a low, moderate, or high risk recommendation.
- Runs fully in the browser with no backend and no data upload.

## How to Run

Open `index.html` in your browser.

No install step is required.

## Project Structure

- `index.html` contains the page layout and semantic sections.
- `styles.css` contains the responsive visual design.
- `script.js` contains all parsing, scoring, and rendering logic.

## How It Works

The analyzer is rule-based. Each rule checks the pasted email text for a phishing signal and contributes a weighted number of points to the risk score. The score is capped at 100.

Examples of rules:

- Urgent language such as "immediately" or "suspended".
- Credential requests such as "password" or "verify your account".
- Sender and `Reply-To` domain mismatch.
- Link domains with impersonation patterns such as `secure-`, `login-`, or zeroes in brand-like names.
- Links that do not use HTTPS.

This is not a replacement for professional email security tooling, but it is a strong portfolio project because it demonstrates DOM work, regular expressions, browser-only data handling, defensive UI rendering, and practical cybersecurity reasoning.
