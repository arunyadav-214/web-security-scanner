# Web Security Audit Report

**Template:** Replace bracketed text. Do not publish real credentials, tokens, private data, internal URLs, or detailed evidence without the owner's approval. A blank field is not evidence of a pass. Mark untested areas explicitly.

## 1. Assessment information

| Item | Details |
| --- | --- |
| Application / owner | [Name and owner] |
| Assessment dates and timezone | [Start and end] |
| Assessor / contact | [Name and contact] |
| Authorization | [Approval reference, owner, date, permitted period] |
| Report date / version | [Date and version] |
| Classification / sharing | [Who may access this report] |

## 2. Executive summary

**Purpose:** [What the assessment was intended to evaluate.]

**Overall result:** [State what was observed and which areas were examined; avoid claiming the system is fully secure.]

**Most important actions:**

1. [Action, responsible owner, and target date.]
2. [Action, responsible owner, and target date.]
3. [Action, responsible owner, and target date.]

## 3. Scope and rules of engagement

- **In-scope assets and environments:** [Exact hostnames, paths, APIs, applications, and environments.]
- **Out-of-scope assets and activities:** [Explicit exclusions.]
- **Approved accounts and roles:** [Roles only; never include credentials.]
- **Permitted methods and limits:** [Approved techniques, traffic limits, hours, restrictions, and change controls.]
- **Emergency / stop contact:** [Contact or secure reference.]
- **Assessment window:** [Dates, times, and timezone.]

## 4. Method and coverage

Describe how the assessment was performed without implying that every test or system was assessed. Record scanner version and command, using a sanitized URL, if a scan was run. The included scanner examines selected configuration properties of a response; its findings require context and review.

| Area | Status | Method / evidence reference | Limitations |
| --- | --- | --- | --- |
| Automated response checks | [Completed / Partial / Not tested / N/A] | [Report reference] | [For example: one URL, unauthenticated] |
| Authentication and sessions | [Status] | [Reference] | [Limitations] |
| Authorization and roles | [Status] | [Reference] | [Limitations] |
| Input, output, and files | [Status] | [Reference] | [Limitations] |
| Configuration, hosting, and dependencies | [Status] | [Reference] | [Limitations] |
| Business logic | [Status] | [Reference] | [Limitations] |
| Logging and incident response | [Status] | [Reference] | [Limitations] |

**Important exclusions or blockers:** [What could not be tested and why.]

## 5. Findings overview

Use severity labels consistently. State the method used to determine them and explain likelihood and impact for each finding. A scanner's default severity is a starting point, not an established risk rating.

| ID | Finding | Affected asset | Severity | Verification | Owner | Status |
| --- | --- | --- | --- | --- | --- | --- |
| [F-01] | [Title] | [Sanitized asset] | [High / Medium / Low / Informational] | [Verified / Observation / Needs review] | [Name or team] | [Open / In progress / Retest needed / Resolved / Accepted] |

## 6. Finding details

Copy this section for each finding. Do not include real secrets or unnecessary personal data.

### [F-01] [Clear finding title]

- **Severity and rationale:** [Severity; explain likelihood and impact in this context.]
- **Verification status:** [Verified issue / observation / needs review.]
- **Affected asset and role:** [Specific in-scope location and test account role.]
- **Description:** [What was observed and why it matters.]
- **Evidence:** [Date, safe sanitized evidence, and an access-controlled reference.]
- **Steps to verify:** [Minimal authorized steps using approved test data; describe expected and observed behavior.]
- **Impact and uncertainty:** [Practical impact, prerequisites, and what was not proven.]
- **Recommendation:** [Specific, practical remediation to review with the owner.]
- **Responsible owner and target date:** [Name/team and date.]
- **Status:** [Open / In progress / Retest needed / Resolved / Accepted.]
- **Retest:** [Date, environment, steps, evidence reference, and result; or Not yet tested.]
- **Risk acceptance:** [If applicable: decision maker, rationale, date, and review date.]

## 7. Remediation and retesting plan

| Finding ID | Action | Owner | Target date | Retest date / result |
| --- | --- | --- | --- | --- |
| [F-01] | [Action] | [Name/team] | [Date] | [Not yet tested / date and result] |

## 8. Limitations and remaining risk

[Describe the time window, environments, access, coverage gaps, data or accounts unavailable, potential false positives, and other constraints. A clean or limited scan is not proof of security.]

## 9. References and evidence handling

- **Evidence location and access restrictions:** [Secure location or reference.]
- **Retention / deletion agreement:** [Agreed duration and owner.]
- **References:** [Relevant internal policies or documentation; for guidance see the [OWASP Web Security Testing Guide](https://owasp.org/projects/web-security-testing-guide?tab=main) and [OWASP ASVS](https://asvs.owasp.org/).]
- **Review and sign-off:** [Reviewer, date, and decision.]
