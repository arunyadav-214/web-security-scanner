# Web Security Audit: Manual Checklist

Use this checklist alongside the scanner's report when you are authorized to assess a website. The scanner examines selected properties of one HTTP response; it cannot assess most items below. This checklist is a starting point, not a guarantee of completeness or compliance. Adapt it to the application, its risks, and the agreed assessment scope.

## How to use this checklist

1. Obtain written authorization and agree on scope and rules before testing. Record who gave permission, when it is valid, and a contact who can stop the work.
2. For each item, record **Pass**, **Finding**, **Not tested**, or **Not applicable**, plus evidence and the date in your working notes. Explain every item marked Not tested or Not applicable. An unchecked box means it has not been reviewed.
3. Use approved test accounts and synthetic data. Agree in advance on permitted methods, request volume, test hours, handling of sensitive data, and whether testing may change data. Avoid disruption and stop if unexpected damage or sensitive exposure occurs.
4. Record confirmed issues in `REPORT-TEMPLATE.md`. Mark scanner findings as observations until a reviewer verifies their relevance and impact. Retest fixes and record what was tested.

## 1. Authorization and scope

- [ ] Written permission identifies the system owner, assessor, allowed dates, and emergency contact.
- [ ] Record exact in-scope hostnames, paths, APIs, environments, accounts, and third-party services; list explicit exclusions. A hostname does not automatically authorize related subdomains or services.
- [ ] Agree on permitted techniques, traffic and timing limits, production restrictions, stop conditions, and notification procedures.
- [ ] Identify approved accounts and roles, test data, access requirements, and who can approve any scope change.
- [ ] Record the intended outcome and assessment coverage; identify areas that cannot be reviewed.

## 2. Inventory and architecture

- [ ] List in-scope entry points, data flows, user roles, important functions, sensitive data, and external dependencies with the system owner.
- [ ] Identify relevant versions, deployment environments, exposed services, and ownership using approved information sources.
- [ ] Record where sensitive information is collected, stored, processed, backed up, and transmitted.
- [ ] Verify development, staging, and production environments have appropriate separation and access restrictions.

## 3. Transport and browser protections

- [ ] Review HTTPS use and certificate validity for in-scope public endpoints; investigate certificate errors and renewal ownership.
- [ ] Review security headers and cookie attributes reported by the scanner in context. A missing or present header alone does not prove an exploit or sufficient protection.
- [ ] Check whether the content security policy, framing protection, referrer policy, and cross-origin settings match the application's actual needs.
- [ ] Confirm sensitive responses and browser caches are handled appropriately for the data involved.

## 4. Identity, authentication, and sessions

- [ ] Review account creation, identity changes, account recovery, and password reset against the agreed security requirements.
- [ ] Check that appropriate multi-factor authentication and login protections are available or enforced for relevant roles.
- [ ] Review session creation, expiration, logout, renewal after privilege changes, and secure cookie attributes using approved test accounts.
- [ ] Review protection against repeated login attempts under the agreed traffic limits; do not perform password guessing unless explicitly authorized.
- [ ] Check that account recovery and error messages do not expose sensitive account information unnecessarily.

## 5. Authorization and business logic

- [ ] Document expected permissions for each approved role, including ordinary and administrative users.
- [ ] Using only approved accounts and records, verify that users cannot access another user's data or actions outside their assigned permissions.
- [ ] Check that authorization is enforced on the server for pages, APIs, downloads, and state-changing actions, not only hidden in the user interface.
- [ ] Review important business workflows for unauthorized changes to amounts, ownership, approval steps, and transaction state using safe test data.
- [ ] Check protections for state-changing actions, including cross-site request forgery where applicable.

## 6. Input, output, and files

- [ ] Review validation and output handling for forms, APIs, search, imports, and user-generated content.
- [ ] Review protection against injection and cross-site scripting using approved methods and non-destructive test inputs.
- [ ] Review file upload restrictions, storage location, access rules, and safe handling of uploaded content.
- [ ] Check error messages and logs for unnecessary exposure of sensitive information.

## 7. Application, hosting, and dependencies

- [ ] Review configuration and secret management; check that credentials, private keys, and configuration backups are not exposed.
- [ ] Review patching and supported versions for the application, frameworks, libraries, and server components. Assess the effect of relevant advisories on actual deployed versions.
- [ ] Review access controls for hosting, databases, storage, administrative interfaces, CI/CD, and cloud resources within scope.
- [ ] Review least privilege, service account use, security configuration, network exposure, and change management with the responsible owner.
- [ ] Review backup protection and restoration testing where the engagement includes operational controls.

## 8. Logging, monitoring, and response

- [ ] Check that relevant authentication, authorization, configuration, and administrative events are logged without unnecessarily storing secrets or personal data.
- [ ] Confirm the owner can detect and investigate significant events, and that alert ownership and escalation contacts are defined.
- [ ] Review log access controls, retention, time synchronization, and incident response procedures if these areas are in scope.

## 9. Evidence, reporting, and retesting

- [ ] Record the date, exact in-scope asset, account role, observed behavior, and a minimal, safe reproduction description for each finding.
- [ ] Remove secrets, tokens, cookie values, and unnecessary personal information from evidence; store and share evidence only through agreed access-controlled channels.
- [ ] Assign severity based on likelihood and impact, explain the reasoning, and separate verified issues from observations and untested hypotheses.
- [ ] Record affected assets, recommendations, responsible owner, target date, and remediation status in the report.
- [ ] Record the retest date, environment, steps, evidence, and result. Mark a finding resolved only when its fix has been verified.
- [ ] Summarize coverage, exclusions, limitations, and remaining risks; do not claim a website is fully secure.

## Further reading

- [OWASP Web Security Testing Guide](https://owasp.org/projects/web-security-testing-guide?tab=main) for test areas and methods.
- [OWASP Application Security Verification Standard](https://asvs.owasp.org/) for security requirements and verification.

This checklist is an original aid informed by these references; completing it alone does not certify OWASP compliance.
