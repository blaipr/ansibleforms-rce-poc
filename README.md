# AnsibleForms ≤ 6.2.0 - Unauthenticated RCE

[AnsibleForms](https://github.com/ansibleforms/ansibleforms) is a web application that provides self-service forms for Ansible automations. Two vulnerabilities in AnsibleForms ≤ 6.2.0 chain into **unauthenticated remote code execution** on a host running the application.

| # | Advisory | CVE | Severity | CWE |
|---|----------|-----|----------|-----|
| 1 | [GHSA-g27f-cjvv-42rf](https://github.com/ansibleforms/ansibleforms/security/advisories/GHSA-g27f-cjvv-42rf) | [CVE-2026-73969](https://www.cve.org/CVERecord?id=CVE-2026-73969) | Critical (9.8) | CWE-798 |
| 2 | [GHSA-56pr-p4x6-mwm6](https://github.com/ansibleforms/ansibleforms/security/advisories/GHSA-56pr-p4x6-mwm6) | [CVE-2026-73968](https://www.cve.org/CVERecord?id=CVE-2026-73968) | High (7.2) | CWE-78 |

## Vulnerabilities

### 1. Authentication bypass via hard-coded JWT secret (Critical)

The JWT signing secret falls back to a hard-coded default when `ACCESS_TOKEN_SECRET` is not set.
The token is trusted without database re-validation, so an attacker can forge a valid admin token from the public source code.

- **File:** `server/config/auth.config.js` - hard-coded fallback secret
- **File:** `server/src/auth/auth_jwt.js` - no DB lookup on token validation
- **File:** `server/src/lib/middleware.js` - roles/options read from token claims

### 2. OS command injection in git operations (High)

Repository operations interpolate user-supplied values (`uri`, `branch`, `name`, hostname) directly into shell commands executed with `spawn(..., {shell: true})`. Shell metacharacters in any field execute arbitrary commands on the host.

- **File:** `server/src/models/repo.model.js` - unsanitized string interpolation
- **File:** `server/src/lib/cmd.js` - shell execution via spawn

## Attack chain

Vulnerabilities 1 and 2 chain together for an **unauthenticated RCE**:

```mermaid
sequenceDiagram
    participant A as Attacker
    participant AF as AnsibleForms

    A->>AF: Forge admin JWT with default secret (vuln 1)
    AF-->>A: Token accepted
    A->>AF: Create repo with shell metacharacters in branch (vuln 2)
    Note right of AF: Background clone executes injected command
    Note right of AF: Output stored in database
    A->>AF: Poll repository list API
    AF-->>A: Command output from database
```

The full chain requires no credentials, no user interaction, and no prior access to the target.
Any AnsibleForms instance reachable over the network, running a vulnerable version with the default configuration, is exploitable.

## Proof of Concept (PoC)

Forging an admin token and executing `id` on the target, in one Python script:

![Demo](demo.gif)

### What `poc.py` does

1. Forges an admin JWT signed with the hard-coded default secret.
2. Validates the token against the target's API.
3. Creates a new repository with shell metacharacters in the `branch` field.
4. The background clone executes the injected command and stores the output in the database.
5. Polls the repository list API to retrieve the command output from the application's own data layer.
6. Cleans up the repository record.

The entire chain operates through the API and leaves no traces on the target.

### Usage

Clone the repository and run `poc.py` against the target:

```bash
# Run 'id' on the target (default command)
python3 poc.py --url https://target:8443

# Run a specific command
python3 poc.py --url https://target:8443 --cmd "cat /etc/hostname"

# Use a custom JWT secret (if the target changed the default)
python3 poc.py --url https://target:8443 --secret "custom_secret"

# Use a pre-obtained valid token (skips JWT forging, e.g. via CVE-2026-73967 XSS)
python3 poc.py --url https://target:8443 --token "eyJ..."
```

## Remediation

- **Upgrade** to AnsibleForms 6.2.1 or later (all versions ≤ 6.2.0 are affected).
- **Set** `ACCESS_TOKEN_SECRET` to a strong random value (≥ 6.2.1 auto-generates one if unset).
- Restrict network access to the AnsibleForms management interface.

## Timeline

| Date | Event |
|------|-------|
| 2026-06-22 | Vulnerabilities reported via GitHub security advisories |
| 2026-06-22 | Patches submitted via GitHub security advisory forks |
| 2026-06-25 | Advisory published (GHSA-56pr-p4x6-mwm6) |
| 2026-06-26 | Advisory published (GHSA-g27f-cjvv-42rf) |
| 2026-07-07 | AnsibleForms 6.2.1 released with fixes |
| 2026-11-18 | CVE records published |

## Credits

Vulnerabilities discovered and reported by **Blai Peidro** ([@blaipr](https://github.com/blaipr)).   
Exploit code written by **Blai Peidro** ([@blaipr](https://github.com/blaipr)).

## Disclaimer

This proof of concept is provided for authorized security testing and educational purposes only. Use it only against systems you own or have explicit written permission to test. Unauthorized access to computer systems is illegal.
