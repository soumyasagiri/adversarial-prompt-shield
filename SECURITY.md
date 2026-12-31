# Security policy

## Report a problem privately

Please do not open a public issue for a security problem. Use GitHub's private form instead:

**[Report a vulnerability](https://github.com/soumyasagiri/adversarial-prompt-shield/security/advisories/new)**

Please include:

- the version or commit you used
- the steps, or a small example, that show the problem
- what an attacker could do with it

Do not send real passwords, keys or customer data. Replace them with made-up values.

## What to expect

One person maintains this project, so there is no guaranteed response time. Confirmed problems will be fixed on `main` and described in a security advisory. You will be credited unless you ask not to be.

## Supported versions

Only the latest version on `main` gets security fixes.

## What counts as a security problem

- a POST request that the documentation says is scanned reaches your app without being scanned
- input that crashes the service or makes a check extremely slow
- input that makes the library run code

These are not security problems, so please open a normal issue:

- a new wording that scores below the threshold. The README explains that [bypasses exist](README.md#known-limitations--read-before-deploying), and new examples are welcome
- a harmless prompt that is flagged
