<img width="200" alt="Aster" src="https://raw.githubusercontent.com/Aster-Privacy/.github/main/profile/aster_logo.png" />

# Aster Security Policy

## Reporting a vulnerability

**Don't open a public GitHub issue for a security vulnerability.**

Send your report to security@astermail.org, or submit it through our vulnerability disclosure program on Bugcrowd: https://bugcrowd.com/engagements/aster-privacy-vdpc

We acknowledge reports within 48 hours, prioritize fixes by severity, and keep you updated until the issue is resolved.

## Scope

This policy covers all Aster products and infrastructure:

- Aster Mail (astermail.org)
- All repositories under github.com/Aster-Privacy

## Safe harbor

We don't pursue legal action against researchers who:

- Report vulnerabilities in good faith
- Don't access, modify, or exfiltrate user data
- Don't disrupt service availability or degrade the user experience
- Give us a reasonable amount of time to respond before public disclosure

## Encryption architecture

`aster-send` protects mail with TLS while it is in transit to the SMTP server. Mail sent this way is not end-to-end encrypted, so the SMTP server can read it. On Aster's servers, it is stored with zero-access encryption.

| Channel | Protection |
|---|---|
| `aster-send` to the SMTP server | STARTTLS by default, with certificate verification |
| Mail stored on Aster's servers | Zero-access encryption |

For the encryption that the Aster apps use, see the [Aster Mail security policy](https://github.com/Aster-Privacy/Aster-Mail/blob/main/SECURITY.md).

## Coordinated disclosure

We follow coordinated disclosure. Give us adequate time to patch a vulnerability before you publish it. If you would like public credit, say so in your report.

## Acknowledgments

We thank the researchers who help keep Aster secure. Credited disclosures are listed here as we receive them.
