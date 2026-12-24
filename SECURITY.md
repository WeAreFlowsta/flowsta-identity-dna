# Security Policy

## Reporting a vulnerability

Please do not open a public issue for a security problem. Report it privately in one of two ways:

- **GitHub:** open the **Security** tab of this repository and choose **Report a vulnerability**. Only you and we can see the report.
- **Email:** security@flowsta.com

Please include what you found, the version, the steps to reproduce it, and what it could lead to.

## What to expect

- We reply within five working days to say we have your report.
- We tell you what we found and when a fix is planned.
- Once a fix is released we publish a security advisory and credit you in it, unless you prefer not to be named.
- We do not run a bug bounty program and do not pay for reports.

## Please

- Test only with your own accounts, identities and devices.
- Do not access or change other people's data, and do not disrupt the live service.
- Give us time to release a fix before you publish.

## Supported Versions

| Version | Status | Support |
|---------|--------|---------|
| v1.2 | ✅ Production | Actively maintained |
| v1.1 | ⚠️ Deprecated | Security fixes only |
| v1.0 | ❌ End of Life | No support |

## Security Model

### Public by Design

The **Flowsta Identity DNA** stores data on a **public DHT** by design. This means:

- ✅ All data is **fully readable by anyone** on the DHT
- ✅ **No secrets** are stored (all sensitive data is in the [Private DNA](https://github.com/WeAreFlowsta/flowsta-private-dna))
- ✅ **Censorship-resistant** - Once published, data cannot be deleted

### What's Safe to Store

✅ **Safe** (designed to be public):
- W3C DIDs (Decentralized Identifiers)
- Profile pictures (avatars/identicons)
- Site membership records

❌ **Never Store** (use Private DNA instead):
- Email addresses or email hashes
- Display names
- Personal Identifiable Information (PII)
- Authentication credentials
- Recovery phrases

### Critical Security Fix (v1.2)

**Issue**: v1.0 and v1.1 stored `SHA-256(email)` on the public DHT, which was vulnerable to rainbow table attacks.

**Fix**: v1.2 completely removed `email_hash` and `display_name` from the public DHT schema.

**Status**: All production users migrated to v1.2.

## Known Security Considerations

### 1. DHT Data is Permanent

Once data is published to the DHT, it **cannot be fully deleted**. Other nodes may retain copies. Design accordingly:
- Only store data intended to be public
- Never store sensitive information (even hashed)
- Use the Private DNA for anything private

### 2. Profile Pictures

Profile pictures are stored as base64-encoded images (< 200KB). While public, this is by design:
- Users choose their own avatars
- Identicons are generated from public DIDs
- No PII is embedded in images

### 3. Agent Keys

Holochain agent keys (public keys) are visible on the DHT. This is expected and does not compromise security:
- They are designed to be public
- They're used for signing DHT operations
- Private keys are stored securely in Lair keystore

## Security Best Practices for Integrators

If you're integrating this DNA into your application:

### ✅ Do:
- Validate all data before storing on DHT
- Only store public information
- Use the Private DNA for sensitive data
- Implement rate limiting on write operations
- Monitor DHT for malicious patterns

### ❌ Don't:
- Store PII on the public DHT
- Hash emails and store them (still vulnerable)
- Embed secrets in profile pictures
- Trust DHT data without validation
- Use v1.0 or v1.1 (deprecated due to security issues)

## Vulnerability Examples

### High Severity
- Authentication bypass
- Ability to impersonate other users
- DOS attacks that prevent DHT operations
- Data injection attacks

### Medium Severity
- Information disclosure beyond public DHT design
- Validation bypass
- Improper error handling leaking internal state

### Low Severity
- Documentation errors
- Non-exploitable edge cases
- Performance issues without security impact

## Security Audit History

- **November 2025**: Internal review → Identified email_hash vulnerability → Fixed in v1.2
- **January 2026**: Production deployment review → Multi-node DHT security assessment

---

**Last Updated**: December 2026  
**Maintained by**: [Flowsta Security Team](https://flowsta.com)
