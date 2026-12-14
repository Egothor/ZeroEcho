# Applications

ZeroEcho applications range from a full certificate authority to focused
command-line utilities. Applications that need cryptography use the shared
algorithm suite and SDK from the [framework](../developer/index.md).

## The certificate authority (flagship)

The largest application is a complete, API‑first **certificate authority** —
issuing and managing X.509 certificates at scale, with authorities and issuer
generations, certificate profiles, requests and issuance, revocation and status
objects (CRL, delta CRL, OCSP), publication, ACME automation, role‑based access
control, approvals, break‑glass, and a verifiable audit trail. It comprises the
PKI domain and persistence, an HTTP server, a command‑line client, and a web
console.

Guides:

- [Concepts](../overview/concepts.md) — the vocabulary of the certificate authority.
- [Deployment](../deployment/index.md) — install and run it in containers.
- [Administration](../admin/index.md) — operate authorities, issuance, and access.
- [Using certificates](../user/index.md) — request and manage certificates.

## Focused utilities

The main `zeroecho` application also provides focused utilities for image
processing, content protection and key management.

- **Image steganography and carrier assessment** — embed and extract opaque
  binary payloads, inspect PNG and JPEG structure, or measure image changes
  with [`zeroecho stegano`](../reference/image-steganography.md). The separate
  [JPEG EXIF covert channel](../developer/ext-module.md#covert-jpeg-exif-channel)
  uses metadata slots.
- **Content protection** — authenticated encryption and packaging of arbitrary
  content, including post‑quantum key establishment for the content key.
- **Key‑management tooling** — generating, storing, and using keys through the
  protected keyring and the SDK.

For application development, see the [framework guide](../developer/index.md)
and [Working with cryptography](../developer/cryptography.md).

!!! note "One framework, many shapes"
    Whether an application issues millions of certificates or hides a few bytes in
    an image, it uses the same underlying cryptography. That shared foundation —
    classic and post‑quantum, under one API — is the point of ZeroEcho.
