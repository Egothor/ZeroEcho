---
title: ZeroEcho — cryptography and PKI
hide:
  - navigation
  - toc
---

<div class="ze-home">
<section class="ze-hero" aria-labelledby="ze-intro">
  <img class="ze-hero-image" src="assets/zeroecho-archive.webp" alt="" width="1916" height="821" fetchpriority="high">
  <div class="ze-inner">
    <div class="ze-hero-copy">
      <p class="ze-overline">ZeroEcho · Cryptography &amp; PKI</p>
      <h1 id="ze-intro">Classic foundations.<br><span>Post-quantum horizons.</span></h1>
      <p class="ze-hero-lead">One framework for classic and post-quantum cryptography. Build with the Java SDK, protect your content, or deploy a certificate authority using Docker, Podman and Compose. A standalone CLI container supports scripts and CI.</p>
      <div class="ze-actions">
        <a class="ze-button ze-button-primary" href="developer/index.html">Explore the framework <span aria-hidden="true">→</span></a>
        <a class="ze-button" href="deployment/containers.html">Deploy with containers <span aria-hidden="true">→</span></a>
        <a class="ze-button" href="developer/javadoc.html">Read the API <span aria-hidden="true">↗</span></a>
      </div>
    </div>
    <div class="ze-hero-facts" aria-label="Platform at a glance">
      <div><strong>Classic + PQC</strong><span>Keys, signatures &amp; KEMs</span></div>
      <div><strong>X.509 &amp; PKI</strong><span>Certificates &amp; authority services</span></div>
      <div><strong>Java 25</strong><span>Modular framework &amp; SDK</span></div>
    </div>
  </div>
</section>

<section class="ze-section ze-inner" aria-labelledby="ze-paths-title">
  <div class="ze-section-heading">
    <div><h2 id="ze-paths-title">Find your way in.</h2><p>From the first API call to operating your own certificate authority.</p></div>
    <a href="overview/introduction.html">About ZeroEcho <span aria-hidden="true">→</span></a>
  </div>
  <div class="ze-paths">
    <a class="ze-path" href="developer/library.html">
      <span class="ze-path-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="m8 5-7 7 7 7 1.4-1.4L3.8 12l5.6-5.6L8 5Zm8 0-1.4 1.4 5.6 5.6-5.6 5.6L16 19l7-7-7-7ZM13 3 9 21h2l4-18h-2Z"/></svg></span>
      <h3>Build</h3><p>Discover algorithms, manage keys, sign, verify and encapsulate through a consistent Java API.</p><span class="ze-path-end">Library &amp; SDK <span aria-hidden="true">→</span></span>
    </a>
    <a class="ze-path" href="developer/crypto-primer.html">
      <span class="ze-path-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M3 3h8l1 1 1-1h8v17h-8l-1 1-1-1H3V3Zm2 2v13h5l1 .5V6l-1-1H5Zm14 0h-5l-1 1v12.5l1-.5h5V5Z"/></svg></span>
      <h3>Understand</h3><p>Learn what the cryptography protects, how the primitives fit together and where the limits are.</p><span class="ze-path-end">Cryptography primer <span aria-hidden="true">→</span></span>
    </a>
    <a class="ze-path" href="deployment/containers.html">
      <span class="ze-path-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="m12 2 9 4v6c0 5-5 8.5-9 10-4-1.5-9-5-9-10V6l9-4Zm0 2.2L5 7.3V12c0 3.6 3.8 6.5 7 7.8 3.2-1.3 7-4.2 7-7.8V7.3l-7-3.1Zm-1 10 5-5 1.4 1.4-6.4 6.4-4-4L8.4 11l2.6 3.2Z"/></svg></span>
      <h3>Operate</h3><p>Install the PKI server and console with Docker, Podman or Compose, then manage issuance and enrollment.</p><span class="ze-path-end">Container installation <span aria-hidden="true">→</span></span>
    </a>
    <a class="ze-path" href="developer/extending.html">
      <span class="ze-path-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M8 2H6v4H2v2h4v8H2v2h4v4h2v-4h8v4h2v-4h4v-2h-4V8h4V6h-4V2h-2v4H8V2Zm0 6h8v8H8V8Zm2 2v4h4v-4h-4Z"/></svg></span>
      <h3>Extend</h3><p>Connect storage, signing and cryptographic providers through explicit service-provider contracts.</p><span class="ze-path-end">Extension points <span aria-hidden="true">→</span></span>
    </a>
  </div>
</section>

<section class="ze-section ze-foundation" aria-labelledby="ze-foundation-title">
  <div class="ze-inner ze-foundation-grid">
    <div><h2 id="ze-foundation-title">One foundation.<br>More than one application.</h2><p>ZeroEcho starts with a cryptographic library. Applications build on it, from small utilities to a full certificate authority.</p></div>
    <div>
      <h3>Certificate authority</h3>
      <p>Issue and revoke X.509 certificates with configurable profiles and ACME enrollment. Publish revocation status through CRLs and OCSP, and manage issuer generations, approvals and audit records.</p>
      <p><a href="applications/index.html">Explore the applications →</a></p>
    </div>
    <div>
      <h3>Command-line tools</h3>
      <p>Encrypt and decrypt content, manage keys, work with signatures and digests, and run PKI operations. The CLI also supports JPEG EXIF covert channels, image steganography and carrier analysis.</p>
      <p><a href="reference/cli-reference.html">CLI reference →</a><br><a href="deployment/image-pki-cli.html">CLI container for scripts and CI →</a></p>
    </div>
  </div>
</section>

<section class="ze-api" aria-labelledby="ze-api-title">
  <div class="ze-inner">
    <div><h2 id="ze-api-title">Go straight to the source contracts.</h2><p>Generated Java documentation, organized by module.</p>
      <nav class="ze-module-links" aria-label="Java documentation by module"><a href="javadoc/lib/index.html">lib</a><a href="javadoc/ext/index.html">ext</a><a href="javadoc/pki/index.html">pki</a><a href="javadoc/pki-server/index.html">pki-server</a><a href="javadoc/app/index.html">app</a><a href="javadoc/api-spec/index.html">api-spec</a></nav>
    </div>
    <a class="ze-button" href="developer/javadoc.html">API reference guide <span aria-hidden="true">→</span></a>
  </div>
</section>
</div>
