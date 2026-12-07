/*
 * Copyright 2026 Google LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.google.mbs.domain;

import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.util.Objects;

/**
 * A bundle containing a {@link PrivateKey}, its {@link AttestationToken}, and either a self-signed
 * {@link X509Certificate} or, for keys kept without a certificate, the bare {@link PublicKey}.
 *
 * @param certificateOrPublicKey self-signed certificate, or the public key of a bundle without one
 * @param privateKey private key matching the public key
 * @param attestationToken attestation bound to the public key
 */
public record SelfSignedBundle(
    CertificateOrPublicKey certificateOrPublicKey,
    PrivateKey privateKey,
    AttestationToken attestationToken) {

  public SelfSignedBundle {
    Objects.requireNonNull(certificateOrPublicKey);
    Objects.requireNonNull(privateKey);
    Objects.requireNonNull(attestationToken);
  }

  /** Creates a bundle with a self-signed certificate. */
  public SelfSignedBundle(
      X509Certificate certificate, PrivateKey privateKey, AttestationToken attestationToken) {
    this(new CertificateOrPublicKey.Certificate(certificate), privateKey, attestationToken);
  }

  /** Returns whether this bundle has a certificate. */
  public boolean hasCertificate() {
    return certificateOrPublicKey instanceof CertificateOrPublicKey.Certificate;
  }

  /**
   * Returns the self-signed certificate.
   *
   * @throws IllegalStateException if this bundle has no certificate; see {@link #hasCertificate()}
   */
  public X509Certificate certificate() {
    if (certificateOrPublicKey instanceof CertificateOrPublicKey.Certificate holder) {
      return holder.certificate();
    }
    throw new IllegalStateException("This bundle has no certificate");
  }

  /**
   * Returns the bare public key with its validity period.
   *
   * @throws IllegalStateException if this bundle has a certificate; see {@link #hasCertificate()}
   */
  public CertificateOrPublicKey.BarePublicKey barePublicKey() {
    if (certificateOrPublicKey instanceof CertificateOrPublicKey.BarePublicKey barePublicKey) {
      return barePublicKey;
    }
    throw new IllegalStateException("This bundle has a certificate");
  }
}
