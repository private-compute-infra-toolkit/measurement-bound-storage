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
import java.security.cert.X509Certificate;
import java.util.Objects;

/**
 * Strategy for generating the key pair of a bundle and either its self-signed X.509 certificate or,
 * for a key kept without a certificate, nothing more than the key pair.
 */
public interface KeyPairMaterialFactory {

  /**
   * A generated private key with either its self-signed certificate or, when no certificate is
   * generated, its bare public key.
   *
   * @param certificateOrPublicKey generated self-signed certificate, or the generated public key
   *     when no certificate is generated
   * @param privateKey private key matching the public key
   */
  record KeyPairMaterial(CertificateOrPublicKey certificateOrPublicKey, PrivateKey privateKey) {
    public KeyPairMaterial {
      Objects.requireNonNull(certificateOrPublicKey);
      Objects.requireNonNull(privateKey);
    }

    /** Creates a result with a self-signed certificate. */
    public KeyPairMaterial(X509Certificate certificate, PrivateKey privateKey) {
      this(new CertificateOrPublicKey.Certificate(certificate), privateKey);
    }

    /**
     * Returns the self-signed certificate.
     *
     * @throws IllegalStateException if no certificate was generated
     */
    public X509Certificate certificate() {
      if (certificateOrPublicKey instanceof CertificateOrPublicKey.Certificate holder) {
        return holder.certificate();
      }
      throw new IllegalStateException("No certificate was generated");
    }
  }

  class KeyPairMaterialFactoryException extends RuntimeException {
    public KeyPairMaterialFactoryException(String message, Throwable cause) {
      super(message, cause);
    }
  }

  /**
   * Generates a private key and either its certificate or its bare public key.
   *
   * @param params epoch to generate for, with its validity period: that of the certificate, or the
   *     one kept with the bare public key.
   * @return The private key with its certificate or bare public key.
   * @throws RuntimeException if generation fails.
   */
  KeyPairMaterial generate(SelfSignedCertificate params);

  /**
   * Returns whether this factory generates certificates: {@code true} if {@link #generate} returns
   * a certificate, {@code false} if it returns a bare public key.
   *
   * <p>Cross-signed certificates cannot be configured for a service whose factory does not.
   */
  boolean generatesCertificate();
}
