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

import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.util.Objects;

/**
 * The public half of a bundle: a self-signed X.509 certificate, or a bare public key.
 *
 * <p>The validity period of a certificate is read from the certificate itself. Only a bare public
 * key carries a validity period here.
 */
public sealed interface CertificateOrPublicKey {

  /** A self-signed X.509 certificate. */
  record Certificate(X509Certificate certificate) implements CertificateOrPublicKey {
    public Certificate {
      Objects.requireNonNull(certificate);
    }
  }

  /**
   * A public key that has no certificate, with its validity period.
   *
   * @param publicKey the public key
   * @param validityPeriod validity period of the key. It is taken from the {@link
   *     CertificatesConfig} when the key is generated, then stored with the public key and bound to
   *     the private key. Later edits to the config do not change it.
   */
  record BarePublicKey(PublicKey publicKey, ValidityPeriod validityPeriod)
      implements CertificateOrPublicKey {
    public BarePublicKey {
      Objects.requireNonNull(publicKey);
      Objects.requireNonNull(validityPeriod);
    }
  }
}
