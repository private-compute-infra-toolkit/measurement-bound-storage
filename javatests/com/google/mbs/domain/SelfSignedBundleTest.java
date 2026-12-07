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

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.mockito.Mockito.mock;

import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.time.Instant;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

@RunWith(JUnit4.class)
public class SelfSignedBundleTest {

  private static final AttestationToken TOKEN =
      AttestationToken.fromBytes("attestation-doc".getBytes(StandardCharsets.UTF_8));
  private static final ValidityPeriod VALIDITY =
      new ValidityPeriod(
          Instant.parse("1930-01-01T00:00:00Z"), Instant.parse("1930-02-01T00:00:00Z"));

  private final X509Certificate certificate = mock(X509Certificate.class);
  private final PublicKey publicKey = mock(PublicKey.class);
  private final PrivateKey privateKey = mock(PrivateKey.class);

  @Test
  public void withCertificate_exposesCertificateAndHasNoBarePublicKey() {
    SelfSignedBundle bundle = new SelfSignedBundle(certificate, privateKey, TOKEN);

    assertTrue(bundle.hasCertificate());
    assertSame(certificate, bundle.certificate());
    assertThrows(IllegalStateException.class, bundle::barePublicKey);
    assertSame(privateKey, bundle.privateKey());
  }

  @Test
  public void withoutCertificate_exposesBarePublicKey() {
    CertificateOrPublicKey.BarePublicKey barePublicKey =
        new CertificateOrPublicKey.BarePublicKey(publicKey, VALIDITY);
    SelfSignedBundle bundle = new SelfSignedBundle(barePublicKey, privateKey, TOKEN);

    assertFalse(bundle.hasCertificate());
    assertThrows(IllegalStateException.class, bundle::certificate);
    assertSame(barePublicKey, bundle.barePublicKey());
    assertSame(privateKey, bundle.privateKey());
  }
}
