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

package com.google.mbs.adapters;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;

import com.google.mbs.domain.CertificateOrPublicKey;
import com.google.mbs.domain.KeyPairMaterialFactory.KeyPairMaterial;
import com.google.mbs.domain.SelfSignedCertificate;
import com.google.mbs.domain.ValidityPeriod;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Instant;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

@RunWith(JUnit4.class)
public class KeyOnlyFactoryTest {

  private static final SelfSignedCertificate PARAMS =
      new SelfSignedCertificate(
          0,
          new ValidityPeriod(
              Instant.parse("1930-01-01T00:00:00Z"), Instant.parse("1930-02-01T00:00:00Z")));

  @Test
  public void generate_returnsSuppliedKeyPairWithoutCertificate() throws Exception {
    KeyPair keyPair = KeyPairGenerator.getInstance("X25519").generateKeyPair();
    KeyOnlyFactory factory = new KeyOnlyFactory(() -> keyPair);

    KeyPairMaterial result = factory.generate(PARAMS);

    assertFalse(factory.generatesCertificate());
    assertEquals(
        new CertificateOrPublicKey.BarePublicKey(keyPair.getPublic(), PARAMS.validityPeriod()),
        result.certificateOrPublicKey());
    assertThrows(IllegalStateException.class, result::certificate);
    assertSame(keyPair.getPrivate(), result.privateKey());
  }
}
