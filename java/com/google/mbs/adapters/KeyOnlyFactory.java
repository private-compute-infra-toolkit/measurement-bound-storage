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

import com.google.mbs.domain.CertificateOrPublicKey;
import com.google.mbs.domain.KeyPairMaterialFactory;
import com.google.mbs.domain.SelfSignedCertificate;
import java.security.KeyPair;
import java.util.Objects;
import java.util.function.Supplier;

/**
 * {@link KeyPairMaterialFactory} that generates a key pair and no certificate.
 *
 * <p>Bind it to keep a key in MBS that has no certificate, including keys that cannot sign, such as
 * X25519. The key pair comes from the supplier, which is called once per generated epoch. It must
 * have the standard encodings (an X.509 {@code SubjectPublicKeyInfo} public key and a PKCS#8
 * private key) of an algorithm that BouncyCastle can decode. This is not checked when the key pair
 * is generated: any other key pair cannot be loaded back from storage. The validity period of the
 * epoch is taken from the certificates config when the key is generated and stored with the public
 * key. Later edits to the config do not change it.
 */
public final class KeyOnlyFactory implements KeyPairMaterialFactory {

  private final Supplier<KeyPair> keyPairSupplier;

  public KeyOnlyFactory(Supplier<KeyPair> keyPairSupplier) {
    this.keyPairSupplier = Objects.requireNonNull(keyPairSupplier);
  }

  @Override
  public boolean generatesCertificate() {
    return false;
  }

  /**
   * Returns the next key pair of the supplier, without a certificate.
   *
   * @param params parameters of the epoch. Only the validity period is used; the rest describes a
   *     certificate, and this factory generates none.
   */
  @Override
  public KeyPairMaterial generate(SelfSignedCertificate params) {
    KeyPair keyPair = keyPairSupplier.get();
    return new KeyPairMaterial(
        new CertificateOrPublicKey.BarePublicKey(keyPair.getPublic(), params.validityPeriod()),
        keyPair.getPrivate());
  }
}
