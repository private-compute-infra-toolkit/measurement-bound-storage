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

import com.google.mbs.qualifier.AttestationUserData;
import jakarta.inject.Inject;
import java.security.PublicKey;
import java.util.Objects;

class SelfSignedBundleBackupGenerator {

  private final KeyPairMaterialFactory keyPairMaterialFactory;
  private final AttestationCollector attestationCollector;
  private final byte[] userDataBoundToAttestation;
  private final SelfSignedBundleBackupSealer backupSealer;

  @Inject
  SelfSignedBundleBackupGenerator(
      KeyPairMaterialFactory keyPairMaterialFactory,
      AttestationCollector attestationCollector,
      @AttestationUserData byte[] userDataBoundToAttestation,
      SelfSignedBundleBackupSealer backupSealer) {
    this.keyPairMaterialFactory = Objects.requireNonNull(keyPairMaterialFactory);
    this.attestationCollector = Objects.requireNonNull(attestationCollector);
    this.userDataBoundToAttestation = Objects.requireNonNull(userDataBoundToAttestation);
    this.backupSealer = Objects.requireNonNull(backupSealer);
  }

  /** Returns whether the bundles of this service are generated with certificates. */
  boolean generatesCertificate() {
    return keyPairMaterialFactory.generatesCertificate();
  }

  SelfSignedBundleBackup generate(SelfSignedCertificate certConfig) throws KmsException {
    KeyPairMaterialFactory.KeyPairMaterial generated = keyPairMaterialFactory.generate(certConfig);
    PublicKey publicKey = publicKeyOf(generated.certificateOrPublicKey());
    AttestationToken token =
        attestationCollector.collectBoundToPubkey(publicKey, userDataBoundToAttestation);
    return backupSealer.seal(
        new SelfSignedBundle(generated.certificateOrPublicKey(), generated.privateKey(), token));
  }

  private static PublicKey publicKeyOf(CertificateOrPublicKey certificateOrPublicKey) {
    if (certificateOrPublicKey instanceof CertificateOrPublicKey.Certificate holder) {
      return holder.certificate().getPublicKey();
    }
    if (certificateOrPublicKey instanceof CertificateOrPublicKey.BarePublicKey holder) {
      return holder.publicKey();
    }
    throw new IllegalStateException(
        "Unsupported CertificateOrPublicKey: " + certificateOrPublicKey.getClass().getName());
  }
}
