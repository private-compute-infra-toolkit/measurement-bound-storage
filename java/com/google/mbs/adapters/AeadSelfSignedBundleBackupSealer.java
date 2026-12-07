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

import com.google.common.annotations.VisibleForTesting;
import com.google.common.flogger.FluentLogger;
import com.google.crypto.tink.AccessesPartialKey;
import com.google.crypto.tink.Aead;
import com.google.crypto.tink.InsecureSecretKeyAccess;
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.RegistryConfiguration;
import com.google.crypto.tink.aead.AeadConfig;
import com.google.crypto.tink.aead.AesGcmKey;
import com.google.crypto.tink.aead.PredefinedAeadParameters;
import com.google.crypto.tink.util.SecretBytes;
import com.google.mbs.domain.AttestationToken;
import com.google.mbs.domain.BackupCorruptedException;
import com.google.mbs.domain.CertificateCodec;
import com.google.mbs.domain.CertificateOrPublicKey;
import com.google.mbs.domain.KmsClientInterface;
import com.google.mbs.domain.KmsException;
import com.google.mbs.domain.KmsGeneratedKey;
import com.google.mbs.domain.SelfSignedBundle;
import com.google.mbs.domain.SelfSignedBundleBackup;
import com.google.mbs.domain.SelfSignedBundleBackupSealer;
import com.google.mbs.domain.ValidityPeriod;
import com.google.mbs.qualifier.KmsKeyArn;
import jakarta.inject.Inject;
import java.io.IOException;
import java.io.StringReader;
import java.io.StringWriter;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.List;
import java.util.Objects;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;

public class AeadSelfSignedBundleBackupSealer implements SelfSignedBundleBackupSealer {

  private static final FluentLogger logger = FluentLogger.forEnclosingClass();
  private static final int ASSOCIATED_DATA_VERSION = 1;
  private static final String PUBLIC_KEY_PEM_HEADER = "-----BEGIN PUBLIC KEY-----";
  private static final String NOT_BEFORE_LABEL = "# Not Before: ";
  private static final String NOT_AFTER_LABEL = "# Not After: ";

  static {
    if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
      Security.addProvider(new BouncyCastleProvider());
    }
    try {
      AeadConfig.register();
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("Tink AEAD registration failed", e);
    }
  }

  private final KmsClientInterface kmsClient;
  private final String kmsKeyArn;
  private final CertificateCodec certificateCodec;

  @Inject
  AeadSelfSignedBundleBackupSealer(
      KmsClientInterface kmsClient,
      @KmsKeyArn String kmsKeyArn,
      CertificateCodec certificateCodec) {
    this.kmsClient = Objects.requireNonNull(kmsClient);
    this.kmsKeyArn = Objects.requireNonNull(kmsKeyArn);
    this.certificateCodec = Objects.requireNonNull(certificateCodec);
  }

  @Override
  public SelfSignedBundleBackup seal(SelfSignedBundle bundle) throws KmsException {
    byte[] publicBytes =
        bundle.hasCertificate()
            ? certificateCodec.toBytes(bundle.certificate())
            : encodePublicKeyWithValidityPeriod(bundle.barePublicKey());
    byte[] attestationDocBytes = bundle.attestationToken().getBytes();
    KmsGeneratedKey dataKey = kmsClient.generateDataKey(kmsKeyArn);
    byte[] aeadEncryptedPrivateKey;
    try {
      aeadEncryptedPrivateKey =
          getAead(dataKey.plaintext())
              .encrypt(
                  bundle.privateKey().getEncoded(),
                  buildAssociatedData(publicBytes, attestationDocBytes));
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("Failed to encrypt private key", e);
    }
    return new SelfSignedBundleBackup(
        publicBytes, dataKey.ciphertext(), aeadEncryptedPrivateKey, attestationDocBytes);
  }

  @Override
  public SelfSignedBundle unseal(SelfSignedBundleBackup backup)
      throws KmsException, BackupCorruptedException {
    byte[] dataKey = kmsClient.decrypt(backup.kmsEncryptedDataKey(), kmsKeyArn);
    AttestationToken token = AttestationToken.fromBytes(backup.attestationDocBytes());
    return isBarePublicKey(backup.certBytes())
        ? unsealPublicKeyBundle(backup, dataKey, token)
        : unsealCertificateBundle(backup, dataKey, token);
  }

  /** Unseals a bundle stored with a certificate. The private key must sign for the certificate. */
  private SelfSignedBundle unsealCertificateBundle(
      SelfSignedBundleBackup backup, byte[] dataKey, AttestationToken token)
      throws BackupCorruptedException {
    X509Certificate certificate;
    PrivateKey privateKey;
    try {
      byte[] decryptedPrivateKeyBytes = decryptPrivateKey(backup, dataKey);
      certificate = certificateCodec.toCertificate(backup.certBytes());
      privateKey =
          parsePrivateKey(decryptedPrivateKeyBytes, certificate.getPublicKey().getAlgorithm());
    } catch (GeneralSecurityException | IllegalArgumentException e) {
      throw new BackupCorruptedException("Key material could not be decoded", e);
    }

    if (!isKeyMatchingCertificate(certificate, privateKey)) {
      throw new BackupCorruptedException("Private key does not match certificate");
    }
    return new SelfSignedBundle(certificate, privateKey, token);
  }

  /**
   * Unseals a bundle stored without a certificate.
   *
   * <p>Without a certificate there is no signature to check the key pair with, and the key may not
   * be able to sign at all. The private key is tied to the stored public key by the AEAD associated
   * data alone, so backups encrypted without associated data are rejected. The validity period is
   * stored with the public key, so the associated data ties it to the private key as well.
   */
  private static SelfSignedBundle unsealPublicKeyBundle(
      SelfSignedBundleBackup backup, byte[] dataKey, AttestationToken token)
      throws BackupCorruptedException {
    try {
      byte[] privateKeyBytes =
          getAead(dataKey)
              .decrypt(
                  backup.aeadEncryptedPrivateKey(),
                  buildAssociatedData(backup.certBytes(), backup.attestationDocBytes()));
      KeyPair keyPair = decodeKeyPair(backup.certBytes(), privateKeyBytes);
      return new SelfSignedBundle(
          new CertificateOrPublicKey.BarePublicKey(
              keyPair.getPublic(), decodeValidityPeriod(backup.certBytes())),
          keyPair.getPrivate(),
          token);
    } catch (GeneralSecurityException
        | IOException
        | IllegalArgumentException
        | IllegalStateException e) {
      throw new BackupCorruptedException("Key material could not be decoded", e);
    }
  }

  private static boolean isBarePublicKey(byte[] publicBytes) {
    return new String(publicBytes, StandardCharsets.US_ASCII).startsWith(PUBLIC_KEY_PEM_HEADER);
  }

  /**
   * Encodes the public key of a bundle without a certificate as a {@code PUBLIC KEY} PEM, followed
   * by its validity period on two text lines. Tools that read PEM ignore text outside the PEM
   * block.
   */
  private static byte[] encodePublicKeyWithValidityPeriod(
      CertificateOrPublicKey.BarePublicKey barePublicKey) {
    StringWriter pem = new StringWriter();
    try (JcaPEMWriter pemWriter = new JcaPEMWriter(pem)) {
      pemWriter.writeObject(barePublicKey.publicKey());
    } catch (IOException e) {
      throw new IllegalArgumentException("Public key cannot be encoded", e);
    }
    ValidityPeriod validityPeriod = barePublicKey.validityPeriod();
    pem.append(NOT_BEFORE_LABEL).append(validityPeriod.notBefore().toString()).append('\n');
    pem.append(NOT_AFTER_LABEL).append(validityPeriod.notAfter().toString()).append('\n');
    return pem.toString().getBytes(StandardCharsets.UTF_8);
  }

  /** Decodes the validity period stored after the PEM block of a bare public key. */
  private static ValidityPeriod decodeValidityPeriod(byte[] publicBytes) throws IOException {
    String text = new String(publicBytes, StandardCharsets.UTF_8);
    return new ValidityPeriod(
        decodeInstant(text, NOT_BEFORE_LABEL), decodeInstant(text, NOT_AFTER_LABEL));
  }

  private static Instant decodeInstant(String text, String label) throws IOException {
    List<String> values =
        text.lines()
            .filter(line -> line.startsWith(label))
            .map(line -> line.substring(label.length()))
            .toList();
    if (values.size() != 1) {
      throw new IOException("Expected one \"" + label.trim() + "\" line, found " + values.size());
    }
    try {
      return Instant.parse(values.get(0));
    } catch (DateTimeParseException e) {
      throw new IOException("Malformed \"" + label.trim() + "\" line", e);
    }
  }

  /**
   * Decodes a key pair stored without a certificate. The private key is parsed as a key of the
   * algorithm that the stored public key names.
   */
  private static KeyPair decodeKeyPair(byte[] publicBytes, byte[] privateKeyBytes)
      throws GeneralSecurityException, IOException {
    try (PEMParser pemParser =
        new PEMParser(new StringReader(new String(publicBytes, StandardCharsets.UTF_8)))) {
      if (!(pemParser.readObject() instanceof SubjectPublicKeyInfo publicKeyInfo)) {
        throw new IOException("Not a PUBLIC KEY PEM object");
      }
      PublicKey publicKey =
          new JcaPEMKeyConverter()
              .setProvider(BouncyCastleProvider.PROVIDER_NAME)
              .getPublicKey(publicKeyInfo);
      return new KeyPair(publicKey, parsePrivateKey(privateKeyBytes, publicKey.getAlgorithm()));
    }
  }

  @VisibleForTesting
  public static byte[] buildAssociatedData(byte[] publicBytes, byte[] attestationDocBytes) {
    // Modifying the associated data format will break decryption of keys encrypted with this
    // associated data format. If changes are needed, create new format and support both for
    // decryption.
    return ByteBuffer.allocate(3 * Integer.BYTES + publicBytes.length + attestationDocBytes.length)
        .putInt(ASSOCIATED_DATA_VERSION)
        .putInt(publicBytes.length)
        .put(publicBytes)
        .putInt(attestationDocBytes.length)
        .put(attestationDocBytes)
        .array();
  }

  private static byte[] decryptPrivateKey(SelfSignedBundleBackup backup, byte[] dataKey)
      throws GeneralSecurityException {
    Aead aead = getAead(dataKey);
    byte[] expectedAssociatedData =
        buildAssociatedData(backup.certBytes(), backup.attestationDocBytes());
    try {
      return aead.decrypt(backup.aeadEncryptedPrivateKey(), expectedAssociatedData);
    } catch (GeneralSecurityException e) {
      // Legacy backups created before associated data binding was introduced were encrypted
      // with empty associated data; retry without associated data for backward compatibility.
      logger.atInfo().log(
          "AEAD decryption with associated data failed; retrying with empty associated data for"
              + " legacy backup compatibility");
      return aead.decrypt(backup.aeadEncryptedPrivateKey(), new byte[0]);
    }
  }

  private static boolean isKeyMatchingCertificate(
      X509Certificate certificate, PrivateKey privateKey) {
    byte[] probe = "mbs-key-certificate-consistency-check".getBytes(StandardCharsets.UTF_8);
    try {
      Signature signer = Signature.getInstance(certificate.getSigAlgName());
      signer.initSign(privateKey);
      signer.update(probe);
      byte[] signature = signer.sign();

      Signature verifier = Signature.getInstance(certificate.getSigAlgName());
      verifier.initVerify(certificate.getPublicKey());
      verifier.update(probe);
      return verifier.verify(signature);
    } catch (GeneralSecurityException e) {
      logger.atSevere().withCause(e).log("Key and certificate consistency check failed");
      return false;
    }
  }

  private static PrivateKey parsePrivateKey(byte[] privateKeyBytes, String algorithm)
      throws GeneralSecurityException {
    KeyFactory keyFactory = KeyFactory.getInstance(algorithm, BouncyCastleProvider.PROVIDER_NAME);
    PKCS8EncodedKeySpec privateKeySpec = new PKCS8EncodedKeySpec(privateKeyBytes);
    return keyFactory.generatePrivate(privateKeySpec);
  }

  @VisibleForTesting
  @AccessesPartialKey
  static Aead getAead(byte[] key) throws GeneralSecurityException {
    if (key.length != 32) {
      throw new GeneralSecurityException("Invalid key size. Expected 32 bytes for AES-256-GCM.");
    }
    AesGcmKey aesGcmKey =
        AesGcmKey.builder()
            .setParameters(PredefinedAeadParameters.AES256_GCM)
            .setKeyBytes(SecretBytes.copyFrom(key, InsecureSecretKeyAccess.get()))
            .setIdRequirement(1)
            .build();
    KeysetHandle keysetHandle =
        KeysetHandle.newBuilder()
            .addEntry(KeysetHandle.importKey(aesGcmKey).withFixedId(1).makePrimary())
            .build();
    return keysetHandle.getPrimitive(RegistryConfiguration.get(), Aead.class);
  }
}
