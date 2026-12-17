// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.mpl;

import java.util.Map;
import java.util.function.Supplier;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.PartitionSelector;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.CustomComponentResource;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.KeyringResource;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.Resource;
import software.amazon.cryptography.materialproviders.CryptographicMaterialsManager;
import software.amazon.cryptography.materialproviders.DecryptMaterialsRequest;
import software.amazon.cryptography.materialproviders.DecryptMaterialsResponse;
import software.amazon.cryptography.materialproviders.GetEncryptionMaterialsRequest;
import software.amazon.cryptography.materialproviders.GetEncryptionMaterialsResponse;
import software.amazon.cryptography.materialproviders.Keyring;
import software.amazon.cryptography.materialproviders.OnDecryptRequest;
import software.amazon.cryptography.materialproviders.OnDecryptResponse;
import software.amazon.cryptography.materialproviders.OnEncryptRequest;
import software.amazon.cryptography.materialproviders.OnEncryptResponse;
import software.amazon.cryptography.materialproviders.exceptions.NoMatchingDataKeyException;

/**
 * Converts what a component the caller implemented throws, at the call where the DB-ESDK hands
 * control to it. Only there does the DB-ESDK know that an exception came from the caller's code and
 * which component threw it. The conversion rules are {@link MplFailures#fromCallersComponent}. The
 * MPL and StructuredEncryption pass a DB-ESDK exception through, so the converted exception reaches
 * the caller as it is.
 *
 * <p>A keyring's or materials manager's {@link NoMatchingDataKeyException} passes unconverted, so
 * that StructuredEncryption and the DB-ESDK classify the decrypt-materials failure by its attempts,
 * as they do for the MPL's own.
 */
public final class CallerComponents {

  private static final String MATERIAL_PROVIDERS_PACKAGE =
      "software.amazon.cryptography.materialproviders.";

  private CallerComponents() {}

  /**
   * Returns {@code keyring} itself when it is one of the MPL's keyrings, and otherwise a keyring
   * that calls it and converts what it throws.
   */
  public static Keyring keyring(Keyring keyring) {
    return isMaterialProvidersClass(keyring) ? keyring : new CallersKeyring(keyring);
  }

  /**
   * Returns {@code materialsManager} itself when it is one of the MPL's, and otherwise a materials
   * manager that calls it and converts what it throws.
   */
  public static CryptographicMaterialsManager materialsManager(
      CryptographicMaterialsManager materialsManager) {
    return isMaterialProvidersClass(materialsManager)
        ? materialsManager
        : new CallersMaterialsManager(materialsManager);
  }

  // The MPL's own classes throw only MPL exceptions, which the usual conversions handle.
  static boolean isMaterialProvidersClass(Object component) {
    return component.getClass().getName().startsWith(MATERIAL_PROVIDERS_PACKAGE);
  }

  /**
   * A component the DB-ESDK has no resource type for, named by its class, as the MPL names a
   * keyring.
   */
  static CustomComponentResource resourceOf(Object component) {
    return CustomComponentResource.of(component.getClass().getName());
  }

  /**
   * Calls the caller's partition selector and converts what it throws, naming {@code table}, whose
   * configuration holds the selector, as the resource.
   */
  public static int partitionNumber(
      PartitionSelector selector,
      Map<String, AttributeValue> item,
      int numberOfPartitions,
      String logicalTableName,
      Resource table) {
    try {
      return selector.partitionNumber(item, numberOfPartitions, logicalTableName);
    } catch (RuntimeException failure) {
      throw MplFailures.fromCallersComponent(failure, table);
    }
  }

  // Runs a call into a caller's component and converts what it throws.
  static <T> T call(Supplier<T> call, Resource component) {
    try {
      return call.get();
    } catch (RuntimeException failure) {
      throw MplFailures.fromCallersComponent(failure, component);
    }
  }

  private static <T> T materialsCall(Supplier<T> call, Resource component) {
    try {
      return call.get();
    } catch (NoMatchingDataKeyException attempts) {
      throw attempts;
    } catch (RuntimeException failure) {
      throw MplFailures.fromCallersComponent(failure, component);
    }
  }

  private static final class CallersKeyring implements Keyring {

    private final Keyring delegate;
    private final KeyringResource resource;

    CallersKeyring(Keyring delegate) {
      this.delegate = delegate;
      // The Keyring interface has no name, so a keyring is named by its class, as the MPL names
      // one.
      this.resource = KeyringResource.of(delegate.getClass().getName());
    }

    @Override
    public OnEncryptResponse onEncrypt(OnEncryptRequest request) {
      return materialsCall(() -> delegate.onEncrypt(request), resource);
    }

    @Override
    public OnDecryptResponse onDecrypt(OnDecryptRequest request) {
      return materialsCall(() -> delegate.onDecrypt(request), resource);
    }
  }

  private static final class CallersMaterialsManager implements CryptographicMaterialsManager {

    private final CryptographicMaterialsManager delegate;
    private final CustomComponentResource resource;

    CallersMaterialsManager(CryptographicMaterialsManager delegate) {
      this.delegate = delegate;
      this.resource = resourceOf(delegate);
    }

    @Override
    public GetEncryptionMaterialsResponse getEncryptionMaterials(
        GetEncryptionMaterialsRequest request) {
      return materialsCall(() -> delegate.getEncryptionMaterials(request), resource);
    }

    @Override
    public DecryptMaterialsResponse decryptMaterials(DecryptMaterialsRequest request) {
      return materialsCall(() -> delegate.decryptMaterials(request), resource);
    }
  }
}
