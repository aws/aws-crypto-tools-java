// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import software.amazon.awssdk.awscore.exception.AwsErrorDetails;
import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.awssdk.services.dynamodb.model.PutItemRequest;
import software.amazon.awssdk.services.dynamodb.model.QueryRequest;
import software.amazon.awssdk.services.dynamodb.model.QueryResponse;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.DynamoDbEncryptionException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidItemException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.UnsupportedRequestException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.VerificationFailedException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.SelectorContext;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor.DynamoDbItemEncryptor;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms.DynamoDbEncryptionTransforms;
import software.amazon.cryptography.materialproviders.Keyring;
import software.amazon.cryptography.materialproviders.OnDecryptRequest;
import software.amazon.cryptography.materialproviders.OnDecryptResponse;
import software.amazon.cryptography.materialproviders.OnEncryptRequest;
import software.amazon.cryptography.materialproviders.OnEncryptResponse;
import software.amazon.cryptography.materialproviders.keyrings.AesWrappingAlg;
import software.amazon.cryptography.materialproviders.keyrings.MultiKeyring;
import software.amazon.cryptography.materialproviders.keyrings.RawAesKeyring;

/**
 * Key material, plaintext, ciphertext, encryption-context values and item key values that the
 * library handles never reach an exception it throws: not its message, {@code toString}, accessors,
 * causes, suppressed exceptions or {@code failures()}, at any depth, as text, hex or Base64. Each
 * test drives recognizable values through one failure path. A secret that a dependency puts in its
 * own exception's message is a separate case: it is in the copied messages, but in no accessor and
 * in no message the library writes itself.
 */
class SecretsStayOutOfExceptionsTest {

  private static final String TABLE = "table";
  private static final String PARTITION_VALUE = "partition-7q9-secret";
  private static final String SORT_VALUE = "sort-7q9-secret";
  private static final String CONTEXT_VALUE = "context-7q9-secret";
  private static final String PLAINTEXT = "plaintext-7q9-secret";
  private static final String NUMBER_DIGITS = "271828182845";
  private static final byte[] WRAPPING_KEY =
      "wrapping-key-7q9-secret-32-bytes".getBytes(StandardCharsets.US_ASCII);
  private static final byte[] OTHER_WRAPPING_KEY =
      "another-key-7q9-secret-32-bytes!".getBytes(StandardCharsets.US_ASCII);
  private static final ItemEncryptionSchema SCHEMA =
      ItemEncryptionSchema.builder()
          .partitionKeyName("pk")
          .sortKeyName("sk")
          .signAndIncludePrimaryKeysInEncryptionContext(true)
          .signAndIncludeInEncryptionContext("context")
          .encryptAndSign("secret", "number")
          .build();

  private static Keyring rawAes(byte[] key) {
    return RawAesKeyring.builder()
        .keyNamespace("namespace")
        .keyName("name")
        .wrappingKey(key)
        .wrappingAlg(AesWrappingAlg.ALG_AES256_GCM_IV12_TAG16)
        .build();
  }

  private static DynamoDbItemEncryptor encryptor(Keyring keyring) {
    return DynamoDbItemEncryptor.builder()
        .logicalTableName(TABLE)
        .schema(SCHEMA)
        .keyring(keyring)
        .build();
  }

  private static Map<String, AttributeValue> item(String number) {
    return TestMaps.mapOf(
        "pk", AttributeValue.fromS(PARTITION_VALUE),
        "sk", AttributeValue.fromS(SORT_VALUE),
        "context", AttributeValue.fromS(CONTEXT_VALUE),
        "secret", AttributeValue.fromS(PLAINTEXT),
        "number", AttributeValue.fromN(number));
  }

  private static Map<String, AttributeValue> encrypted() {
    return encryptor(rawAes(WRAPPING_KEY)).encryptItem(item(NUMBER_DIGITS)).encryptedItem();
  }

  private static List<String> secretsOf(Map<String, AttributeValue> encryptedItem) {
    List<String> secrets =
        new ArrayList<>(
            Arrays.asList(PARTITION_VALUE, SORT_VALUE, CONTEXT_VALUE, PLAINTEXT, NUMBER_DIGITS));
    for (byte[] key : Arrays.asList(WRAPPING_KEY, OTHER_WRAPPING_KEY)) {
      addForms(secrets, key);
    }
    for (String name : Arrays.asList("secret", "number")) {
      AttributeValue stored = encryptedItem.get(name);
      if (stored != null && stored.b() != null) {
        addForms(secrets, stored.b().asByteArray());
      }
    }
    return secrets;
  }

  private static void addForms(List<String> secrets, byte[] value) {
    secrets.add(new String(value, StandardCharsets.ISO_8859_1));
    secrets.add(TestStrings.hex(value));
    secrets.add(TestStrings.hex(value).toUpperCase(Locale.ROOT));
    secrets.add(Base64.getEncoder().encodeToString(value));
  }

  // The secret digits follow the invalid character, so a message that shows the rest of the number
  // from that character on would show them.
  @Test
  void anInvalidCharacterDoesNotShowTheRestOfTheNumber() {
    assertNoSecret(
        secretsOf(Collections.emptyMap()),
        InvalidItemException.class,
        () -> encryptor(rawAes(WRAPPING_KEY)).encryptItem(item("1x" + NUMBER_DIGITS)));
  }

  @Test
  void anInvalidCharacterAfterTheDecimalPointDoesNotShowTheRestOfTheNumber() {
    assertNoSecret(
        secretsOf(Collections.emptyMap()),
        InvalidItemException.class,
        () -> encryptor(rawAes(WRAPPING_KEY)).encryptItem(item("1.5x" + NUMBER_DIGITS)));
  }

  @Test
  void anInvalidExponentDoesNotShowTheExponent() {
    List<String> secrets = secretsOf(Collections.emptyMap());
    secrets.add("'x'");
    assertNoSecret(
        secrets,
        InvalidItemException.class,
        () -> encryptor(rawAes(WRAPPING_KEY)).encryptItem(item("1e1x" + NUMBER_DIGITS)));
  }

  @Test
  void aNumberWithTooManyDigitsDoesNotShowTheNumber() {
    assertNoSecret(
        secretsOf(Collections.emptyMap()),
        InvalidItemException.class,
        () ->
            encryptor(rawAes(WRAPPING_KEY))
                .encryptItem(item(TestStrings.repeat(NUMBER_DIGITS, 4))));
  }

  @Test
  void aTamperedItemDoesNotShowItsValuesOrCiphertext() {
    Map<String, AttributeValue> stored = encrypted();
    Map<String, AttributeValue> tampered = new HashMap<>(stored);
    byte[] ciphertext = stored.get("secret").b().asByteArray();
    ciphertext[ciphertext.length - 1] ^= 1;
    tampered.put("secret", AttributeValue.fromB(SdkBytes.fromByteArray(ciphertext)));
    List<String> secrets = secretsOf(stored);
    addForms(secrets, ciphertext);

    assertNoSecret(
        secrets,
        VerificationFailedException.class,
        () -> encryptor(rawAes(WRAPPING_KEY)).decryptItem(tampered));
  }

  // A failed item in a Query response is named by its position, so its key values stay out.
  @Test
  void aTamperedItemInAQueryResponseIsNamedByPositionOnly() {
    Map<String, AttributeValue> stored = encrypted();
    Map<String, AttributeValue> tampered = new HashMap<>(stored);
    byte[] ciphertext = stored.get("secret").b().asByteArray();
    ciphertext[ciphertext.length - 1] ^= 1;
    tampered.put("secret", AttributeValue.fromB(SdkBytes.fromByteArray(ciphertext)));
    List<String> secrets = secretsOf(stored);
    addForms(secrets, ciphertext);
    DynamoDbEncryptionTransforms transforms =
        DynamoDbEncryptionTransforms.builder()
            .tableConfigs(
                DynamoDbTableEncryptionConfig.builder()
                    .tableName(TABLE)
                    .schema(SCHEMA)
                    .keyring(rawAes(WRAPPING_KEY))
                    .build())
            .build();

    String message =
        assertNoSecret(
            secrets,
            VerificationFailedException.class,
            () ->
                transforms.queryOutputTransform(
                    QueryRequest.builder().tableName(TABLE).build(),
                    QueryResponse.builder().items(Arrays.asList(stored, tampered)).build()));
    assertTrue(
        message.startsWith("Failed to decrypt item at index 1 of the Query response: "), message);
  }

  @Test
  void aWrongWrappingKeyDoesNotShowEitherKey() {
    Map<String, AttributeValue> stored = encrypted();
    assertNoSecret(
        secretsOf(stored),
        VerificationFailedException.class,
        () -> encryptor(rawAes(OTHER_WRAPPING_KEY)).decryptItem(stored));
  }

  @Test
  void anUnexpectedLiteralInTheEncryptionContextIsNotShown() {
    Map<String, byte[]> context = new HashMap<>();
    context.put("aws-crypto-table-name", TABLE.getBytes(StandardCharsets.UTF_8));
    context.put("aws-crypto-partition-name", "pk".getBytes(StandardCharsets.UTF_8));
    context.put("aws-crypto-attr.pk", CONTEXT_VALUE.getBytes(StandardCharsets.UTF_8));
    context.put("aws-crypto-legend", "L".getBytes(StandardCharsets.UTF_8));

    String message =
        assertNoSecret(
            secretsOf(Collections.emptyMap()),
            InvalidItemException.class,
            () -> SelectorContext.of(context));
    assertTrue(message.contains("is not true, false or null"), message);
  }

  // The compound beacon of the CompoundBeacon example: L-<last4>.U-<unit>.
  private static DynamoDbEncryptionTransforms compoundBeaconTransforms() {
    StandardBeacon last4 =
        StandardBeacon.builder()
            .name("inspector_id_last4")
            .bitLength(10)
            .style(BeaconStyle.partOnly())
            .build();
    StandardBeacon unit =
        StandardBeacon.builder().name("unit").bitLength(30).style(BeaconStyle.partOnly()).build();
    EncryptedPart last4Part = EncryptedPart.builder().beacon(last4).prefix("L-").build();
    EncryptedPart unitPart = EncryptedPart.builder().beacon(unit).prefix("U-").build();
    CompoundBeacon compound =
        CompoundBeacon.builder()
            .name("last4UnitCompound")
            .constructors(
                CompoundBeaconConstructor.of(
                    CompoundBeaconConstructorPart.required(last4Part),
                    CompoundBeaconConstructorPart.required(unitPart)))
            .separator('.')
            .build();
    BeaconConfig beacons =
        BeaconConfig.builder()
            .keyStore(TestKeyStore.returning(new byte[32]))
            .keySource(
                BeaconKeySource.singleBeaconKey("beacon-key")
                    .cacheTtl(Duration.ofSeconds(60))
                    .build())
            .encryptedParts(last4Part, unitPart)
            .standardBeacons(last4, unit)
            .compoundBeacons(compound)
            .build();
    return DynamoDbEncryptionTransforms.builder()
        .tableConfigs(
            DynamoDbTableEncryptionConfig.builder()
                .tableName(TABLE)
                .schema(
                    ItemEncryptionSchema.builder()
                        .partitionKeyName("pk")
                        .encryptAndSign("inspector_id_last4", "unit")
                        .build())
                .keyring(rawAes(WRAPPING_KEY))
                .beaconConfig(beacons)
                .build())
        .build();
  }

  @Test
  void aPartValueWithTheSplitCharacterIsNotShown() {
    PutItemRequest put =
        PutItemRequest.builder()
            .tableName(TABLE)
            .item(
                TestMaps.mapOf(
                    "pk", AttributeValue.fromS(PARTITION_VALUE),
                    "inspector_id_last4", AttributeValue.fromS(PLAINTEXT + ".x"),
                    "unit", AttributeValue.fromS("1")))
            .build();
    String message =
        assertNoSecret(
            secretsOf(Collections.emptyMap()),
            InvalidItemException.class,
            () -> compoundBeaconTransforms().putItemInputTransform(put));
    assertTrue(message.contains("contains the split character"), message);
  }

  private static QueryRequest query(String condition, Map<String, AttributeValue> values) {
    return QueryRequest.builder()
        .tableName(TABLE)
        .keyConditionExpression("pk = :pk")
        .filterExpression(condition)
        .expressionAttributeValues(values)
        .build();
  }

  @Test
  void aQueryValueMatchingNoPrefixIsNotShown() {
    QueryRequest request =
        query(
            "last4UnitCompound = :v",
            TestMaps.mapOf(
                ":pk",
                AttributeValue.fromS(PARTITION_VALUE),
                ":v",
                AttributeValue.fromS("X-" + PLAINTEXT)));
    String message =
        assertNoSecret(
            secretsOf(Collections.emptyMap()),
            UnsupportedRequestException.class,
            () -> compoundBeaconTransforms().queryInputTransform(request));
    assertTrue(message.contains("does not match the prefix of any configured part"), message);
  }

  @Test
  void aQueryValueInAnOrderNoConstructorHasIsNotShown() {
    QueryRequest request =
        query(
            "last4UnitCompound = :v",
            TestMaps.mapOf(
                ":pk",
                AttributeValue.fromS(PARTITION_VALUE),
                ":v",
                AttributeValue.fromS("U-" + PLAINTEXT + ".L-1")));
    String message =
        assertNoSecret(
            secretsOf(Collections.emptyMap()),
            UnsupportedRequestException.class,
            () -> compoundBeaconTransforms().queryInputTransform(request));
    assertTrue(message.contains("cannot be constructed from any available constructor"), message);
  }

  @Test
  void aComparedValueThatIsNotLessThanComparableIsNotShown() {
    QueryRequest request =
        query(
            "last4UnitCompound < :v",
            TestMaps.mapOf(
                ":pk",
                AttributeValue.fromS(PARTITION_VALUE),
                ":v",
                AttributeValue.fromS("L-" + PLAINTEXT)));
    String message =
        assertNoSecret(
            secretsOf(Collections.emptyMap()),
            UnsupportedRequestException.class,
            () -> compoundBeaconTransforms().queryInputTransform(request));
    assertTrue(message.contains("unless the value is LessThanComparable"), message);
  }

  @Test
  void betweenBoundsThatAreNotLessThanComparableAreNotShown() {
    QueryRequest request =
        query(
            "last4UnitCompound BETWEEN :lo AND :hi",
            TestMaps.mapOf(
                ":pk", AttributeValue.fromS(PARTITION_VALUE),
                ":lo", AttributeValue.fromS("L-" + PLAINTEXT),
                ":hi", AttributeValue.fromS("L-" + PLAINTEXT + "z")));
    String message =
        assertNoSecret(
            secretsOf(Collections.emptyMap()),
            UnsupportedRequestException.class,
            () -> compoundBeaconTransforms().queryInputTransform(request));
    assertTrue(
        message.contains("the part after any common prefix must be LessThanComparable"), message);
  }

  // A keyring that fails every decrypt with the given exception.
  private static Keyring failingOnDecrypt(RuntimeException failure) {
    return new Keyring() {
      @Override
      public OnEncryptResponse onEncrypt(OnEncryptRequest request) {
        throw new UnsupportedOperationException();
      }

      @Override
      public OnDecryptResponse onDecrypt(OnDecryptRequest request) {
        throw failure;
      }
    };
  }

  // A caller's own keyring and an AWS answer can put a secret in their exception's message. The
  // attempt built from each copies that message as it is; no accessor of any exception in the
  // result carries it, and the messages the library writes itself, at the top of the chain, don't
  // either.
  @Test
  void aDependencysMessageIsCopiedAsItIsButReachesNoAccessor() {
    Map<String, AttributeValue> stored = encrypted();
    AwsServiceException aws =
        AwsServiceException.builder()
            .message("aws says " + PLAINTEXT)
            .awsErrorDetails(
                AwsErrorDetails.builder()
                    .errorCode("KMSInternalException")
                    .errorMessage("aws says " + PLAINTEXT)
                    .build())
            .build();
    RuntimeException callers = new IllegalStateException("caller says " + PLAINTEXT);
    Keyring reader =
        MultiKeyring.builder()
            .generator(rawAes(OTHER_WRAPPING_KEY))
            .childKeyrings(failingOnDecrypt(aws), failingOnDecrypt(callers))
            .build();

    DynamoDbEncryptionException thrown =
        assertThrows(
            DynamoDbEncryptionException.class, () -> encryptor(reader).decryptItem(stored));

    assertEquals(3, thrown.failures().size(), thrown.toString());
    assertSame(aws, thrown.failures().get(1).getCause());
    assertSame(callers, thrown.failures().get(2).getCause());
    assertEquals(aws.getMessage(), thrown.failures().get(1).getMessage());
    assertEquals(callers.getMessage(), thrown.failures().get(2).getMessage());
    assertFalse(thrown.getMessage().contains(PLAINTEXT), thrown.getMessage());
    List<String> others = new ArrayList<>(secretsOf(stored));
    others.remove(PLAINTEXT);
    assertNoSecret(others, thrown);
    for (Throwable each : graph(thrown)) {
      for (String accessorText : accessorTexts(each)) {
        assertFalse(
            accessorText.contains(PLAINTEXT), each.getClass().getName() + ": " + accessorText);
      }
    }
  }

  // Returns the message, so a test can check which check failed.
  private static String assertNoSecret(
      List<String> secrets, Class<? extends Throwable> expected, Executable operation) {
    try {
      operation.execute();
    } catch (Throwable thrown) {
      assertSame(expected, thrown.getClass(), thrown.toString());
      assertNoSecret(secrets, thrown);
      return thrown.getMessage();
    }
    return fail("no exception");
  }

  private static void assertNoSecret(List<String> secrets, Throwable thrown) {
    List<String> texts = new ArrayList<>();
    StringWriter trace = new StringWriter();
    thrown.printStackTrace(new PrintWriter(trace));
    texts.add(trace.toString());
    for (Throwable each : graph(thrown)) {
      texts.add(String.valueOf(each.getMessage()));
      texts.add(each.toString());
      texts.addAll(accessorTexts(each));
    }
    for (String text : texts) {
      for (String secret : secrets) {
        if (text.contains(secret)) {
          fail("exception text holds a secret (" + secret + "): " + text);
        }
      }
    }
  }

  // The exception, its causes and suppressed exceptions, and any exception an accessor returns,
  // such
  // as the entries of failures().
  private static Collection<Throwable> graph(Throwable root) {
    Set<Throwable> seen = Collections.newSetFromMap(new IdentityHashMap<>());
    List<Throwable> pending = new ArrayList<>(Collections.singletonList(root));
    while (!pending.isEmpty()) {
      Throwable next = pending.remove(pending.size() - 1);
      if (next == null || !seen.add(next)) {
        continue;
      }
      pending.add(next.getCause());
      pending.addAll(Arrays.asList(next.getSuppressed()));
      for (Object value : accessorValues(next)) {
        if (value instanceof Throwable) {
          Throwable t = (Throwable) value;
          pending.add(t);
        }
      }
    }
    return seen;
  }

  private static List<String> accessorTexts(Throwable thrown) {
    List<String> texts = new ArrayList<>();
    for (Object value : accessorValues(thrown)) {
      if (!(value instanceof Throwable)) {
        texts.add(String.valueOf(value));
      }
    }
    return texts;
  }

  // The values of the public no-argument methods the library's exception classes declare, with
  // Optional and collection values unpacked.
  private static List<Object> accessorValues(Throwable thrown) {
    List<Object> values = new ArrayList<>();
    if (!thrown.getClass().getName().startsWith("software.amazon.cryptography.")) {
      return values;
    }
    for (Class<?> type = thrown.getClass();
        type != Throwable.class && type != null;
        type = type.getSuperclass()) {
      if (!type.getName().startsWith("software.amazon.cryptography.")) {
        continue;
      }
      for (Method method : type.getDeclaredMethods()) {
        if (!Modifier.isPublic(method.getModifiers())
            || Modifier.isStatic(method.getModifiers())
            || method.getParameterCount() != 0
            || method.getReturnType() == void.class
            || method.getName().equals("toBuilder")) {
          continue;
        }
        Object value;
        try {
          value = method.invoke(thrown);
        } catch (IllegalAccessException | InvocationTargetException e) {
          throw new AssertionError(method.toString(), e);
        }
        unpack(value, values);
      }
    }
    return values;
  }

  private static void unpack(Object value, List<Object> values) {
    if (value instanceof Optional<?>) {
      Optional<?> optional = (Optional<?>) value;
      optional.ifPresent(present -> unpack(present, values));
    } else if (value instanceof Collection<?>) {
      Collection<?> collection = (Collection<?>) value;
      for (Object element : collection) {
        unpack(element, values);
      }
    } else if (value instanceof byte[]) {
      List<String> forms = new ArrayList<>();
      addForms(forms, (byte[]) value);
      values.addAll(forms);
    } else {
      values.add(value);
    }
  }
}
