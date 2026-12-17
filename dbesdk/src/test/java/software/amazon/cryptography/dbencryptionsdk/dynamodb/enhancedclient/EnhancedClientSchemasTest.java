// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.enhancedclient;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;
import static software.amazon.awssdk.enhanced.dynamodb.mapper.StaticAttributeTags.primaryPartitionKey;

import org.junit.jupiter.api.Test;
import software.amazon.awssdk.enhanced.dynamodb.TableSchema;
import software.amazon.awssdk.enhanced.dynamodb.mapper.StaticTableSchema;
import software.amazon.awssdk.enhanced.dynamodb.mapper.annotations.DynamoDbBean;
import software.amazon.awssdk.enhanced.dynamodb.mapper.annotations.DynamoDbPartitionKey;
import software.amazon.awssdk.enhanced.dynamodb.mapper.annotations.DynamoDbSecondaryPartitionKey;
import software.amazon.awssdk.enhanced.dynamodb.mapper.annotations.DynamoDbSortKey;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.ItemEncryptionSchema;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.TestMaps;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;
import software.amazon.cryptography.structuredencryption.CryptoAction;

class EnhancedClientSchemasTest {

  // Each rule of the Dafny-era DynamoDbEnhancedClientEncryption.getActionsFromSchema: keys get
  // the key action, marks give their action, an unmarked index key is SIGN_ONLY, anything else
  // is ENCRYPT_AND_SIGN, and a doNothing mark gives DO_NOTHING.
  @Test
  void annotationsGiveTheActions() {
    ItemEncryptionSchema schema =
        EnhancedClientSchemas.fromTableSchemas(TableSchema.fromBean(Marked.class))
            .doNothingPrefix(":")
            .build();
    assertEquals("pk", schema.partitionKeyName());
    assertEquals("sk", schema.sortKeyName().get());
    assertEquals(
        TestMaps.mapOf(
            "pk", CryptoAction.SIGN_ONLY,
            "sk", CryptoAction.SIGN_ONLY,
            "plain", CryptoAction.ENCRYPT_AND_SIGN,
            "signed", CryptoAction.SIGN_ONLY,
            "ignored", CryptoAction.DO_NOTHING,
            "indexKey", CryptoAction.SIGN_ONLY),
        schema.attributeActionsOnEncrypt());
    assertEquals(":", schema.doNothingPrefix().get());
  }

  // With the key flag, the keys and the marked attribute are all SIGN_AND_INCLUDE.
  @Test
  void signAndIncludeWithTheKeyFlag() {
    ItemEncryptionSchema schema =
        EnhancedClientSchemas.fromTableSchemas(TableSchema.fromBean(WithContext.class))
            .signAndIncludePrimaryKeysInEncryptionContext(true)
            .build();
    assertEquals(
        TestMaps.mapOf(
            "pk", CryptoAction.SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT,
            "tenant", CryptoAction.SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT),
        schema.attributeActionsOnEncrypt());
  }

  // A key may carry the mark of the key action it gets, and no other (Dafny-era
  // validateAttributeUsage for "a primary key").
  @Test
  void keyMarkMustMatchTheKeyAction() {
    TableSchema<KeyMarked> table = TableSchema.fromBean(KeyMarked.class);
    ItemEncryptionSchema schema =
        EnhancedClientSchemas.fromTableSchemas(table)
            .signAndIncludePrimaryKeysInEncryptionContext(true)
            .build();
    assertEquals(
        CryptoAction.SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT,
        schema.attributeActionsOnEncrypt().get("pk"));
    InvalidConfigurationException error =
        assertThrowsExactly(
            InvalidConfigurationException.class,
            () -> EnhancedClientSchemas.fromTableSchemas(table).build());
    assertEquals(
        "Attribute pk of table KeyMarked is used as both a primary key and"
            + " @DynamoDbEncryptionSignAndIncludeInEncryptionContext.",
        error.getMessage());
  }

  @Test
  void attributeWithTwoMarksIsRejected() {
    TableSchema<TwoMarks> table = TableSchema.fromBean(TwoMarks.class);
    InvalidConfigurationException error =
        assertThrowsExactly(
            InvalidConfigurationException.class,
            () -> EnhancedClientSchemas.fromTableSchemas(table).build());
    assertEquals(
        "Attribute both of table TwoMarks is used as both @DynamoDbEncryptionSignOnly"
            + " and @DynamoDbEncryptionDoNothing.",
        error.getMessage());
  }

  // Two schemas for one table must agree on a shared attribute's action.
  @Test
  void schemasThatDisagreeAreRejected() {
    TableSchema<Marked> marked = TableSchema.fromBean(Marked.class);
    TableSchema<Remarked> remarked = TableSchema.fromBean(Remarked.class);
    InvalidConfigurationException error =
        assertThrowsExactly(
            InvalidConfigurationException.class,
            () -> EnhancedClientSchemas.fromTableSchemas(marked, remarked).build());
    assertEquals(
        "Attribute signed set to SIGN_ONLY in one table and ENCRYPT_AND_SIGN in another.",
        error.getMessage());
  }

  // Two schemas for one table must have the same primary key.
  @Test
  void schemasWithDifferentKeysAreRejected() {
    TableSchema<Marked> marked = TableSchema.fromBean(Marked.class);
    TableSchema<WithContext> other = TableSchema.fromBean(WithContext.class);
    InvalidConfigurationException error =
        assertThrowsExactly(
            InvalidConfigurationException.class,
            () -> EnhancedClientSchemas.fromTableSchemas(marked, other).build());
    assertEquals(
        "Primary Key set to Optional[sk] in one table and Optional.empty in another.",
        error.getMessage());
  }

  // The schemas agree on having no sort key, so only the partition key check can catch this.
  @Test
  void schemasWithDifferentPartitionKeysAreRejected() {
    TableSchema<WithContext> byPk = TableSchema.fromBean(WithContext.class);
    TableSchema<WithContext> byId =
        StaticTableSchema.builder(WithContext.class)
            .newItemSupplier(WithContext::new)
            .addAttribute(
                String.class,
                a ->
                    a.name("id")
                        .getter(WithContext::getPk)
                        .setter(WithContext::setPk)
                        .tags(primaryPartitionKey()))
            .build();
    InvalidConfigurationException error =
        assertThrowsExactly(
            InvalidConfigurationException.class,
            () -> EnhancedClientSchemas.fromTableSchemas(byPk, byId).build());
    assertEquals("Primary Key set to pk in one table and id in another.", error.getMessage());
  }

  // A mark on a nested bean's attribute would be ignored, so it fails.
  @Test
  void markOnANestedBeanIsRejected() {
    TableSchema<Outer> table = TableSchema.fromBean(Outer.class);
    InvalidConfigurationException error =
        assertThrowsExactly(
            InvalidConfigurationException.class,
            () -> EnhancedClientSchemas.fromTableSchemas(table).build());
    assertEquals(
        "Detected DynamoDbEncryption Tag DynamoDbEncryption:SortOnly on a nested attribute with"
            + " Path Outer.inner.signed. This is NOT Supported at this time!",
        error.getMessage());
  }

  // The tags work on a StaticTableSchema as the annotations do on a bean.
  @Test
  void staticSchemaTags() {
    TableSchema<WithContext> table =
        StaticTableSchema.builder(WithContext.class)
            .newItemSupplier(WithContext::new)
            .addAttribute(
                String.class,
                a ->
                    a.name("pk")
                        .getter(WithContext::getPk)
                        .setter(WithContext::setPk)
                        .tags(primaryPartitionKey()))
            .addAttribute(
                String.class,
                a ->
                    a.name("tenant")
                        .getter(WithContext::getTenant)
                        .setter(WithContext::setTenant)
                        .tags(new DoNothingTag()))
            .build();
    ItemEncryptionSchema schema = EnhancedClientSchemas.fromTableSchemas(table).build();
    assertEquals(CryptoAction.DO_NOTHING, schema.attributeActionsOnEncrypt().get("tenant"));
  }

  @DynamoDbBean
  public static class Marked {

    private String pk;
    private String sk;
    private String plain;
    private String signed;
    private String ignored;
    private String indexKey;

    @DynamoDbPartitionKey
    public String getPk() {
      return pk;
    }

    public void setPk(String pk) {
      this.pk = pk;
    }

    @DynamoDbSortKey
    public String getSk() {
      return sk;
    }

    public void setSk(String sk) {
      this.sk = sk;
    }

    public String getPlain() {
      return plain;
    }

    public void setPlain(String plain) {
      this.plain = plain;
    }

    @DynamoDbEncryptionSignOnly
    public String getSigned() {
      return signed;
    }

    public void setSigned(String signed) {
      this.signed = signed;
    }

    @DynamoDbEncryptionDoNothing
    public String getIgnored() {
      return ignored;
    }

    public void setIgnored(String ignored) {
      this.ignored = ignored;
    }

    @DynamoDbSecondaryPartitionKey(indexNames = "gsi")
    public String getIndexKey() {
      return indexKey;
    }

    public void setIndexKey(String indexKey) {
      this.indexKey = indexKey;
    }
  }

  @DynamoDbBean
  public static class Remarked {

    private String pk;
    private String sk;
    private String signed;

    @DynamoDbPartitionKey
    public String getPk() {
      return pk;
    }

    public void setPk(String pk) {
      this.pk = pk;
    }

    @DynamoDbSortKey
    public String getSk() {
      return sk;
    }

    public void setSk(String sk) {
      this.sk = sk;
    }

    public String getSigned() {
      return signed;
    }

    public void setSigned(String signed) {
      this.signed = signed;
    }
  }

  @DynamoDbBean
  public static class WithContext {

    private String pk;
    private String tenant;

    @DynamoDbPartitionKey
    public String getPk() {
      return pk;
    }

    public void setPk(String pk) {
      this.pk = pk;
    }

    @DynamoDbEncryptionSignAndIncludeInEncryptionContext
    public String getTenant() {
      return tenant;
    }

    public void setTenant(String tenant) {
      this.tenant = tenant;
    }
  }

  @DynamoDbBean
  public static class KeyMarked {

    private String pk;

    @DynamoDbPartitionKey
    @DynamoDbEncryptionSignAndIncludeInEncryptionContext
    public String getPk() {
      return pk;
    }

    public void setPk(String pk) {
      this.pk = pk;
    }
  }

  @DynamoDbBean
  public static class TwoMarks {

    private String pk;
    private String both;

    @DynamoDbPartitionKey
    public String getPk() {
      return pk;
    }

    public void setPk(String pk) {
      this.pk = pk;
    }

    @DynamoDbEncryptionSignOnly
    @DynamoDbEncryptionDoNothing
    public String getBoth() {
      return both;
    }

    public void setBoth(String both) {
      this.both = both;
    }
  }

  @DynamoDbBean
  public static class Inner {

    private String signed;

    @DynamoDbEncryptionSignOnly
    public String getSigned() {
      return signed;
    }

    public void setSigned(String signed) {
      this.signed = signed;
    }
  }

  @DynamoDbBean
  public static class Outer {

    private String pk;
    private Inner inner;

    @DynamoDbPartitionKey
    public String getPk() {
      return pk;
    }

    public void setPk(String pk) {
      this.pk = pk;
    }

    public Inner getInner() {
      return inner;
    }

    public void setInner(Inner inner) {
      this.inner = inner;
    }
  }
}
