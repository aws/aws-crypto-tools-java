// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.structuredencryption.exceptions;

import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.Optional;
import java.util.Set;
import software.amazon.cryptography.materialproviders.exceptions.MaterialProvidersException;
import software.amazon.cryptography.materialproviders.exceptions.Resource;
import software.amazon.cryptography.materialproviders.exceptions.Service;

/**
 * Root of every exception StructuredEncryption throws. Unchecked, with one {@code final} subclass
 * per kind of failure; branch on the subclass, never on the message, which can change in any
 * release.
 *
 * <p>StructuredEncryption makes no AWS calls itself. When the materials manager throws a Material
 * Providers Library (MPL) exception, StructuredEncryption throws its own exception of the matching
 * kind with the MPL exception as the cause, and copies the MPL exception's {@link #service()},
 * {@link #resource()} and {@link #requestId()}. {@link #errorCode()} and {@link #retryable()} ask
 * the first MPL exception in the cause chain. For a failure with no MPL exception in its cause
 * chain, every one of these is empty or false. An MPL exception of a kind StructuredEncryption doesn't
 * know becomes an {@link InternalException}.
 */
public abstract class StructuredEncryptionException extends RuntimeException {

  private static final long serialVersionUID = 1L;

  private final Service service;
  private final Resource resource;
  private final String requestId;

  StructuredEncryptionException(Builder<?, ?> builder) {
    super(builder.message, builder.cause);
    this.service = builder.service;
    this.resource = builder.resource;
    this.requestId = builder.requestId;
  }

  /** The AWS service that failed or answered with the failure; empty when unknown. */
  public Optional<Service> service() {
    return Optional.ofNullable(service);
  }

  /**
   * What the failure is about, such as a KMS key or a key store table; empty when unknown. Test it
   * with {@code instanceof}.
   */
  public Optional<Resource> resource() {
    return Optional.ofNullable(resource);
  }

  /**
   * The error code AWS returned, such as {@code ThrottlingException}, as the first MPL exception in
   * the cause chain reads it; empty when AWS gave none or the chain has no MPL exception. The code
   * is stable and safe to match on, unlike the message.
   */
  public Optional<String> errorCode() {
    MaterialProvidersException mpl = firstMplCause();
    return mpl == null ? Optional.empty() : mpl.errorCode();
  }

  /** The AWS request ID of the failed call; empty when unknown. */
  public Optional<String> requestId() {
    return Optional.ofNullable(requestId);
  }

  /**
   * Whether repeating the same operation later might succeed, as the first MPL exception in the
   * cause chain answers it, such as for a throttled AWS call; false when the chain has no MPL
   * exception.
   */
  public boolean retryable() {
    MaterialProvidersException mpl = firstMplCause();
    return mpl != null && mpl.retryable();
  }

  private MaterialProvidersException firstMplCause() {
    Set<Throwable> seen = Collections.newSetFromMap(new IdentityHashMap<>());
    for (Throwable cause = getCause(); cause != null && seen.add(cause); cause = cause.getCause()) {
      if (cause instanceof MaterialProvidersException) {
        return (MaterialProvidersException) cause;
      }
    }
    return null;
  }

  /**
   * Builds one kind of {@link StructuredEncryptionException}.
   *
   * @param <B> the concrete builder, returned by each setter
   * @param <E> the exception it builds
   */
  public abstract static class Builder<
    B extends Builder<B, E>,
    E extends StructuredEncryptionException
  > {

    private String message;
    private Throwable cause;
    private Service service;
    private Resource resource;
    private String requestId;

    Builder() {}

    public B message(String message) {
      this.message = message;
      return self();
    }

    public B cause(Throwable cause) {
      this.cause = cause;
      return self();
    }

    /** Sets {@link StructuredEncryptionException#service()}; null leaves it empty. */
    public B service(Service service) {
      this.service = service;
      return self();
    }

    /** Sets {@link StructuredEncryptionException#resource()}; null leaves it empty. */
    public B resource(Resource resource) {
      this.resource = resource;
      return self();
    }

    /** Sets {@link StructuredEncryptionException#requestId()}; null leaves it empty. */
    public B requestId(String requestId) {
      this.requestId = requestId;
      return self();
    }

    abstract B self();

    public abstract E build();
  }
}
