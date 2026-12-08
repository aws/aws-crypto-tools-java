package aws.cryptography.dbesdk.testserver.server.error;

import aws.cryptography.dbesdk.testserver.server.model.DBESDKClientError;
import aws.cryptography.dbesdk.testserver.server.model.DBESDKTestServerException;
import aws.cryptography.dbesdk.testserver.server.model.GenericServerError;
import java.util.ArrayDeque;
import java.util.Collections;
import java.util.Deque;
import java.util.IdentityHashMap;
import java.util.Set;
import software.amazon.cryptography.materialproviders.exceptions.NoMatchingDataKeyException;

/**
 * Maps any {@link Throwable} raised while handling an operation onto exactly one
 * of the two modeled error shapes, by the origin of the failure (Property 8,
 * Requirements 5.5, 5.6, 6.1, 6.2).
 *
 * <p>The mapping is:
 * <ul>
 *   <li>An already-modeled {@link GenericServerError} or {@link DBESDKClientError}
 *       is returned unchanged, preserving its type and message (Requirement 6.1).</li>
 *   <li>An {@link DbesdkClientException} — a failure that originated inside the real
 *       DB-ESDK client — becomes an {@link DBESDKClientError} whose message is the DB-ESDK
 *       exception's message, unmodified, and never a {@link GenericServerError}
 *       (Requirements 5.6, Property 8).</li>
 *   <li>Any other (non-modeled) exception — a TestServer-framework failure —
 *       becomes a {@link GenericServerError} with a non-empty message that includes
 *       the originating exception's description, and never an {@link DBESDKClientError}
 *       (Requirements 5.5, 6.2, Property 8).</li>
 * </ul>
 *
 * <p>This is a pure function of the throwable and the operation name; it performs
 * no I/O and mutates no state, so it is exercised directly by the error-mapping
 * property tests (P8) and, through {@link OperationWrapper}, by the catch-all
 * wrapping property test (P9).
 */
public final class ErrorClassifier {

  /**
   * Classify a failure into a modeled error by its origin.
   *
   * @param operationName the operation being handled, used to build a helpful
   *     framework-error message.
   * @param failure the throwable raised by the handler.
   * @return a {@link GenericServerError} or an {@link DBESDKClientError}; never
   *     {@code null}.
   */
  public DBESDKTestServerException classify(
    String operationName,
    Throwable failure
  ) {
    // (6.1) Modeled errors pass through with type and message preserved.
    if (failure instanceof GenericServerError modeled) {
      return modeled;
    }
    if (failure instanceof DBESDKClientError modeled) {
      return modeled;
    }

    // (5.6, P8) DBE-origin failures forward the DBE message unmodified,
    // plus any suppressed causes so per-key failures are visible.
    if (failure instanceof DbesdkClientException dbe) {
      return DBESDKClientError
        .builder()
        .message(dbeMessageWithCauses(dbe))
        .build();
    }

    // (5.5, 6.2, P8) Every other failure is a framework failure -> a
    // GenericServerError with a non-empty message including the description.
    return GenericServerError
      .builder()
      .message("Operation '" + operationName + "' failed: " + describe(failure))
      .build();
  }

  /** Build a non-empty description of a non-modeled exception (Requirement 6.2). */
  private static String describe(Throwable failure) {
    if (failure == null) {
      return "unknown error";
    }
    String type = failure.getClass().getName();
    String message = failure.getMessage();
    return (message == null || message.isEmpty())
      ? type
      : type + ": " + message;
  }

  /**
   * The DBE message, plus, when the failure came from a keyring that tried several encrypted data
   * keys, the message of each attempt, so the per-key causes (e.g. why each configured key could
   * not decrypt) are visible instead of only the top-level message. The library exceptions in
   * between are suppressed exceptions, not causes, so both are searched.
   */
  private static String dbeMessageWithCauses(DbesdkClientException dbe) {
    String message = dbe.dbeMessage();
    String base = message == null ? "" : message;
    NoMatchingDataKeyException attempts = findAttempts(dbe);
    if (attempts == null) {
      return base;
    }
    StringBuilder encountered = new StringBuilder();
    for (Throwable nested : attempts.failures()) {
      if (encountered.length() > 0) {
        encountered.append("; ");
      }
      encountered.append(
        nested.getMessage() == null
          ? nested.getClass().getSimpleName()
          : nested.getMessage()
      );
    }
    return base + " [encountered: " + encountered + "]";
  }

  // The first MPL exception with attempts, depth first through causes and suppressed exceptions.
  private static NoMatchingDataKeyException findAttempts(Throwable failure) {
    Set<Throwable> seen = Collections.newSetFromMap(new IdentityHashMap<>());
    Deque<Throwable> pending = new ArrayDeque<>();
    pending.push(failure);
    while (!pending.isEmpty()) {
      Throwable current = pending.pop();
      if (!seen.add(current)) {
        continue;
      }
      if (current instanceof NoMatchingDataKeyException attempts && !attempts.failures().isEmpty()) {
        return attempts;
      }
      Throwable[] suppressed = current.getSuppressed();
      for (int i = suppressed.length - 1; i >= 0; i--) {
        pending.push(suppressed[i]);
      }
      if (current.getCause() != null) {
        pending.push(current.getCause());
      }
    }
    return null;
  }
}
