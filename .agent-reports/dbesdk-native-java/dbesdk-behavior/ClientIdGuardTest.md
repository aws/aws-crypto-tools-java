# ClientIdGuardTest (D-134)

Test-server test only; no library or Dafny behavior changes. The commons test-server contract (Requirement 3.9, Property 5
in the test's own comments) says a missing, empty or unknown `ClientId` yields `GenericServerError` and runs no DB-ESDK
operation.

## 1. What changes
- `ClientIdGuardPropertyTest` also asserts that `ClientIdGuard.resolve` throws `GenericServerError` itself. Before, a guard
  that returned null passed: the handler then failed with a `NullPointerException`, which `OperationWrapper` turns into a
  `GenericServerError` too (run 2026-12-15-1, probe G-series, decision N5).

## 2. Non-goals
- The handler-level assertions (error type, no crypto call, registry unchanged) stay as they are.
