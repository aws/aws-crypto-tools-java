# D-065-aws-sdk-version-for-consumers: The AWS SDK version is pinned in this repository's builds; the tested version is documented
- Status: approved
- Decided: by the operator, 2026-12-09, answering run 2026-12-09-2's decision list: "Sounds good on the recommendations" (decision 4, option (a))
- Recorded: 2026-12-09, by the Kiro default agent

## Decision
Keep the pin and the build check as built (DependencyTracking). Document 2.31.48 as the tested SDK
version in the README and the Javadoc of the exceptions package. No `strictly` constraint and no
`enforcedPlatform` in the published modules.

## Why
The conversions classify by `SdkException`, `AwsServiceException` and the error code, which hold across
SDK minor versions, and a strict pin would fight every customer's SDK upgrade.
