# auditkit

The Go audit log kit: a stdlib-only module that defines, signs, writes and reads audit events exactly as the Python kit in this repository does. The shared golden cases in `testdata/golden` keep the two the same: after changing the Python kit, regenerate them with `python redacto_audit_log_kit/tests/test_golden.py --write` from the repository root.

```go
import (
    "time"

    "github.com/redactolabs/redacto_audit_log_kit/auditkit"
    "github.com/redactolabs/redacto_audit_log_kit/auditkit/factory"
)

client, err := factory.FromEnv() // same env vars as the Python kit
_, err = client.Log(ctx, auditkit.Event{
    OrganizationUUID: auditkit.String(org),
    ServiceName:      auditkit.String("consent"),
    Description:      auditkit.String("consent granted"),
    CreatedNS:        time.Now().UnixNano(),
})
page, err := client.Page(ctx, auditkit.Query{OrganizationUUID: org, ServiceName: "consent", Limit: 10})
```

The module is private: set `GOPRIVATE=github.com/redactolabs/*`. Releases are tagged `auditkit/vX.Y.Z` by release-please, separately from the Python kit's `vX.Y.Z`. Design: [`docs/auditkit.md`](../docs/auditkit.md).
