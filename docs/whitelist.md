# Whitelist

Create a `Whitelist` resource to manage domain allow lists. It is automatically applied to all `Pihole` instances in the same namespace. Use this to override false positives from blocklists.

```yaml
apiVersion: pihole-operator.org/v1alpha1
kind: Whitelist
metadata:
  name: false-positives
spec:
  enabled: true
  domains:
    - "example.com"
    - "safe-site.org"
  description: "Known false positives"
```

## Spec fields

| Field | Default | Description |
|---|---|---|
| `domains` | (required) | List of domains to whitelist (1–1000) |
| `enabled` | `true` | Whether the whitelist is active |
| `description` | — | Human-readable description |

If a sync does not reach every Pi-hole pod, for example because one is restarting, it is
retried after 30 seconds. Until then the `Available` condition is `False` with reason
`PartiallyApplied` or `ApplyFailed`.

Deleting a `Whitelist`, or removing an entry from `domains`, removes those domains from Pi-hole.
Domains that another `Whitelist` still uses, or that you added in the web UI, are kept. If a pod cannot be reached, the
removal is retried every 30 seconds. A deleted resource is released after 5 minutes at most.
