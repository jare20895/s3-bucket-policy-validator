# Issues

- [ ] Bucket-level public-access settings and ACLs are not checked; a policy that passes can still leave the bucket public.
- [ ] Condition contents are not evaluated.
- [ ] `s3:Get*`-style wildcards are not flagged.
- [ ] A TLS deny written with an operator other than `Bool`/`BoolIfExists` (for example `"aws:SecureTransport": "true"` under a negated operator) is reported as missing, so `no-tls-enforcement` can be a false positive for such policies.
- [ ] The TLS coverage check compares the Deny's `Action` and `Resource` patterns with the Allow's as written. It does not expand prefix wildcards, so a Deny on `s3:GetObject` does not cover an Allow on `s3:Get*`, and a Deny written with `NotAction` or `NotResource` never counts. Both err towards reporting `no-tls-enforcement`.
- [ ] `NotAction` and `NotResource` on an Allow are not read.
