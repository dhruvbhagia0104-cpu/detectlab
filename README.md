# detectlab

**Detection-as-code for Microsoft Sentinel: write each detection once, test it like code, and see exactly what you can't detect.**

In many SOCs, analytics rules are KQL typed into the Sentinel portal. Nobody knows whether a rule still fires after someone "tidies" it, which attacks have no rule at all, or why an alert storm started on Tuesday. detectlab treats detections the way engineers treat software:

1. **Write once in Sigma**, the open, vendor-neutral rule format.
2. **Test every rule** against attack logs it must catch *and* normal activity it must ignore, including threshold rules ("10+ users from one IP in 10 minutes").
3. **Compile** to KQL and to a deployable Sentinel analytics-rule template.
4. **Measure coverage** against MITRE ATT&CK, so blind spots are visible.
5. **Gate in CI.** A rule with a failing test can't be merged or deployed.

![Coverage map](docs/coverage.png)

```
$ detectlab test
✅ Password spray against Entra ID from one IP  (4/4 tests)
✅ MFA fatigue - repeated denied MFA prompts for one user  (2/2 tests)
✅ Owner or User Access Administrator role assigned  (3/3 tests)
…
17/17 rules healthy, 44/44 tests passed, 16/33 ATT&CK techniques covered
```

## The rules

| Area | Detections |
|---|---|
| **Entra ID sign-ins** | Password spray (distinct users per IP), MFA fatigue (denied pushes per user), legacy-auth success, high-risk sign-in success |
| **Entra ID audit** | New credential on an app/service principal, Conditional Access policy deleted |
| **Azure control plane** | Owner/User Access Administrator granted, federated credential added to a managed identity, diagnostic settings deleted, storage keys listed by a person, VM Run Command, NSG rule opened to the internet, Key Vault deleted or purged |
| **Microsoft 365** | Inbox rule forwarding or redirecting mail |
| **Windows** | Encoded PowerShell, LSASS dump via comsvcs.dll, shadow-copy deletion |

Each rule has a `.tests.yml` next to it:

```yaml
should_alert:
  - name: 12 users tried from one IP in 6 minutes
    generate:                       # expands into 12 sign-in log events
      count: 12
      start: "2026-11-02T03:10:00Z"
      every: 30s
      template: {ResultType: "50126", IPAddress: "185.220.101.44"}
      vary: {UserPrincipalName: "user{i}@lumenlabs.com"}
should_not_alert:
  - name: one user mistyping their password 12 times
    generate: {count: 12, start: "2026-11-02T09:00:00Z", every: 20s,
               template: {ResultType: "50126", IPAddress: "203.0.113.7", UserPrincipalName: "priya@lumenlabs.com"}}
```

**A real example of why this matters:** while building this, the test for "NSG rule opened to the internet" failed. In Sigma, `*` is a wildcard, so `"sourceAddressPrefix":"*"` matched *every* source address, including the office range. In production that rule would have fired on every NSG change. The fix (`\*`, a literal star) is in the rule, and the test keeps it fixed.

## Use it

```bash
pip install -e .
detectlab test -v                 # run every rule's tests
detectlab show password_spray     # print the compiled KQL
detectlab build -o dist           # dist/kql/*.kql, dist/sentinel-analytics-rules.json, dist/report.json
detectlab serve                   # dashboard at http://127.0.0.1:8768 (rebuilds on refresh)
```

![Rule view](docs/rule.png)

### Deploying to Sentinel

```bash
az deployment group create -g <sentinel-rg> \
  --template-file dist/sentinel-analytics-rules.json \
  --parameters workspaceName=<workspace>
```

Only rules whose tests pass are included (`--include-unhealthy` overrides). `.github/workflows/deploy-sentinel.yml` does this from CI with OIDC (no secrets), behind a `sentinel-prod` environment with required reviewers, which is the "defended" pattern from [trustpath](https://github.com/dhruvbhagia0104-cpu/trustpath).

## How it works

```
sigma.py   Sigma parser + evaluator: field modifiers (contains/startswith/endswith/re/all/cased/exists/
           gt…), wildcards with escapes, nested fields, condition grammar (and/or/not, 1 of / all of),
           event_count + value_count correlations with sliding windows
kql.py     Sigma → KQL (logsource → table mapping, =~ / in~ / has / matches regex, dynamic fields via
           tostring(), correlations → summarize … by bin()), and the Sentinel ARM template
lab.py     loads the library, expands generated test logs, runs tests, builds the ATT&CK coverage report
attack.py  the ATT&CK techniques in scope for Azure / Entra ID / M365 / Windows
```

Table mapping: `azure/signinlogs → SigninLogs`, `azure/auditlogs → AuditLogs`, `azure/activitylogs → AzureActivity`, `m365/exchange → OfficeActivity`, `windows/process_creation → SecurityEvent (EventID 4688)`.

## Limitations

- A focused Sigma subset: keyword-only selections, `base64offset`/`windash`/`cidr` modifiers and temporal correlations aren't supported. Unsupported modifiers fail loudly.
- Tests run on detectlab's own evaluator, built to the same semantics as the KQL it generates. Correlations use sliding windows locally and `bin()` windows in KQL, so an attack split across two bins can need a lower threshold. Run new KQL in Log Analytics against real data before enabling it.
- Field names follow the Sentinel table schemas. Check the ARM template's API version and properties against your Sentinel environment before deploying.

## License

MIT
