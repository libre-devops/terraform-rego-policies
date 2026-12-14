<div align="center">

<a href="https://libredevops.org">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://libredevops.org/assets/libre-devops-white.png">
    <img alt="Libre DevOps" src="https://libredevops.org/assets/libre-devops-black.png" width="300">
  </picture>
</a>

# Terraform Rego Policies

Conftest/OPA (Rego) policies for Terraform plans: the Libre DevOps Azure naming convention,
early-warning security checks, and the Libre DevOps Logic App standard. Azure today; the layout
leaves room for more providers.

[![CI](https://github.com/libre-devops/terraform-rego-policies/actions/workflows/ci.yml/badge.svg)](https://github.com/libre-devops/terraform-rego-policies/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/libre-devops/terraform-rego-policies?sort=semver&label=release)](https://github.com/libre-devops/terraform-rego-policies/releases/latest)
[![License](https://img.shields.io/github/license/libre-devops/terraform-rego-policies)](./LICENSE)

</div>

---

## Overview

These are [Conftest](https://www.conftest.dev/) / [OPA](https://www.openpolicyagent.org/) policies
written in Rego and evaluated against a Terraform plan rendered to JSON
(`terraform show -json plan.bin > plan.json`). The plan JSON exposes the real resource attribute
values (`resource_changes[].change.after`), which is the right layer for naming conventions and for
catching configuration that scanners without plan context miss.

Every policy is **informational** (`warn`): findings surface in the report but never fail the build.
That is deliberate; see [Turning warnings into errors](#turning-warnings-into-errors) for the
escalation path.

## Layout

```
policies/
  lib/            shared helpers (naming, security predicates, the Logic App standard), and
                  naming_standard.rego, generated from the naming convention
  azure/
    naming/       the Libre DevOps naming convention, for every resource type it lists
    security/     early-warning security checks
    logic_app/    Libre DevOps Logic App standard checks
```

The directory per provider (`azure/`) is the extension point: policies for other providers get their
own tree with the same naming/security split.

## The policies

**Naming** (`libredevops.naming`): one policy that checks every resource type in the
[Libre DevOps Azure naming convention](https://libredevops.org/docs/documents/azure-naming-convention/)
(over 350 azurerm types), and an `azapi_resource` by the ARM type it creates. The rules are not
written by hand: the convention is published as JSON at
[`libredevops.org/standards/azure-naming.json`](https://libredevops.org/standards/azure-naming.json),
with the anchored pattern, length range and azurerm types of each resource, and
[`tools/generate_naming_rego.py`](./tools/generate_naming_rego.py) writes it into
[`lib/naming_standard.rego`](./policies/lib/naming_standard.rego) from a snapshot in
[`standards/`](./standards). CI fails if the two differ, so the policy cannot drift from the
convention.

- A name must match its resource's pattern (a 2-4 letter infix, a 2-3 letter region code, an
  approved environment stage, an optional short qualifier and an optional three-digit number) and
  its length range.
- Where one azurerm type creates several of the convention's resources (an internal or external load
  balancer, a Cosmos DB account of any API, a Cognitive Services account of any kind), a name that
  follows any of them passes, and the warning lists them all.
- A name unknown at plan time is skipped (there is nothing to check yet), as is a resource type the
  convention has no entry for.

To change a rule, change the convention in the website's repository
([`components/azure-naming-data.ts`](https://github.com/libre-devops/libredevops-dot-org/blob/main/components/azure-naming-data.ts)),
then, once it is published, run `just sync-naming` here and commit the snapshot with the
regenerated rules. The same JSON generates the terraform-compliance naming features in
[terraform-policy-as-code-azure](https://github.com/libre-devops/terraform-policy-as-code-azure).

**Security** (`libredevops.security.*`): early-detection warnings for the obvious flaws, checked
where the plan actually shows them:

| Policy | Flags |
| --- | --- |
| `network_security_rule_any_any` | Inbound Allow from anywhere to every port (standalone rules and inline `security_rule` blocks) |
| `network_security_rule_management_ports` | SSH (22) or RDP (3389) exposed to the internet, including inside port ranges and lists |
| `role_assignment_broad_privilege` | Owner / User Access Administrator / RBAC Administrator granted at a whole subscription or management group (by role name or GUID) |
| `key_vault_rbac_disabled` | Vaults using access policies instead of RBAC authorization |
| `key_vault_purge_protection_disabled` | Vaults a purge away from losing soft-deleted material |
| `storage_account_insecure_transport` | Plaintext HTTP allowed, or a TLS 1.0/1.1 floor |
| `storage_public_blob_access` | Accounts permitting public nested items; containers with anonymous access |
| `application_insights_local_auth` | Components accepting instrumentation-key ingestion instead of the RBAC posture |

**Logic App standard** (`libredevops.logicapp.*`): enforcement of the
[Libre DevOps Logic App standard](https://libredevops.org/docs/documents/azure-logic-app-standards/)
for Consumption and Standard Logic Apps, all driven by
[`lib/logicapp.rego`](./policies/lib/logicapp.rego). The content-aware checks decode the action and
trigger `body` (a JSON string in the plan) and walk it, so nested actions inside a `Scope` are
covered too:

| Policy | Flags |
| --- | --- |
| `required_tags` | A Logic App (Consumption or Standard) missing any of `hidden-title`, `environment`, `managed-by` |
| `managed_identity` | A Logic App with no managed identity (SystemAssigned or UserAssigned) configured |
| `action_retry_policy` | An external call (an action of type Http or ApiConnection, at any nesting depth) with no explicit `retryPolicy` |
| `no_hardcoded_connection_id` | An action or trigger body embedding a literal `Microsoft.Web/connections/...` id instead of `@parameters('$connections')[...]['connectionId']` |

## Using the policies

The [`libre-devops/terraform-azure`](https://github.com/libre-devops/terraform-azure) action runs
these automatically against every plan (it clones this repo, `main` by default, and executes
`conftest test <plan>.json --policy policies --all-namespaces`). Locally:

```bash
terraform plan -out tfplan.bin && terraform show -json tfplan.bin > plan.json
conftest test plan.json --policy policies --all-namespaces
```

## Turning warnings into errors

Warnings never fail a build by default. Two escalation paths:

1. **Fail on any warning** without touching the policies: add `--fail-on-warn` to the conftest
   invocation. Coarse but immediate.

   ```bash
   conftest test plan.json --policy policies --all-namespaces --fail-on-warn
   ```

2. **Escalate specific policies**: fork or vendor this repo and change `warn contains msg if {` to
   `deny contains msg if {` in the policies you want to be blocking; conftest exits non-zero on any
   deny. This keeps the rest informational and is the right long-term shape for a policy you have
   finished rolling out.

## Developing

Run `just` to list recipes: `just fmt` / `just fmt-check` (Rego formatting), `just test` (the
hermetic unit tests; no cloud or real plan needed), `just check plan.json` (evaluate against a
real plan JSON), and `just naming` / `just sync-naming` / `just naming-check` (regenerate the naming
rules from the snapshot, refresh the snapshot first, or fail if they differ). CI checks the naming
rules match the snapshot, then runs formatting, the unit tests, and a smoke test of the full policy
set against [`test/fixtures/plan.json`](./test/fixtures/plan.json), so a syntax error or
evaluation failure can never reach a consumer build. The naming generator needs Python 3.9 or
later and nothing else.

Releases are by tag (`just increment-release [patch|minor|major]`); the action tracks `main` by
default so new policies apply automatically, and consumers wanting stability pin a tag.
