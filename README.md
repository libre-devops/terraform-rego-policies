<div align="center">

<a href="https://libredevops.org">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://libredevops.org/assets/libre-devops-white.png">
    <img alt="Libre DevOps" src="https://libredevops.org/assets/libre-devops-black.png" width="300">
  </picture>
</a>

# Terraform Rego Policies

Conftest/OPA (Rego) policies for Terraform plans: the Libre DevOps Azure naming convention,
early-warning security checks, the Libre DevOps Logic App standard, and Microsoft Sentinel and
Defender detection rules. Azure today; the layout leaves room for more providers.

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

A resource made with `azapi_resource` is read under the names azurerm uses, so the storage accounts,
key vaults, network rules, role assignments, Logic Apps and Sentinel rules you make either way get the
same checks. A value that is known only after the apply is left alone.

For policies that HCP Terraform runs by itself, written in HCL, see
[terraform-tfpolicy-policies](https://github.com/libre-devops/terraform-tfpolicy-policies).

## Layout

```
policies/
  lib/            shared helpers: reading a plan, azapi, network rules, Logic App definitions and
                  names, and naming_standard.rego, generated from the naming convention
  azure/
    naming/       the Libre DevOps naming convention, for every resource type it lists
    security/     early-warning security checks
    logic_app/    Libre DevOps Logic App standard checks
    sentinel/     Microsoft Sentinel and Defender XDR rules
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
[`standards/`](./standards). CI fails if the rules differ from the snapshot.

- A name must match its resource's pattern (a 2-4 letter infix, a region code such as `uks` or `eus2`, an
  approved environment stage, an optional short qualifier and an optional three-digit number) and
  its length range.
- Only resources that the plan creates are checked. One that exists cannot take another name without
  being replaced.
- One warning says what is wrong and lists every resource it is true of.
- Where one azurerm type creates several of the convention's resources (an internal or external load
  balancer, a Cosmos DB account of any API, a Cognitive Services account of any kind), a name that
  follows any of them passes.
- Names that Azure itself prescribes pass, such as `AzureBastionSubnet` and the private DNS zones of
  private endpoints.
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
| `network_security_rule_any_any` | Inbound Allow from anywhere to every port (standalone rules and inline `security_rule` blocks). Anywhere includes IPv6, half of the address space at a time, and the `AzureCloud` tag, which covers every Azure customer |
| `network_security_rule_management_ports` | SSH (22), RDP (3389) or WinRM (5985, 5986) open to the same sources, including inside port ranges and lists |
| `role_assignment_broad_privilege` | Owner / User Access Administrator / RBAC Administrator granted over a whole subscription, a management group or the tenant (by role name or GUID), through PIM as well |
| `key_vault_rbac_disabled` | Vaults using access policies instead of RBAC authorization |
| `key_vault_purge_protection_disabled` | Vaults without purge protection, also when the setting is left out |
| `storage_account_insecure_transport` | Plaintext HTTP allowed, or a TLS 1.0/1.1 floor (azurerm 4 and `azapi`; azurerm 5 refuses one itself) |
| `storage_public_blob_access` | Accounts permitting public nested items; containers with anonymous access |
| `application_insights_local_auth` | Components accepting instrumentation-key ingestion instead of the RBAC posture |

**Logic App standard** (`libredevops.logicapp.*`): enforcement of the
[Libre DevOps Logic App standard](https://libredevops.org/docs/documents/azure-logic-app-standards/)
for Consumption and Standard Logic Apps. The content-aware checks read each action and trigger,
whether it is a resource of its own or part of a whole definition made with `azapi_resource`, and walk
it with [`lib/logic_app.rego`](./policies/lib/logic_app.rego), so nested actions inside a `Scope` are
covered too:

| Policy | Flags |
| --- | --- |
| `required_tags` | A Logic App (Consumption or Standard) missing any of `hidden-title`, `environment`, `managed-by`, `owner` and `cost-centre` (`managedBy` and `costCentre` count as well) |
| `managed_identity` | A Logic App with no managed identity (SystemAssigned or UserAssigned) configured |
| `action_retry_policy` | An external call (Http, ApiConnection and their webhooks, actions and triggers at any nesting depth) with no explicit `retryPolicy`, and `azurerm_logic_app_action_http`, which cannot carry one |
| `no_hardcoded_connection_id` | An action or trigger body embedding a literal `Microsoft.Web/connections/...` id instead of `@parameters('$connections')[...]['connectionId']` |

**Sentinel and Defender XDR** (`libredevops.sentinel.*`): rules that an analyst can work with:

| Policy | Flags |
| --- | --- |
| `scheduled_rule_hygiene` | A scheduled or NRT analytics rule that creates incidents without MITRE tactics, techniques or mapped entities |
| `automation_rule_expiration` | An automation rule that closes incidents and never expires |
| `detection_rule_prefer_nrt` | A Defender XDR custom detection rule that runs on a schedule although its query could run all the time (`PT0S`) |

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
   `deny contains msg if {` in the policies you want to be blocking, and `warn` to `deny` in their
   `_test.rego` files; conftest exits non-zero on any deny. This keeps the rest informational and is
   the right long-term shape for a policy you have finished rolling out.

## Developing

Run `just` to list recipes: `just fmt` / `just fmt-check` (Rego formatting), `just test` (the
hermetic unit tests; no cloud or real plan needed), `just plans` (the warnings on the real plans in
[`test/plans/`](./test/plans) against the expected ones), `just check plan.json` (evaluate against a
real plan JSON), and `just naming` / `just sync-naming` / `just naming-check` (regenerate the naming
rules from the snapshot, refresh the snapshot first, or fail if they differ). CI runs the same checks
and a smoke test of the full policy set against
[`test/fixtures/plan.json`](./test/fixtures/plan.json), so a syntax error or evaluation failure stops
there. The Python tools need Python 3.10 or later and nothing else.

After a change that is meant to warn about something else, run `just plans-write` and read the
difference before you commit it. To cover a new resource, plan it with the real provider, add the
output of `terraform show -json` to `test/plans/`, and do the same.

Releases are by tag (`just increment-release [patch|minor|major]`). The action takes `main` by
default, so a change here reaches every pipeline with the next run; pin a tag with
`conftest-policies-ref` to choose when it does.
