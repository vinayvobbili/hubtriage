# The organization, in stages

| Stage | Runs as | Builds |
|---|---|---|
| `00-org` | your Identity Center session, management account | budget, organization (imported), centralized root access, OUs, the security and workload accounts, delegated admins for GuardDuty and CloudTrail, SCPs |
| `10-security` | the same session, assuming `OrganizationAccountAccessRole` into security | GuardDuty org configuration, the security account's hub followed by its delegation, Security Hub members, the organization trail and its bucket, EventBridge → SQS, email alerts, the `hubtriage-agent` role, `hubtriage-enrich`, the triage function on the queue and its evidence bucket |
| `20-workload` | the same, into workload | `hubtriage-enrich` |
| `21-lab-ssh` | the same, into workload | a lab: one `t4g.nano` with SSH open to the internet and no way in, to draw real GuardDuty findings. Costs about a cent an hour; `destroy` it when done. Check it with `hubtriage lab --instance <id>` |

Hub before spokes: each stage reads the previous stage's outputs from its local state file.
State and `terraform.tfvars` are git-ignored, and `tests/test_hygiene.py` fails if either is
ever tracked.

## Before the first apply (done by hand, once)

1. **Sign up** at aws.amazon.com with an email used only for this, and choose the **Paid**
   plan. Joining or creating an organization moves a Free-plan account to Paid anyway, and
   its credits expire when it does.
2. **Secure root**: add MFA (a passkey or a hardware key) right away. Create no access keys
   for root.
3. **Billing access**: Account → *IAM user and role access to Billing information* →
   Activate, so your Identity Center session can see the budget.
4. **IAM Identity Center** in us-east-1 → Enable. This creates the organization with all
   features. Add yourself as a user with MFA, create an `AdministratorAccess` permission
   set, and assign it to the management account.
5. Sign out of root and stay signed out. From here on: `aws configure sso`, then
   `aws sso login --profile <name>`.
6. Copy `00-org/terraform.tfvars.example` to `00-org/terraform.tfvars` and fill it in. The
   organization id is on the Organizations console page. Each account email must be unique
   across AWS; `+` aliases of one address work.

## Apply

```bash
export AWS_PROFILE=<your sso profile>
terraform -chdir=00-org init && terraform -chdir=00-org apply
terraform -chdir=10-security init && terraform -chdir=10-security apply
terraform -chdir=20-workload init && terraform -chdir=20-workload apply
```

Stage 10 needs its own `terraform.tfvars` too, copied from the example, for the alert address.
After it applies, click the confirmation link AWS emails there, or no alert is delivered.

Stage 10 also deploys the triage function (`function.tf`), so it needs the function's package before
a plan, and `bedrock_model_arns` set to the one model the function may call:

```bash
python scripts/build_lambda.py build
terraform -chdir=10-security plan -out=function.tfplan
terraform -chdir=10-security apply function.tfplan
```

`triage_function_enabled = false` in `terraform.tfvars` switches its trigger off (messages then wait on
the queue for `hubtriage consume`); removing the function is `terraform destroy` with
`-target=aws_lambda_event_source_mapping.findings -target=aws_lambda_function.triage`.

The function keeps each triage's case in an evidence bucket (`evidence.tf`), `hubtriage-evidence-<account>`:
private, TLS only, SSE-S3, new objects only (a write without `If-None-Match` is refused), written by the
function's own role alone, closed to `hubtriage-agent`, and expired after `evidence_retention_days` (default
90). `hubtriage fetch <finding id>` reads a case back with your Identity Center session. A non-empty
bucket blocks `terraform destroy` of it: empty it first if you mean to remove it.

Read the plan before each apply. Stage 00's import should show the organization as
*imported*, not *created*, and its service-access list as the complete set.
