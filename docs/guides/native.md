# Native permissions

Use the native source when you want to manage permissions directly in
PostgreSQL. Developers define system roles in migrations. A tenant administrator
can narrow a system role and assign it to a subject. The application
authenticates the subject and authorizes management calls.

## Install and upgrade

The native source targets PostgreSQL 18. Assignment grants use the old and
new row values in `RETURNING`.

Generate a host Ecto migration with `mix ecto.gen.migration install_authzura`.
In its `up/0`, call `Authzura.Native.Schema.up(version: 1)`. In its
`down/0`, call `Authzura.Native.Schema.down(version: 0)`. Run `mix ecto.migrate`
with the deploy role. Keep the transaction enabled and use read committed
isolation. EctoEvolver tracks the installed version. Until the tables exist, the
instance is not ready and its load fails with `:native_schema_not_installed`.

Pin each migration's target. Add a new migration for each upgrade. During a
rolling deploy, keep schema changes additive while older nodes still read
the schema. For a breaking change, deploy support for both formats first,
then retire the old format after the older nodes have drained.

Rollback to version zero refuses to drop tracked tables or functions, roles,
assignments or audit history while any remain. Back up the policy and its
history before deliberately using `force: true`.
The installer leaves the schema itself in place.

## Define system policy

Use `Authzura.Native.Migration` alongside `Ecto.Migration` in a generated
migration. The default schema is `authzura`. For a custom schema, pass the
same `:prefix` to the installer, source, and each `transition` or `replace_*`
call. The generator accepts `--prefix` and records it in the migration.
Migration helpers cannot infer a prefix from a running instance.

In `change/0`, pass the following steps to `transition(policy_steps)`.
Generate a role UUID
once and keep it in the migration so every environment and rollback uses
the same identity.

```elixir
policy_steps = [
  {{:role, "reader"},
   from: :absent, to: %{"id" => "cb0454f0-b938-49e5-ac69-70227d3a313f"}},
  {{:tracked_table, {"public", "articles"}}, from: :absent, to: %{}},
  {{:permission, "reader", {"public", "articles"}, :select},
   from: :absent,
   to: %{
     "columns" => ["id", "title", "status"],
     "filter" => %{"v" => 1, "where" => %{"org_id" => %{"eq" => %{"session" => "org-id"}}}}
   }}
]
```

A transition locks affected roles and checks the starting policy fields,
including the fixed system role UUID. It ignores generated permission IDs
and timestamps. It applies the steps and validates the complete policy in
the migration transaction.
Reverse execution swaps the two sides in reverse order. Drop dependent
grants explicitly. A system role with assignments or tenant roles cannot
be dropped, even during rollback.

With the optional Igniter dependency, run
`mix authzura.gen.native_migration edit_reader --repo MyApp.Repo --permission reader:public.articles:select`
to prefill the live value. Edit the target before migrating. The generator
can include dependent system policy with `--drop`. It leaves assignment and
tenant-role removal to the host.

The helpers set `authzura.system_write` locally. This flag prevents accidental
changes. Any connection can set it. See [Database privileges](security.md#native-database-privileges)
before granting write access.

## Filters and presets

Stored filters and checks wrap one expression in `{"v":1,"where":...}`.
An explicit true expression is `{"and":[]}`. System reads, updates and deletes
require a filter. Inserts require a check. Combine expressions with `and`,
`or` or `not`. Caller input to `Authzura.all_input/4` and `Authzura.scope_input/4`
uses a bare expression in the `filter` field. A complete request looks like
`{"filter":{"status":{"eq":"published"}}}`.

- Comparisons include `eq`, `neq`, `lt`, `lte`, `gt`, `gte`, `in` and `not.in`.
  Use `{"is":null}` or `{"is":"not.null"}` for null checks.
- `like` and `ilike` use SQL wildcards such as `%`. Stored patterns keep
  `*` literally. The PgRest names `cs` and `cd` express JSONB containment
  here. PostgreSQL array containment is unsupported.
- A plain string is a literal. Only an explicit operand such as
  `{"session":"user-id"}` reads a variable. Use `{"literal":...}` to
  disambiguate a literal object.
- A system preset can set a column from the session, for example
  `{"v":1,"set":{"author_id":{"session":"user-id"}}}`.
  The host applies the resolved presets from `Authzura.write_scope/4`.

## Configure the instance

Add this child after the repo in your supervision tree.

```elixir
native_child = {Authzura,
  name: MyApp.Native,
  repo: MyApp.Repo,
  source: {Authzura.Sources.Native, prefix: "authzura"},
  assignments: :table,
  tenant_session_variables: ["x-authzura-user-id"]}
```

The source repo holds policy and assignments. It defaults to the data repo.
For separate credentials, pass `:repo` inside the source options. Use a
read-only policy login for requests and a separate instance with a writer
login for administration. The examples use a single instance for both.

## Create and assign a tenant role

The following role can read only published articles within the base filter.
Verify that the actor can manage this tenant, derive from the reader role,
and assign the resulting role to this subject.

```elixir
{:ok, subset} =
  Authzura.Roles.create(MyApp.Native,
    tenant: "org-1",
    base: "reader",
    name: "published_reader",
    actor: "admin-7",
    permissions: [
      %{
        table: {"public", "articles"},
        operation: :select,
        columns: ["id", "title"],
        filter: %{"v" => 1, "where" => %{"status" => %{"eq" => "published"}}}
      }
    ]
  )

{:ok, _} =
  Authzura.Assignments.grant(MyApp.Native,
    tenant: "org-1", subject: {"user", "42"}, role: subset.id,
    actor: "admin-7", reason: "Editorial access"
  )
```

Only listed operations are available. Columns and root fields intersect,
the smaller row limit wins, and the base supplies presets and backend
restrictions. Tenant roles have no function grants. The base's select
permission must expose every column used in tenant filters or checks,
including write predicates. Tenant predicates run behind a SQL CASE guard,
use the input limits and permit only allowlisted variables. Relationships,
`exists` and regular expressions are unavailable to tenant predicates.

Use `Authzura.Roles.describe/2` for available fields, and review warnings
from `Authzura.Roles.copy_from_base/2` before saving a copy. Updates take
the role ID and current `lock_version`. A stale edit returns `{:error, :stale}`.
Pass the tenant on updates and deletions to check ownership. Deleting a role
removes its assignments and records each removal in the audit history.

## Resolve every request

Use a verified tenant and a stable, never-reused subject ID. An email address
can change owners. Single-tenant applications can use a constant tenant.
The host supplies trusted session variables, including the organization
used by the base predicate in this example.

```elixir
{:ok, native_session} =
  Authzura.Assignments.session(MyApp.Native,
    tenant: "org-1", subject: {"user", "42"},
    vars: %{"x-authzura-org-id" => "1"}
  )

{:ok, native_rows} =
  Authzura.all("articles", native_session, instance: MyApp.Native)
```

In the default `:table` mode, each call checks live assignments through the
source repo. One live role is selected automatically. With several, pass
`requested_role:` by ID or name. An unassigned request is forbidden even
when only one other role is available. The database checks expiry at
statement time. Inside a caller's repeatable read or serializable transaction,
revocation visibility is bounded by that transaction's snapshot. Resolve
again for each LiveView operation. An existing session does not recheck
the assignment.

An ordinary session or JWT cannot supply the assignment stamp. With JOSE
installed, `Authzura.JWT.verify/2` with `mode: :identity` verifies the token
and returns claims. Map those claims to a trusted subject and tenant before
calling `Authzura.Assignments.session/2`. Trusted jobs can use
`Authzura.Assignments.system_session/2` with a system role name.

With `assignments: :claims`, the host supplies a system role name or a tenant
role UUID with its matching `tenant:` in `Authzura.Session.new/2`. Use
`aliases: :native` to accept `x-authzura-*` alongside `x-hasura-*`.
Conflicting values fail. Tenant role names are refused. Predicates see the
base name, while permission lookup uses the resolved UUID.

## Transactions and retention

Pass `multi: Ecto.Multi.new()` or an existing multi to compose administration
writes with host operations on the source repo. Audit inserts commit or roll
back with their changes. Treat the multi's results as sensitive. Use
`Authzura.Assignments.revoke_subject/2` during user deletion. Omitting
`:tenant` revokes across all tenants. It can share the deletion transaction
only when both writes run through the same repo and database.

Retain audit events according to host policy. Use `Authzura.Native.Audit.prune/2`
with `repo:` set to the deploy repo and a UTC `before:` cutoff. The cutoff
itself is retained.
