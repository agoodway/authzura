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
tenant-role removal to the host. Functions use `--function public.search`
and `--function-permission public.search:reader`; `--drop` with `--function`
also drops its grants.

The helpers set `authzura.system_write` locally. This flag prevents accidental
changes. Any connection can set it. See [Database privileges](security.md#native-database-privileges)
before granting write access.

## Review the policy in files

`mix authzura.native.dump --repo MyApp.Repo --dir priv/policy` writes the
system roles, one file per tracked table and one per tracked function, with
sorted keys so the same rules give the same bytes. Grants are keyed by role
name. Commit the files and run the same command with `--check` in CI: it prints
`stale: <path>` for each file that differs and exits 1. Pass `--prefix` for a
schema other than `authzura`.

`mix authzura.check --repo MyApp.Repo --native` loads the native policy,
validates it as an instance does at boot, and prints each diagnostic with the
role's name. It exits 1 when a permission is denied.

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
base name, while permission lookup uses the resolved UUID. A role name set with
`Authzura.Session.with_role/3` is replaced by the resolved role's name.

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

## Moving from the Hasura source

`mix authzura.native.convert` reads the Hasura rules stored in `hdb_catalog` and
writes one native migration. The migration ends with a check that the native
rules decide like the Hasura rules, and rolls back when they differ. The task is
an [Igniter](https://hexdocs.pm/igniter) task: add `{:igniter, "~> 0.8"}` to your
deps. It reads the database and writes only the migration file.

The Hasura metadata and the native tables must be in one repo. A separate
metadata repo is not supported. One conversion moves one Hasura source.

Do the steps in order. Do not start a step before the one above it holds.

1. **Install the native schema.** In its own migration, call
   `Authzura.Native.Schema.up(version: 1)` (see
   [Install and upgrade](#install-and-upgrade); it needs PostgreSQL 18) and run
   it. Holds when `mix authzura.check --repo MyApp.Repo --native` runs without a
   `failed:` line. If the application logs in as a different database user than the deploy
   user, see [Setups that need more](#setups-that-need-more).
2. **Freeze the Hasura side.** Stop every writer of the Hasura metadata: the
   console, `hasura metadata apply`, a running engine and
   `mix authzura.metadata.apply`. Also stop changes to the foreign keys of
   tracked tables: Hasura reads relationships from the constraints, and the
   native rules store the columns. A change made after the check is not seen.
   Keep the freeze until step 5 is deployed.
3. **Convert.** Run `mix authzura.native.convert --repo MyApp.Repo` against the
   database whose Hasura rules you want to keep (production, or a copy of it).
   The options must be the values the running instance uses, see
   [Setups that need more](#setups-that-need-more). The file goes to the
   migrations directory Igniter derives from the repo name. If the repo's config
   sets another `priv:` path, move the file there. Holds when there is no
   `refused:` line (see the table below) and you have read the `ignored:` and
   `not read:` lines. Review the file and commit it. Role ids in it are fixed,
   so every database gets the same rules.
4. **Migrate and compare.** Run `mix ecto.migrate` with the deploy login on each
   database. The migration's last line is `check_hasura_equivalence/1`. When the
   two sources differ it raises and rolls back. Then compare the live database
   again, with the options that line holds (`prefix:`, `source_name:`,
   `accept_warnings:`), from a console of the running application or, in a
   release, with `bin/my_app rpc`:

   ```elixir
   {:ok, report} = Authzura.Compare.run(MyApp.Repo, source_name: "default")
   report.differences
   ```

   Holds when `report.differences` is `[]`, `mix authzura.check --repo MyApp.Repo --native`
   exits 0, and you have read the files from
   `mix authzura.native.dump --repo MyApp.Repo --dir priv/policy`. Commit them.
   With an `admin_role`, this is when to create its role, see
   [Setups that need more](#setups-that-need-more).
5. **Switch.** Change the instance child to
   `source: {Authzura.Sources.Native, prefix: "authzura"}` and
   `assignments: :claims`, so the session's role names the system role. Use the
   prefix from step 3.
   Callers of `Authzura.all_input/4` and `Authzura.scope_input/4` must send the
   native filter spelling: `eq`, not `_eq` (see
   [Filters and presets](#filters-and-presets)). Deploy. Holds when the reads of
   one role of each kind return what they returned before. The metadata writers
   may run again, but they no longer change what is enforced.
6. **Keep the way back.** Keep the Hasura tables and metadata until you are
   sure. From now on change rules only with native migrations: an edit in
   Hasura changes nothing. To undo, deploy the previous source first. Never roll
   the native migration back while an instance still reads the native tables:
   every request is then denied. A native change made after the switch is not in
   Hasura, so the Hasura source would enforce older rules, and may restore
   access that was revoked. Before undoing, bring the Hasura metadata to the
   current rules, and run `Authzura.Compare.run/2` again. Undo only when it shows
   no differences other than an `admin_role` you added.
7. **Clean up.** When every database that holds real rules has run the migration,
   delete its `check_hasura_equivalence` line, then drop `hdb_catalog`. The line
   runs again whenever migrations replay, including on an empty database, where
   the Hasura metadata no longer holds the matching rules.

Add `mix authzura.native.dump --repo MyApp.Repo --dir priv/policy --check` to CI
so a policy change that is not in the files fails the build. It exits 1 and
prints `stale: <path>` for each file that differs.

Exit codes: `mix authzura.check` exits 1 when a permission or a relationship
is denied, and with `--native` also when an insert, update or delete is refused.
On the Hasura source a refused write is a warning, so use `--strict` there. `mix authzura.native.convert` exits 1 on any
`refused:` line.

### Setups that need more

- **A different login for the application.** The application login needs the
  grants in [Database privileges](security.md#native-database-privileges). Run
  `mix authzura.check --native` with that login to see a missing grant.
- **A custom schema.** Pass `--prefix` to the convert task. The instance's
  source options and `Authzura.Compare.run/2` must carry the same `prefix:`; the
  migration's check line already does.
- **Several sources in the metadata.** The task refuses and lists their names
  until `--source` names one. The migration carries that name in its check, and
  `Authzura.Compare.run/2` needs the same `source_name:`. Pass the value the
  instance uses: the `:source_name` of its Hasura source option, else
  `default`. Other sources are not converted.
- **An `admin_role`.** The native store has no role of that name after the
  conversion, so a session with it is denied. Compare does not compare
  `admin_role`. After step 4, add a system role with that name in a migration
  (`transition/2` with a `{:role, name}` step and a role id you generate once).
  `Authzura.Compare.run/2` then reports exactly that one role as a difference.
  That is expected. Write the dump again, as it now holds the role. Keep
  `admin_role: name` in the instance options. Sessions
  with that role bypass the rules, as before.
- **A rule you accept.** `--accept-warning KIND` converts despite every warning
  of that kind and writes it into the migration's check. A denied permission
  is never accepted. Repeat the flag for each kind.
- **A role claim you rename.** A role renamed to fit the native name rules must
  also be renamed in the sessions and tokens that carry it.

### What the converter does with a rule

A `"*"` column list becomes the columns the table has now, so a column added
later is not granted. A relationship on a foreign key is written with its
columns.

It refuses, all reasons together, and writes no file. Fix each in Hasura, then
convert again:

| `refused:` reason  | What to do                                                                                              |
| ------------------ | ------------------------------------------------------------------------------------------------------- |
| `denied`           | Authzura refuses to load the rule, or a table, function or relationship is missing. A denied write is refused too. Run `mix authzura.check` |
| `warning`          | Fix it, or pass the kind shown at the end of the line to `--accept-warning`                              |
| `inherited_roles`  | Remove the inherited roles; the native schema has none                                                   |
| `insert_columns`   | An insert permission without `columns`: list them (Hasura allows every column, the native rules none)    |
| `role_name`        | Rename the role to lowercase letters, digits and `_`, starting with a letter                             |
| `unencodable`      | A relationship or column named `and`, `or`, `not` or `exists` in a filter, a limit over 2147483647, or a `jsonb` value that changes. Change the permission |

A warning that is not accepted refuses the conversion; a denial is a permission
Authzura would refuse at runtime.

It ignores, and prints as `ignored: <kind> <table> <role>`: computed field
grants, subscription root fields and custom GraphQL names. It prints
`not read: <path>` for the parts of the document it does not read: other
sources, actions, remote schemas, remote relationships and event triggers.

It fails with `:inexact_document` when a number in the Hasura metadata would be
rounded on reading; shorten that number. A native migration needs the isolation
level `read committed`, the PostgreSQL default, and is refused at another one.

Set the repo's Postgrex `:types` in the repo's config
(`config :my_app, MyApp.Repo, types: MyApp.PostgresTypes`). Without it, columns
of extension types, such as PostGIS, give warnings.
