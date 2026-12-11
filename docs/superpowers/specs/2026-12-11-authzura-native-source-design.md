# Authzura Native Source: Own Schema, Tenant Roles, Role Assignments

Date: 2026-12-11
Status: Draft for owner approval (two independent adversarial reviews of the
historical plan, two of the assignment model, one of the schema)

## Intent

Authzura today enforces Hasura v2 permissions on Ecto queries. Its core,
Hasura's permission model (per role, per table, per operation: a row filter,
columns, a check, presets, a limit) and the way those filters compile into
Postgres, is the part worth keeping. Teams leaving Hasura want that core
without Hasura, and then want what Hasura cannot do: roles that an
application's own customers (tenant admins) create at runtime, role
assignments stored in the database with expiry and an audit trail, and later
combined roles.

This design adds a second permission source, the **native source**, backed
by Authzura's own `authzura` Postgres schema. It becomes the recommended
default for new apps. Hasura stays a fully supported source with no
behaviour change.

Authzura is a general-purpose open-source library for Elixir apps that use
Ecto. Nothing here is fitted to one application: a deployment may have no
custom roles or thousands of them.

### Roadmap (three projects, in order)

1. **Native source** (this document).
2. **Combined roles** in the shared enforcement layer, Hasura inherited-role
   semantics: a session holds several roles, rows are OR'd, a cell is
   returned only when a role granting that column admits that row, every
   other cell is `null`. Reads only, as in Hasura. Serves both sources; it
   also closes today's "inherited roles are denied" Hasura gap. Separate
   design.
3. **Hasura-to-native converter**, `mix authzura.convert`: reads Hasura
   metadata (from `hdb_catalog` by default, a metadata directory with
   `--dir`), writes native rows, refuses any permission Authzura denies, and
   gates on the two sources loading equal effective permissions. Separate
   design; it depends on 1, and on 2 for Hasura inherited roles.

## Goals

1. A native `Authzura.Source` reading the `authzura` schema, producing the
   same snapshot and permission model the Hasura source produces, so
   checking, compiling and executing are reused.
2. The `authzura` schema installed and upgraded with EctoEvolver.
3. Relational storage: roles, permissions, relationships, function grants,
   assignments, audit, versions. JSONB only for filter, check and preset
   values.
4. A stored filter format using PgRest operator names, mapping one-to-one
   onto `Authzura.AST`.
5. Developer-defined (system) roles authored in Ecto migrations with exact
   rollback.
6. Tenant roles created and edited at runtime, each narrowing one system
   base role, never able to exceed it.
7. Role assignments in `authzura.user_roles`, resolved per request with
   immediate revocation, without assuming anything about the host's users
   table.
8. Cost proportional to use: a tenant role edit reloads that role only; an
   app with no tenant roles pays nothing extra.

## Non-goals

- Combined roles (project 2) and the converter (project 3).
- An admin UI. The library ships a validated write API and a description
  API; hosts build their UI. A separate optional package may come later.
- Yes/no capability permissions ("can export"). Easy to add later as a list
  on a role.
- Authenticating anyone. The trust model is unchanged: the host builds
  sessions from values it verified.
- A PgRest-text input syntax (`status=eq.draft`). The stored form is JSON;
  a text front end can come later.
- Changing any Hasura-source behaviour, or making native the implicit
  default for an existing configuration.

## Anti-goals (a failure even if it works)

- A tenant admin able to read, through any role they author, a row, column or
  cell their base role does not grant, including by probing with filters.
- Any path where a tenant edit, a lost notification, a cache or a race makes
  a revoked permission or assignment live beyond its documented bound.
- A second filter compiler, validator, cache or migration engine next to the
  existing ones.
- One edit reloading every tenant's policy, or a load stalling the VM.

## Constraints

- Every existing invariant holds: deny by default, never approximate, input
  fence, bounded telemetry (names, counts, classes; never session values,
  literals or role-authored filter content), read-only reads, staleness
  bound.
- Hasura users see no change and still get "Authzura adds no tables".
- Postgres only. Target the latest Postgres used in CI.
- Reuse: `Authzura.Source`, `Authzura.AST`, `Authzura.Validator`,
  `Authzura.Compiler`, `Authzura.Scope`, `Authzura.Store`,
  `Authzura.Migration`'s step model, EctoEvolver. Where existing code cannot
  do something, extend it at the smallest point; never build a parallel
  version.
- No mention of any private application in this public repository.

## Approaches considered

- **A. Relational tables, per-role lazy loading of tenant roles (chosen).**
  System policy loads as today; tenant roles load lazily, one role at a time,
  each with its own version. Cost: the Store gains a second, ETS-backed
  cache. Chosen because it is the only option where a tenant edit costs one
  role, not everyone.
- **B. One policy document** (`authzura.metadata`, like `hdb_metadata`).
  Reuses nearly everything and makes the converter trivial, but every tenant
  edit rewrites and reloads everyone's policy and concurrent edits contend on
  one row. Fails goal 8. Rejected.
- **C. A without the tenant cache at first.** Fastest to ship, slow at scale;
  adding the cache later reworks the Store under a live feature. Rejected.

Ruled out earlier: the historical plan's materialized views, Nebulex/Redis
policy cache, multi-role "most permissive wins" merging (it leaks across
row/column combinations), its own filter builder, and its SQL importer
(`docs/original-planning.md`, historical).

## Design

### 1. Schema (`authzura`, EctoEvolver version V01)

Installed by `Authzura.Native.Schema` (`use EctoEvolver`, raw SQL in
`priv/authzura/sql/versions/v01/`, `$SCHEMA$` placeholder, default prefix
`authzura`). The host calls it from one of its own migrations, as Oban
hosts do.

| Table | Columns (essentials) | Constraints |
|---|---|---|
| `roles` | `id uuid`, `tenant_id text` (NULL only for system roles), `name text`, `description`, `is_system bool NOT NULL`, `base_role_id uuid`, `base_is_system bool GENERATED ALWAYS AS (true) STORED`, `lock_version bigint`, timestamps | `CHECK (is_system = (tenant_id IS NULL))`; `CHECK (is_system = (base_role_id IS NULL))`; unique `name` among system roles (partial index), unique `(tenant_id, name)` among tenant roles; unique `(id, is_system)` and FK `(base_role_id, base_is_system) REFERENCES roles (id, is_system) ON DELETE RESTRICT`, so a base is always a system role; `tenant_id` and `is_system` immutable after insert (trigger); name format `^[a-z][a-z0-9_]*$` |
| `tracked_tables` | `table_schema`, `table_name` | primary key; system-authored. A table is part of the policy whether or not any role has a grant on it (`exists` targets, relationship targets) |
| `tracked_functions` | `function_schema`, `function_name` | primary key; a tracked function with no grant is "tracked, nobody may execute", as in `Snapshot.functions` |
| `permissions` | `id`, `role_id` FK `ON DELETE CASCADE`, `table_schema`, `table_name`, `operation` (`select`/`insert`/`update`/`delete`), `columns text[]`, `filter jsonb`, `check jsonb`, `presets jsonb`, `row_limit int`, `allow_aggregations bool`, `root_fields text[]`, `backend_only bool` | unique `(role_id, table_schema, table_name, operation)`; `columns` explicit (no `*`); operation-specific fields only where they apply |
| `relationships` | `table_schema`, `table_name`, `name`, `kind` (`object`/`array`), `target_schema`, `target_table`, `local_columns text[]`, `remote_columns text[]` (paired by position) | unique `(table_schema, table_name, name)`; equal non-zero array lengths; system-authored only |
| `function_permissions` | `function_schema`, `function_name` (FK to `tracked_functions`), `role_id` FK to a **system** role | unique per function and role; tenant roles hold no function grants in v1 |
| `user_roles` | `id`, `tenant_id text not null`, `subject_type text not null default 'user'`, `subject_id text not null`, `role_id` FK `ON DELETE CASCADE`, `expires_at`, `granted_by text`, `granted_at` | unique `(tenant_id, subject_type, subject_id, role_id)`; trigger: role is a system role or belongs to `tenant_id`; index on `(tenant_id, subject_type, subject_id)` and on `role_id` |
| `audit_events` | `id`, `occurred_at`, `tenant_id`, `actor text`, `kind`, `role_id`, `role_name`, `subject_type`, `subject_id`, `before jsonb`, `after jsonb`, `reason` | no FKs (ids and names stored as values); append-only (UPDATE/DELETE revoked from the runtime role); index `(tenant_id, occurred_at)` |
| `policy_versions` | `partition text` (`'system'` or `'role:<uuid>'`), `version bigint` | primary key `partition` |

Rules:

- **Version bumps are triggers, not convention.** Triggers on `roles`,
  `permissions`, `relationships`, `tracked_tables`, `tracked_functions` and
  `function_permissions` upsert
  (`INSERT ... ON CONFLICT DO UPDATE SET version = version + 1`) the row of
  every affected partition, old and new: `system` for system roles, tracked
  objects, relationships and function grants; `role:<id>` for a tenant role.
  A tenant role's partition row is created with the role. The row lock
  serialises writers per partition. `user_roles` does not bump versions:
  assignments are never cached.
- **Versions survive restores.** A partition's version is
  `{counter, digest}`, the digest an `md5` computed in SQL over the
  partition's rows in a fixed order, as the Hasura source pairs
  `resource_version` with a document digest. A restored or repointed
  database with a reused counter but different grants is a new version.
- **Reserved names are race-free.** System role names are reserved: a
  tenant role may not take a system role's name, and a system role may not
  take a name a tenant role already uses. Both checks run in one trigger
  that first takes `pg_advisory_xact_lock` on the name, so concurrent
  inserts of the same name serialise and the second sees the first.
- The instance's `admin_role` can never be a tenant role or be granted
  through `user_roles` to a tenant role.
- Role identity is the `id`. The name is a label for people and diagnostics.

### 2. Stored filter format

Filter, check and preset values are JSON with a format version:
`{"v": 1, "where": <expr>}`.

```
expr     := {"and": [expr, ...]} | {"or": [expr, ...]} | {"not": expr}
          | {"<column>": {"<op>": operand}}
          | {"<relationship>": expr}                 (system roles only)
          | {"exists": {"table": [schema, name], "where": expr}}  (system roles only)
operand  := scalar or array literal | {"literal": <any JSON>} | {"session": "<name>"}
```

An object operand is always a tag: `{"session": ...}` or `{"literal": ...}`.
A jsonb object literal must be wrapped in `{"literal": ...}`, so no stored
value is ever ambiguous between a literal and a session reference.

Operators use PgRest names and map onto existing AST operators:

| Native | AST | Native | AST |
|---|---|---|---|
| `eq` `neq` `gt` `gte` `lt` `lte` | same | `in`, `not.in` | `in`, `nin` |
| `is: null`, `is: "not.null"` | `is_null` true/false | `like`, `not.like` | `like`, `nlike` |
| `ilike`, `not.ilike` | `ilike`, `nilike` | `match`, `not.match` | `regex`, `nregex` |
| `imatch`, `not.imatch` | `iregex`, `niregex` | `cs`, `cd` | `contains`, `contained_in` |

Native-only keys, so Hasura policies convert without loss: `similar`,
`not.similar`, `has_key`, `has_keys_any`, `has_keys_all`. Anything else
(`ov`, `fts`, `isdistinct`, jsonpath, column comparisons, `_cast`) is an
unknown operator and denies with a diagnostic, as today.

- `like` patterns use SQL `%` and `_` as written; PgRest's `*`-to-`%`
  translation does not apply to stored filters.
- `cs` and `cd` take PgRest's names but Authzura's existing meaning: jsonb
  containment (`@>`, `<@`) on jsonb columns. PgRest's array-column
  containment is not supported in v1; documented as a difference.
- `{"session": "user-id"}` names a session variable without prefix; the
  source resolves it to the session's internal key. A literal string is
  always a literal: no magic strings.
- The parser lives in the native source (`Authzura.Sources.Native.Filter`)
  and produces `Authzura.AST`, as `Authzura.Sources.Hasura.BoolExp` does for
  Hasura. Shared limits (depth, nodes, patterns, list sizes, backreferences)
  are reused, not re-implemented.

### 3. System roles and migration helpers

System roles, their permissions, relationships and function grants are
authored in Ecto migrations with helpers that follow `Authzura.Migration`'s
step model: every step states `from:` and `to:`, up compares `from:` with
what is stored, down restores `from:` exactly, a mismatch refuses, nothing
cascades. A transition is validated as a whole (Validator against the live
database, inside the migration's transaction) before it commits.

Helpers: `replace_role/2`, `replace_permission/4`, `replace_relationship/4`,
`replace_function_permission/3`, `transition/1`, plus
`mix authzura.gen.native_migration` (Igniter, like
`mix authzura.gen.metadata_migration`) to prefill `from:` from the live rows.
The step/transition machinery is extracted from the existing
`Authzura.Migration` rather than duplicated; the Hasura helpers keep their
public API.

Steps carry the role's `id`, so a rollback that restores a role restores the
same UUID. Steps never cascade: a step that drops a system role refuses
while that role has assignments or tenant roles built on it
(`:has_dependents`), on up and on down alike. The helpers lock the role row
for the transition so a concurrent grant cannot slip in between the check
and the drop. Rolling back a migration therefore never silently deletes
assignments made after it ran.

### 4. Tenant roles

A tenant role belongs to one tenant and names one system **base role**. Its
effective permission is always derived from the base when it is loaded, never
trusted from what was saved:

| Field | Effective value |
|---|---|
| operations | only those the base has; a tenant permission on a table or operation the base lacks is denied |
| row filter | base filter AND the tenant filter, the tenant filter **fenced**: `base AND (CASE WHEN base THEN tenant ELSE false END)` |
| columns | intersection of tenant and base columns |
| `row_limit` | the smaller |
| `allow_aggregations` | both must allow |
| `root_fields` | intersection |
| check (insert/update) | base check AND tenant check |
| presets | the base's; tenant roles cannot set presets |
| `backend_only` | the base's |
| function grants | none in v1 |

**Session context inside a tenant role.** Every predicate and preset of a
tenant role, base and tenant alike, sees the base role's **name** as the
role session variable. A base predicate written as
`role neq 'guest'` therefore behaves exactly as it does for the base role
itself; it never sees a tenant role's UUID or name.

A tenant role has access only to the tables it lists (deny by default). The
write API offers "copy from base" for convenience.

**A tenant filter is untrusted input.** Restricting selected columns does
not stop a filter from probing a hidden one (`salary gt 100000` on a column
the base hides, binary-searched), so tenant filters follow input rules:

- every column referenced must be in the base's select columns;
- no relationships and no `exists` (v1);
- session variables only from an instance allowlist
  (`tenant_session_variables`, default empty);
- the input limits (8 levels, 100 nodes, list caps), reused from the input
  parser rather than re-implemented;
- no `match`, `imatch` or `similar` (and their negations) in v1: a stored
  regular expression would run on every read with no caller input, outside
  the input path's pattern pre-check and `input_pattern_timeout`. `like` and
  `ilike` are allowed;
- compiled behind the fence, never on the trusted path.

**Write predicates.** A tenant role may narrow a write operation only on a
table where its base also has a select permission, and the tenant's write
filter and check reference only the base's select columns. The tenant write
filter is fenced behind the base's select filter AND the base's write
filter, so a write can never probe, through affected-row counts or check
outcomes, rows the base cannot read.

**Enforcement extension: one shared composition point.**
`Authzura.Model.Permission` gains three optional fields: the tenant
filter and the tenant check (both fenced), and a guard (the base's select
filter, for tenant write predicates). A single function composes a permission's predicate,
`base AND (CASE WHEN base THEN tenant ELSE false END)`, reusing the CASE
construction already used for input filters, and every consumer calls it:
`Authzura.Scope` (roots), `Authzura.Preload.Tree` (each preload level),
and `Authzura.WriteScope` (write target and check). Today preloads and
`WriteScope` compile the template filter themselves; they move to the
shared function. No second compiler.

**Validation.** `Authzura.Validator` today checks select filters only. It
is extended to type-check fenced tenant filters, insert/update checks and
presets, for every source. Write-time validation (below) and load-time
validation call the same code.

A tenant check follows the same input rules as a tenant filter. Every table a
tenant role names has a base permission, so the tables a native policy can
touch are always the system partition's tables.

When the base later changes, every tenant role built on it is rebuilt on its
next use (see 6). The effective permission is always the intersection of base
and tenant: a base narrowing narrows tenant roles automatically, and a base
widening widens a tenant role only up to what the tenant role itself
lists. A
filter that no longer compiles (a dropped column) denies that permission,
with a diagnostic on that role.

Write-time validation runs the same derivation and Validator checks against
the current system partition so a tenant admin gets errors when saving, not
silent denials later. It is feedback only; load-time derivation is the
guarantee.

### 5. Role assignments and sessions

**Assignment mode, one per instance** (`assignments:` option):

- `:table` (default for the native source): the host passes a verified
  identity and tenant; Authzura resolves roles from `user_roles`. JWT role
  claims grant nothing in this mode.
- `:claims`: roles come from the host or JWT claims, as with Hasura today.
  With the native source, a claim names a system role by name or a tenant
  role by **id** (never a tenant role name: a deleted and recreated name
  must not hand an old token the new role). The role must be a system role
  or belong to the session's tenant; anything else is denied.

Never both at once.

**The mode is enforced, not advisory.** A native instance in `:table` mode
accepts only sessions that `Authzura.Assignments` built for that instance:
the session carries an assignment stamp (instance and tenant), and every
enforcement entry point (`scope`, `all`, `one`, `get`, the input
functions, `filter_rows`, `write_scope`, function authorization) refuses a
session without a matching stamp with `{:error, :forbidden}`. A session
from `Session.new/2` or `JWT.verify/2` cannot bypass assignment
resolution by accident. Trusted backend code that needs a system role
(jobs, the `admin_role`) uses `Assignments.system_session/2`, which
accepts system roles only.

**Resolution (`:table`).** `Authzura.Assignments.session(instance, opts)`
with `tenant:`, `subject: {type, id}`, `requested_role:` and session
variables runs one indexed query joining `user_roles` to `roles`, requiring
`role.tenant_id = tenant OR role.is_system` and
`expires_at IS NULL OR expires_at > statement_timestamp()` (database time at
the statement, not at the start of a surrounding transaction), and returns
an `Authzura.Session`. It runs as its own statement on a fresh snapshot;
called inside a caller's `REPEATABLE READ` or stricter transaction, the
revocation bound is that transaction's snapshot, which the guide states.

- An explicit `requested_role` must be one of the live assignments, however
  many there are.
- One live assignment and none requested: that role.
- Several: `requested_role` (a role id or name in this tenant) must be one of
  them; with none requested, `{:error, {:invalid_session, :role_required, _}}`.
  A role is never picked silently. (Project 2 lets a session hold several.)
- None: `{:error, :forbidden}`.

The query runs through the source's `:repo`. No cache: revocation and
expiry take effect at the next session build. Hosts
with long-lived processes (LiveView sockets) re-resolve per operation; the
guide says so. A host that wants a cache adds its own and owns its TTL.

**Session changes.**

- `Authzura.Session` gains `tenant` (nil for Hasura; set by
  `Assignments.session/2`, or by a `tenant:` option of `Session.new/2` in
  `:claims` mode) and carries the role **id** (as a string) for native
  roles, also under the internal role variable; the name is kept for
  diagnostics. A native read without a tenant on the session can use system
  roles only.
- For native instances only, session variables accept `x-authzura-*` as an
  alias of `x-hasura-*`; conflicting spellings of one name are an error
  (existing rule). Hasura instances keep today's behaviour exactly.
- The session keeps the role id (for lookup) separate from the role session
  variable that predicates see (the role name; for a tenant role, its base's
  name, section 4).
- `Authzura.JWT.verify/2` gains an identity-only mode (no role claims
  required) for `:table` mode, returning verified claims for
  `Assignments.session/2`.
- The `admin_role` bypass matches only a resolved system role, never a name
  supplied by a tenant.

**Write API** (`Authzura.Assignments`): `grant/2` (with `expires_at`,
`actor`), `revoke/2`, `revoke_subject/2` (idempotent; hosts call it when
deleting a user), `list_for_subject/2`, `list_for_role/2`. Each returns or
accepts an `Ecto.Multi` step so hosts can run it in their own transaction,
and writes an `audit_events` row in the same transaction. Whether the actor
may grant is the host's decision; the library enforces tenant integrity.
Writes use the source's `:repo`, which may differ from a read-only instance
repo. The `authzura` schema lives in the source repo's database. A host's
own user deletion shares a transaction with `revoke_subject/2` only when
its data is in that database; otherwise the host calls it separately, as
the guide says.

Docs state: `subject_id` must be a stable, never-reused id (not an email).

### 6. Store: system generation plus a tenant role cache

**System partition.** Tables (introspected), system roles, relationships and
function grants load through the existing `Source.load/1` into the existing
generation and `:persistent_term`, polled by the existing version check. The
native `version/2` returns the `system` partition version plus the tracked
tables' structure fingerprint, as the Hasura source does.

**Tenant roles.** A new ETS-backed cache owned by the Store's supervisor
(not `:persistent_term`: every write there triggers a VM-wide GC):

- Key: role id. Entry: the role's effective permission templates (section 4),
  its tenant, its `role:<id>` version, the system generation `seq` it was
  derived against, and `confirmed_at`.
- **One policy view per operation.** At the start of every operation the
  caller resolves an immutable view: the published system generation plus,
  for a tenant role, that role's cache entry (which must have been derived
  against that same generation `seq`). Every step of the operation (column
  checks, filter parsing, SQL build, preloads, write scope) uses that view
  and never looks the permission up again, so a cache swap mid-operation
  cannot change the policy under it. Reads and `write_scope/4` share this
  resolution in `Authzura.Store.Generation`; `WriteScope` stops reading
  `snapshot.permissions` directly. The session's tenant must equal the
  entry's tenant, else `:forbidden`. Compiler and executors see an ordinary
  permission.
- **Conditional publication.** A cold load or refresh inserts its entry
  only if, when it finishes, the instance incarnation, the system `seq` and
  the role's version are still the ones it started from (an ETS
  compare-and-insert); otherwise it discards the result and the next use
  loads again. Freshness stamps use the time the check started, as the
  Store does today. Freshness, retry and backoff reuse the Store's existing
  logic, parameterised; they are not re-implemented.
- **Cold load.** A miss loads that role (its row, permissions and base) in
  one repeatable-read transaction through a new optional source callback,
  derives and validates it against the current system generation, and
  inserts it. Single-flight per role, outside the Store process, bounded
  concurrency, a load timeout; on timeout or failure the read fails closed
  with `:not_ready` and the role backs off. A role that does not exist is
  cached as absent briefly.
- **Consistency.** An entry derived against an older system `seq` is never
  served; it is rebuilt on next use. A system change therefore rebuilds only
  roles that are used, lazily, behind single-flight: no eager revalidation
  of every tenant role.
- **Freshness.** Each poll reads the `system` version and, in one query, the
  `policy_versions` rows of the cached roles. A changed role is dropped (and
  reloaded on next use). `confirmed_at` is renewed per entry by the poll; an
  entry is stale if its own or the system generation's confirmation is older
  than `max_staleness`. An uncached role has no staleness.
- **Bounds.** `max_tenant_roles` (default 10,000) with least-recently-used
  eviction, and idle eviction. At the cap, eviction, never refusal.
- **Reload.** `Authzura.reload/1` reloads the system generation and drops
  every cached tenant role. The native source requires a finite
  `max_staleness` outside tests, as `read_only: :connection` does today.
- **Diagnostics.** Per role, queryable via `Authzura.diagnostics/2` with a
  `role:` option; never logged per role.
- Apps with no tenant roles never touch the cache.

**Source behaviour extension.** Optional callbacks, so the Hasura source is
unchanged: `load_role(opts, role_id, snapshot)` and
`role_versions(opts, role_ids)`.

### 7. Tenant role write API

`Authzura.Roles` (tenant roles only; system roles change through
migrations): `create/2`, `update/2` (optimistic: the role's
`lock_version` is checked and bumped by every change to the role or any of
its permissions), `delete/2` (assignments cascade; audit survives),
`copy_from_base/2`, `describe/2` (the tables, operations, columns and
session variables a tenant role built on a given base may use, for host UIs).
All run derivation and validation first (section 4), write audit rows in the
same transaction, and accept or return `Ecto.Multi`.

### 8. Deployment, privileges and logging

- **Schema versions.** Hosts install and upgrade through
  `Authzura.Native.Schema` with an explicit target version in each host
  migration (`up(version: 1)`), and a fixed EctoEvolver tracking object, so
  a library upgrade never changes what an old migration does. A schema
  upgrade that changes data documents its down behaviour; a down migration
  that would drop policy data refuses unless forced.
- **Mixed versions during a deploy.** A node running an older library
  version must keep reading a newer schema version (new columns additive);
  a breaking schema change needs a two-step release, documented per version.
- **Privileges.** Three roles, documented with grants in the Security guide:
  - runtime (reads): `SELECT` on the policy tables and `user_roles`;
  - tenant-admin writes (the write APIs): `INSERT`/`UPDATE`/`DELETE` on
    `roles`, `permissions` (tenant rows only: a trigger refuses system-row writes unless the
    transaction set `authzura.system_write`, which only the migration
    helpers do. This guards against accidents only, since any role can set it;
    the grants bound the system-only tables and `audit_events`, and full
    isolation of system rows needs tenant writes to go through a separate
    service whose role has no DML on system rows), `user_roles`, `INSERT` on
    `audit_events`;
  - deploy (migrations): everything, including system rows and audit
    pruning. Nobody else may `UPDATE`, `DELETE` or `TRUNCATE`
    `audit_events`.
- **Logging.** Queries that read or write policy rows, assignments and audit
  rows run with the repo's query log and query telemetry off, as the Hasura
  catalog queries do today: they carry filters, session-derived values and
  subject ids. Authzura's own telemetry stays bounded (no role names of
  tenant roles, no subject ids, no filter content).

### 9. Configuration

```elixir
{Authzura,
 name: MyApp.Authz,
 repo: MyApp.Repo,
 source: {Authzura.Sources.Native, prefix: "authzura"},
 assignments: :table,
 tenant_session_variables: ["x-authzura-user-id"],
 max_tenant_roles: 10_000}
```

An existing configuration with no `:source` keeps the Hasura source.
Single-tenant apps pass one constant tenant id.

### 10. Testing

- Unit: filter format parser (every operator, negations, session operands,
  errors with paths), derivation table (section 4) incl. base changes.
- Property: for random base and tenant roles, the effective rows and columns
  of the tenant role are a subset of the base's, for every session; a
  tenant filter referencing hidden columns is refused.
- Side-channel: a tenant filter that would error or slow on hidden rows does
  not, using the existing fence regression approach.
- Store: cold load, single-flight, timeout fail-closed, eviction, system
  `seq` mismatch rebuild, per-entry staleness, lost-poll recovery.
- Assignments: cross-tenant grant refused (trigger and query), expiry on DB
  time without writes, several assignments without `requested_role` refused.
- Migration helpers: exact rollback, mismatch refusal, reserved-name
  collision.
- Equivalence: a system-roles-only native policy built from a Hasura fixture
  enforces identical results (a precursor of the converter's gate).
- Concurrency, with two real connections: the same name reserved by a
  system and a tenant insert; grant against role delete; revocation during
  a cold load; a cache swap during an operation (the pinned view holds).
- Through public APIs: hidden-row writes (affected counts and check outcomes
  never reveal rows the base cannot read), preloads under a tenant filter,
  a `:table`-mode instance refusing unstamped sessions, role-name reuse in
  `:claims` mode.
- Containment is tested on predicates and full result sets, separately
  from `LIMIT`: narrowing before `LIMIT 1` may legitimately return a
  different row.

### 11. Documentation

New guide `docs/guides/native.md`; Configuration, Querying and Security
guides gain native sections; README stays overview-level and notes that
the native source adds the `authzura` schema while the Hasura source adds
no tables. The stale "writes are never enforced" text in the Security
guide is corrected.

## Decided with the owner

- Approach A; Hasura remains a full source; native is the default for new
  configurations only.
- Order: native source, then combined roles, then converter.
- Relational storage, JSONB only for expressions and presets.
- Tenant roles narrow a developer-defined base role.
- Assignments in `authzura.user_roles`, no coupling to the host user table,
  one assignment mode per instance.
- No overfitting: sizes from zero to thousands of tenant roles.

## Calls made by Claude (owner to check)

- Role id (not name) is what the enforcement layer sees for native roles.
- Several live assignments with no requested role is an error.
- Deleting a role cascades its assignments; audit survives.
- Tenant roles may narrow write permissions (only where the base can also
  select) but never set presets; no function grants in v1.
- Tenant filters: no relationships, `exists` or regex/`similar` in v1;
  session variables only from an allowlist (default empty).
- Inside a tenant role, predicates see the base role's name as the role
  variable.
- `:table` mode is enforced by a session stamp; trusted code uses
  `Assignments.system_session/2` for system roles.
- In `:claims` mode, tenant roles are claimed by id, never by name.
- The `authzura` schema lives in the source repo's database.
- Tracked tables and functions are stored independently of grants.
- Relationships are global and system-authored.
- `x-authzura-*` accepted as an alias of `x-hasura-*`.
- Native-only operator keys (`similar`, `has_key*`) for lossless conversion.
- `max_tenant_roles` default 10,000 with LRU eviction.
- Audit retention is the host's job; the library provides a prune function.

## Left to the builder

- Module names below the public API; ETS ownership and table options.
- Exact SQL of triggers and indexes, within the constraints above.
- How the step model is extracted from `Authzura.Migration`.
- Telemetry event names for cold loads, evictions and assignment resolution,
  within the bounded-metadata rule.
