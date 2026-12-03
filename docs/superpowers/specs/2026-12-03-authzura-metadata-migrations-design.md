# Authzura metadata migrations: design

## Intent

Stage 1 (`mix authzura.metadata.apply`, see
`2026-12-03-authzura-metadata-apply-design.md`) writes a Hasura v2 metadata
YAML directory into `hdb_catalog.hdb_metadata` without a Hasura server. The
YAML directory stays the source of truth.

Stage 2 lets a host app give up the YAML directory and manage the same
metadata with ordinary Ecto migrations. A permission change becomes a
migration next to the schema change it belongs to: reviewed, ordered and
rolled back the same way. The switch is optional and one-way. A project uses
the YAML directory or migrations, never both.

## Goals

1. **One-time converter.** `mix authzura.metadata.convert` turns a YAML
   directory into one baseline Ecto migration. It proves the baseline
   reproduces the document `metadata apply` would write for the same
   directory (`jsonb` equality) before writing the file.
2. **Helpers for every metadata object Authzura enforces** (§ Scope), usable
   in an Ecto migration's `change/0`.
3. **Exact rollback.** `mix ecto.rollback` of any single helper migration
   restores exactly the prior state of every object it touched (`jsonb`
   equality, including key absence and array order).
4. **Refuse rather than guess.** A migration whose recorded starting state
   does not match the database fails with a message naming the object, the
   expected value's summary and the stored value's summary, and changes
   nothing.
5. **Validate every result** with the same check `metadata apply` uses
   (`Sources.Hasura` translation plus `Authzura.Validator`), against the
   schema as the migration's own transaction sees it.
6. **A generator** writes the migration file, filling the starting state
   from the live database, so nobody types a prior value by hand.
7. Stay generic: nothing names a host app or its domain.

## Non-goals

- Event triggers, remote schemas, remote relationships, cron triggers,
  actions, custom types, REST endpoints, query collections, allow lists,
  API limits, network, metrics, OpenTelemetry and backend configs. The
  converter refuses a directory where any of these is non-empty and names
  each one to remove first (stage 1's rule, applied to all of them).
- Actions and custom types are out of scope too, unlike stage 1, which can
  carry them over with `--skip-actions`. The primary host's actions are no
  longer served (its server has no route for their handler), so it deletes
  `actions.yaml` and `actions.graphql` before converting. No opaque
  carry-over, because later migrations would need rules for sections
  nothing reads.
- Inherited roles. The primary host has none. The converter refuses a
  directory with any; a later helper can add them.
- Running YAML and migrations side by side, or converting back to YAML.
- Porting a host's Hasura SQL migrations to Ecto (a separate follow-up).
- Switching any host over. This stage ships the capability in the library,
  tested with Authzura's own Ecto test migrations. A host whose schema still
  comes from another migration tool must run that tool first; the guide
  says so.
- Small additive edits (`add_select_columns`) in this stage (§ Approaches).

## Anti-goals

- Authzura adds no table, column or function of its own to the host
  database. It writes only the Hasura-owned `hdb_catalog` objects stage 1
  already writes.
- No helper ever writes a value it did not check first. No silent merge,
  no "last write wins".
- No Postgres-side logic. Helpers are Elixir; Postgres sees the same SQL
  stage 1 sends.

## Scope

Measured against the primary host's metadata (263 tables, 55 functions).
Everything it uses is covered; nothing else is.

| Object                       | Address                                  | Notes                                                                                                                         |
| ---------------------------- | ---------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| Source                       | `{source}`                               | Whole entry minus `tables` and `functions`: `kind`, `configuration` (connection info, usually `from_env`), customization        |
| Tracked table                | `{source, schema, table}`                | Whole entry minus permissions and relationships: `configuration` (custom name, custom root fields, column config), `computed_fields` (preserved as metadata; Authzura still does not enforce computed fields) |
| Permission                   | `{source, schema, table, op, role}`      | `op` is select, insert, update or delete. Whole `permission` map plus `comment`                                               |
| Relationship                 | `{source, schema, table, kind, name}`    | `kind` is object or array; foreign key and manual configuration                                                              |
| Tracked function             | `{source, schema, function}`             | Whole entry minus permissions: `configuration` (session argument, exposed as, custom root fields), `comment`                  |
| Function permission          | `{source, schema, function, role}`       |                                                                                                                               |

Usage in the primary host, for test weighting: 240 tables with select
permissions (146 with aggregations, 2 with a limit), 49 insert, 53 update and
42 delete; column presets; filters with `_and`, `_or`, `_exists` and session
variables; 119 object and 43 array relationships (foreign key and manual);
root-field lists on about 10 permissions; custom root fields, column config
and computed fields with comments on a handful of tables; one backend-only
permission; 54 functions, most with a session argument and permissions, some
exposed as mutations.

## Approaches

**A. State the whole object, with its prior value in the file (chosen).**
Each step names an object, the value it must hold before (`from:`) and the
value it holds after (`to:`), either of which may be `:absent`.

**B. Small edits with natural inverses** (`add_select_columns` /
`remove_select_columns`). Rejected. Edits are reversible only when they do
not overlap: adding a column already present and then rolling back removes
it. Filters, which are most real changes, do not decompose. Array order,
wildcards and absent-versus-default all break naive inverses.

**A with runtime capture** (the helper saves the prior value when it runs).
Rejected. Ecto records which versions ran, not what they replaced. Saving
the prior value needs storage Authzura may not add (anti-goals), and unknown
keys inside the Hasura document do not survive the engine's rewrite.

Second opinion: Codex (gpt-6-astra, high) recommended A with literal
before and after values, implemented through `execute/2` callbacks. Final
call: A, without B.

## Design

### The transition

The primitive is one step:

```elixir
transition([
  {address, from: value_or_absent, to: value_or_absent},
  ...
])
```

- **Up:** inside the migration transaction, lock and read the metadata row
  (stage 1's `FOR UPDATE` path). Check every `from` equals the stored value
  at its address; if any differs, raise and change nothing. Apply every
  `to`. Validate the whole resulting document once. Write it with stage 1's
  write (resource version bump, schema notification).
- **Down:** the same with `to` and `from` swapped, steps applied in reverse
  order.
- Several steps in one `transition` are checked, applied and validated as a
  unit. Renaming a table, or dropping one that relationships point at, is
  one transition listing every dependent object, so no invalid intermediate
  document is ever validated or written.
- Typed wrappers are sugar over one step each: `replace_table/2`,
  `replace_permission/3`, `replace_relationship/3`, `replace_function/2`,
  `replace_function_permission/3`. Create is `from: :absent`; drop is
  `to: :absent`.
- A wrapper returns `execute(up_fun, down_fun)`, so it works in `change/0`
  and Ecto reverses command order on rollback.

### Dependents

A step never cascades. Dropping a table, function or source whose
permissions, relationships or functions are still stored refuses, and so
does creating a permission or relationship on an untracked table. The
transition must list every dependent object explicitly, which keeps
rollback exact. The generator emits those dependent steps for a drop or
rename. Within one transition, steps apply in the order written.

### The document's fixed parts

The in-memory empty document is `%{"version" => 3, "sources" => []}`
(the normalizer drops an empty `inherited_roles`). Everything else comes
from steps; the baseline's first step creates the source. Only the
baseline creates a source, and nothing drops one: `replace_source` needs a
value on both sides, because validation needs the source to exist.

### Order

The engine stores tables, functions, permissions and relationships sorted,
so a created or restored entry goes to its sorted position, and rollback
is exact. Function permissions keep their input order, so a step on one
may carry `at: index`; the generator and converter fill it in, and a
restore inserts at that index.

### Values and equality

- Values in a migration file are the engine-stored (normalized) form at that
  address. The generator writes them that way.
- Only addressed values are normalized. Up normalizes a copy of the
  result and takes each addressed value from it; every unaddressed object
  stays byte-for-byte as stored, because a few normalizer rules are not a
  fixed point and would otherwise rewrite objects the migration never
  named. Validation runs on a separately normalized copy.
- Each step's write lock uses the migration's own `lock_timeout`, or 5s
  when none is set; the helper puts back the value it found, so later
  commands in the migration are unaffected.
- `from` is compared with the stored value by `jsonb` equality. A restored
  `from` is written back byte-for-byte as the file states it. Validation
  runs on a normalized copy and never rewrites the stored value (stage 1's
  normalizer is idempotent but not a fixed point for every input:
  `normalize.ex:32`).
- Ordered sets that the engine keeps in stored order (stage 1's
  "stored-order preservation") keep that order on both up and down.

### Validation inside a migration

`Sources.Hasura.check_document/2` opens its own `REPEATABLE READ, READ ONLY`
transaction (`hasura.ex:91`). A helper needs the opposite: the migration's
connection and transaction, so tables created earlier in the same migration
are visible. Stage 2 adds a variant that runs the same translation and
validator on the current connection. Migrations that set
`@disable_ddl_transaction` are refused.

Validation covers the source named by `config :authzura, metadata_source:`
(default `"default"`), as stage 1's `--source` does. A step addressing any
other source, or a document where another source holds tables or functions,
refuses, matching stage 1's multi-source rule.

The metadata repo and the data repo must be the same repo for a helper
migration; split repos cannot share a transaction. This is a documented
limit.

### The baseline

The converter writes one migration of creation steps (`from: :absent`),
replayed literally (never normalized a second time): the source, then tables, then functions, relationships, permissions and function
permissions, sorted the way the engine sorts them.

- **Up on a database whose stored document already equals the baseline's
  result** (a database `metadata apply` maintained): no write. This is the
  normal path for an existing deployment.
- **Up on a database with no metadata row, or no `hdb_catalog`** (a fresh
  dev or test database): stage 1's bootstrap, then the write.
- **Up on the row Hasura seeds on an empty database** (Hasura v2 booted on
  the database first, as in a docker-compose dev setup): the same write.
  The row qualifies when, after normalization, it holds only `version` and
  `sources`, no source holds a table or a function, and every source is the
  baseline's source of the same name or exactly the `default` source Hasura
  stores with its default server settings (`initialize` in
  `server/src-lib/Hasura/Server/Migrate.hs`).
- **Up on any other stored document:** refuse, and name the first
  difference.
- **Down:** refused with `Ecto.MigrationError` ("the baseline cannot be
  rolled back"). Rolling it back would mean either clearing every
  permission or guessing which of the two paths ran. A fresh database is
  reset by dropping it.

### The converter

`mix authzura.metadata.convert --dir <yaml dir> --repo <Repo>`:

1. Read and normalize the directory (stage 1's `Project.read/1` and
   `Normalize`), with the repo's stored row as the normalizer's baseline so
   stored order is kept. Refuse non-empty out-of-scope sections.
2. Build the baseline steps and render the migration file.
3. Apply the steps in memory to an empty document and require `jsonb`
   equality with step 1's document. Refuse to write the file otherwise.
4. Validate the result against the repo's live schema (same check as
   `metadata apply`).
5. Write `priv/repo/migrations/<timestamp>_authzura_metadata_baseline.exs`
   and print the next steps: set the switch (below), run the migration,
   delete the YAML directory.

The helpers are pure document transforms plus a thin database layer, so
step 3 needs no database.

### The switch

`config :authzura, metadata: :migrations` in the host app's config.

- `mix authzura.metadata.apply` refuses to run when it is set, so a stray
  YAML apply cannot overwrite migration-made metadata.
- Helpers and the generator run regardless; the setting only guards the
  YAML path.

### The generator

`mix authzura.gen.metadata_migration <name> [addresses]`, for example
`--permission public.articles:select:user`. It reads the live row through
the repo and writes a migration with `from:` set to the current value (or
`:absent`) and `to:` set to a copy for the developer to edit. With no
address it writes an empty `transition([])` to fill in.

### A running engine

Stage 1's write already bumps `resource_version` and notifies, so a running
Hasura engine reloads after a helper migration. An engine (or its console)
that edits metadata changes the stored values, and the next helper
migration touching those objects refuses with the mismatch. The docs tell
hosts to stop editing metadata through the console after switching.

## Edge cases the tests must pin

- Each wrapper: create, replace and drop, each up then down, with the row
  `jsonb`-equal to its prior state after down.
- `from` mismatch on up and `to` mismatch on down refuse with nothing
  written and the resource version unchanged.
- A later migration touched the same object: rolling back the earlier one
  alone refuses; rolling back both in order restores the original.
- A multi-step transition: rename a table that has incoming relationships
  and permissions whose filters reference it; drop a table with
  relationships pointing at it. Up and down both validate.
- A permission referencing a column created earlier in the same migration
  validates; one referencing a missing column fails the migration.
- Absent versus empty: `columns: []`, a missing `comment`, `filter: {}`.
- Stored order of root fields and column lists survives up and down.
- Baseline: the three up paths and the refused down. Converter round trip
  on the ported CLI fixtures and stage 1's `supported` fixture.
- Converter refuses each out-of-scope section and inherited roles.
- `metadata apply` refuses with the switch set.
- `@disable_ddl_transaction` refuses.
- Parity: a Hasura v2.51.6 engine started on a database built only by
  helper migrations loads the metadata with no inconsistencies (stage 1's
  parity harness).

## Left to the builder

- Module names and file layout, following stage 1's (`Apply`, `Catalog`,
  `Normalize`).
- How addresses are written in Elixir (tuples or a small struct), and the
  generator's flag syntax.
- The rendered style of the baseline file, as long as it is deterministic
  and `mix format`-clean.
- Splitting the work into tasks.
