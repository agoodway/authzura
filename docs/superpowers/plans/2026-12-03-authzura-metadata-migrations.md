# Authzura Metadata Migrations Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Ecto migrations can create, replace and drop the Hasura metadata objects Authzura enforces, with exact rollback. A one-time converter turns a YAML metadata directory into a baseline migration, and a generator writes new migrations from the live row.

**Architecture:** One pure module (`Transition`) applies addressed `from`/`to` steps to a metadata document and knows nothing of the database. `Authzura.Migration` wraps steps in `Ecto.Migration.execute/2` callbacks. Those callbacks read the row with stage 1's `Catalog`, apply the steps, validate on the migration's own connection, and write with stage 1's `Catalog.write/4`. The converter and the generator are mix tasks that render migration files from `Transition` steps.

**Tech Stack:** Elixir, Ecto SQL 3.14 (`execute/2` with functions), Postgrex, ExUnit, and stage 1's `Project`, `Normalize`, `Catalog` and `check_document/2`. Hasura v2.51.6 in Docker runs the opt-in parity test.

**Spec:** `docs/superpowers/specs/2026-12-03-authzura-metadata-migrations-design.md`

**Scope:** library only. Switching a host app is out of scope.

## Global Constraints

- **Reuse:** `Project.read/2`, `Normalize.document/2`, `Catalog.baseline/1`, `Catalog.write/4`, `Sources.Hasura.check_document/2`, `Metadata.label/1`, `Metadata.operations/0`, `Metadata.postgres_kinds/0`, `DiagnosticFormat`, `Authzura.MixTask`. Extend them; never write a parallel reader, normalizer, writer, validator or diagnostic formatter. If something cannot be reused without new logic, stop and report the smallest extension point.
- **No new database objects of Authzura's own.** The only SQL is stage 1's.
- **Equality:** decoded-map equality in Elixir (arrays ordered, key absence significant), or `jsonb =` in SQL. Never compare text.
- **Value shapes at an address** (the stored, normalized form):
  - source: the source entry without `name`, `tables` and `functions`;
  - table: the table entry without `table` and without any `*_permissions` or `*_relationships` key;
  - permission: the entry in `<op>_permissions` without `role`;
  - relationship: the entry in `<kind>_relationships` without `name`;
  - function: the function entry without `function` and `permissions`;
  - function permission: the entry in `permissions` without `role`.
- **`:absent`** is the only marker for "no object". `%{}` is a real (empty) value.
- **Order:** created or restored entries go to their engine-sorted position (tables and functions by `{schema, name}`, permissions by role, relationships by name). Function permissions keep input order; a step on one may carry `at: index`.
- **Only addressed values are normalized;** every other object is written back exactly as stored.
- **The source:** only the baseline creates it; no step drops it (`replace_source` needs values on both sides).
- **Generic library:** no host-app names or domain terms. Grep the diff before review.
- **Tests run in the foreground,** with an isolated build and database: `MIX_BUILD_PATH=<abs>/_build/<task> MIX_ENV=test AUTHZURA_TEST_DATABASE=authzura_test_<task> AUTHZURA_TEST_PORT=5456`.
- **Gates for every task:** focused tests, `mix format --check-formatted`, `mix compile --warnings-as-errors`. Before Task 7 closes: the full `mix test`, `mix quality`, `--only host_app` and the parity test.
- **Git:** never stage, commit, push, stash or unstage. "Record" steps only note the suggested message in the report.

## Review Focus

1. **A rollback after a later migration changed the same object.** Expect a refusal naming the object, the resource version unchanged and nothing written. Rolling back both migrations in order restores the original.
2. **A value that is empty but not absent** (`columns: []`, `filter: {}`, a missing versus a `nil` `comment`). Expect up and down to keep the distinction, so the row after down is `==` the row before up.
3. **A migration that creates a table and grants on it in the same `change/0`.** Expect validation to see the new table, because it runs on the migration's connection inside its transaction.
4. **A hand-edited `to:` value that is not in stored form** (keys in another order, a default spelled out). Expect up to store the normalized form, and down to accept it, because the down check compares normalized values.
5. **A migration run with `@disable_ddl_transaction true`.** Expect it to refuse before touching the row.

---

### Task 1: Addresses and the pure transition (`Transition`)

**Files:**
- Create: `lib/authzura/sources/hasura/transition.ex`, `lib/authzura/sources/hasura/transition/error.ex`
- Test: `test/authzura/sources/hasura/transition_test.exs` (async, no database)

**Interfaces:**
- Produces:
  - `@type address ::`
    - `{:source, source}`
    - `| {:table, source, qualified}`
    - `| {:permission, source, qualified, op, role}`
    - `| {:relationship, source, qualified, :object | :array, name}`
    - `| {:function, source, qualified}`
    - `| {:function_permission, source, qualified, role}`
  - In those types, `source`, `role` and `name` are `String.t()`, `qualified` is `{schema, name}`, and `op` is `:select | :insert | :update | :delete`.
  - `@type step :: {address(), from: value | :absent, to: value | :absent}`
  - `Transition.empty() :: map()`, which returns `%{"version" => 3, "sources" => []}`.
  - `Transition.label(address) :: String.t()`, for messages and sort keys. It uses `Metadata.label/1` only for the `{schema, name}` part.
  - A step's options may include `at: non_neg_integer()`, on function-permission addresses only.
  - `Transition.fetch(document, address) :: {:ok, map()} | :absent`
  - `Transition.apply(document, [step], :up | :down) :: {:ok, map()} | {:error, Transition.Error.t()}`. `:down` swaps `from` and `to` and walks the steps in reverse.
  - `Transition.Error` (an exception) has fields `kind` and `address`. `kind` is one of `:mismatch`, `:has_dependents`, `:missing_parent`, `:invalid_step` or `:unsupported`. The message names the address with `Metadata.label/1`. It summarises the values by their keys only, never by their values, which can hold secrets.

- [x] **Step 1: Write the failing tests.** Use one `describe` per address kind. Each needs create, replace and drop cases. After `apply(:up)` and then `apply(:down)`, the document must be `==` the starting one. The required cases:
  - The `from` mismatch gives `:mismatch`. So does creating an object that already exists while `from` is `:absent`.
  - Dropping a table that still holds a permission or relationship gives `:has_dependents`. So does dropping a source that holds tables or functions, and dropping a function that holds permissions.
  - A permission, relationship or function permission whose table or function is untracked, or a table whose source is absent, gives `:missing_parent`.
  - A step whose `from` and `to` are both `:absent` gives `:invalid_step`, as does an unknown address shape.
  - A rename of a table with an incoming relationship and a permission filter that names it, written as one ordered step list, succeeds both ways.
  - `columns: []`, `filter: %{}` and a missing `comment` survive up and down unchanged.
  - Steps apply in the order written. A step that depends on an earlier step in the same list succeeds.
  - Ordering: drop the middle of three permissions, tables or relationships, then apply down; the list is `==` the original. Drop the first of three function permissions with `at: 0`; down restores it first.
  - A source step with `:absent` on either side gives `:invalid_step`.
- [x] **Step 2: Run them.** `mix test test/authzura/sources/hasura/transition_test.exs` fails with `Transition` undefined.
- [x] **Step 3: Implement `Transition`.** A created or restored entry is inserted at its engine-sorted position, or at `at:` for a function permission (appended when absent). A drop removes the entry and keeps the order of its siblings.
- [x] **Step 4: Run the tests.** They pass.
- [x] **Step 5: Record (no git).** Suggested message: `feat: Add addressed metadata transitions`

### Task 2: Validation on the current transaction

**Files:**
- Modify: `lib/authzura/sources/hasura.ex`, where `check_document/2` is around line 128 and `read_only/2` around line 360
- Test: `test/authzura/sources/hasura_test.exs`

**Interfaces:**
- Produces: `check_document(json, opts)` accepts `transaction: :own | :current` (default `:own`). With `:current`, it runs the same introspection, translation and validation on the caller's connection, with no `SET TRANSACTION` and no `repo.transaction` of its own. It raises `ArgumentError` when `data_repo.in_transaction?()` is false.

- [x] **Step 1: Write the failing tests.**
  - Inside `Repo.transaction`, create a table, then check a document that grants select on it with `transaction: :current`. Expect no deny for the table.
  - The same document checked with `:own` (the default) from a separate process can't see the table, and denies it.
  - `:current` outside a transaction raises.
- [x] **Step 2: Run them.** They fail.
- [x] **Step 3: Implement.** Pick the wrapper by option, with one shared body. Existing tests stay unchanged.
- [x] **Step 4: Run.** `mix test test/authzura/sources/hasura_test.exs test/mix/tasks` passes.
- [x] **Step 5: Record (no git).** Suggested message: `feat: Validate metadata on the caller's transaction`

### Task 3: Migration helpers (`Authzura.Migration`)

**Files:**
- Create: `lib/authzura/migration.ex`, and `lib/authzura/sources/hasura/migration_runner.ex` (`@moduledoc false`, which does the database work)
- Test: `test/authzura/migration_test.exs` (`Authzura.CommittedCase`). Its migrations are modules defined in the test file and run with `Ecto.Migrator.up/4` and `Ecto.Migrator.down/4`. `on_exit` removes their `schema_migrations` rows and restores the stand-in catalog.

**Interfaces:**
- Consumes: `Transition.apply/3` and `fetch/2` (Task 1), `check_document(…, transaction: :current)` (Task 2), `Catalog.baseline/1`, `Catalog.write/4`, `Normalize.document/2`.
- Extends: `Catalog.write/4` accepts `lock_timeout: :inherit`, which sets no `lock_timeout`, so the migration's own setting governs the rest of the migration.
- Produces, imported by `use Authzura.Migration` inside an `Ecto.Migration`. A table or function is `"schema.name"` or `{schema, name}`. A string with more than one dot raises at compile time, and the tuple form is required then.
  - `transition([step])`
  - `replace_source(name, from:, to:)`
  - `replace_table(table, from:, to:)`
  - `replace_permission(table, op, role, from:, to:)`
  - `replace_relationship(table, kind, name, from:, to:)`
  - `replace_function(function, from:, to:)`
  - `replace_function_permission(function, role, from:, to:)`
- Every helper but `replace_source` takes `source: name` (default `Application.get_env(:authzura, :metadata_source, "default")`). Each returns what `Ecto.Migration.execute/2` returns, so it works in `change/0`.
- `MigrationRunner.run(repo, steps, direction) :: :ok`, which raises `Authzura.Migration.Error`, with `kind` and `message`, on any refusal.

`MigrationRunner.run/3`'s order:
1. Refuse unless `repo.in_transaction?()`. That is the `@disable_ddl_transaction` case.
2. Call `Catalog.baseline(repo)`.
3. Compare each step's checked side (`from` on up, `to` on down) with the normalized stored value at its address.
4. Apply the steps with `Transition.apply/3`.
5. On up, normalize a copy of the result with `Normalize.document(result, stored)` and put each addressed value from that copy back into the result; every unaddressed object stays exactly as stored. On down, keep each restored value exactly as the file states it. Validation always uses a separately normalized copy.
6. Refuse when another source holds tables or functions (stage 1's rule).
7. Run `check_document` with `:current` and refuse on any `deny`. Print warnings through `Mix.shell()` when it is available, and `IO` otherwise.
8. Write with `Catalog.write/4` and `lock_timeout: :inherit`. Postgres errors propagate, which aborts the migration.

- [x] **Step 1: Write the failing tests.**
  - For each wrapper, run a migration up and then down, and assert the stored row `==` the row before up.
  - Change one permission in two migrations. Rolling back only the first refuses, with nothing written and the resource version unchanged. Rolling back the second and then the first restores the original.
  - A migration creates a table with `create table` and grants select on it in the same `change/0`. It succeeds.
  - A grant naming a missing column raises `Authzura.Migration.Error`, and the row is unchanged.
  - `@disable_ddl_transaction true` refuses before reading the row.
  - A hand-edited `to:` with a spelled-out default stores the normalized form, and down still succeeds.
  - A step addressing a second source refuses.
  - A permission-only migration on a row whose source has `connection_lifetime: 0` and a table with only-empty `column_config` leaves both untouched, up and down.
  - After a helper, `SHOW lock_timeout` in the same migration returns the value set before it.
  - A helper on a database with no metadata row refuses with `:missing_parent` (only the baseline creates the row, Task 4).
  - Covering the Review Focus items: one test each for 1, 2, 3, 4 and 5 in that list.
- [x] **Step 2: Run them.** They fail.
- [x] **Step 3: Implement.**
- [x] **Step 4: Run.** `mix test test/authzura/migration_test.exs` passes. Then the full `mix test` passes, since this task touches shared catalog paths.
- [x] **Step 5: Record (no git).** Suggested message: `feat: Add Ecto migration helpers for Hasura metadata`

### Task 4: The baseline

**Files:**
- Modify: `lib/authzura/migration.ex`, `lib/authzura/sources/hasura/migration_runner.ex`
- Create: `lib/authzura/sources/hasura/transition/baseline.ex` (`@moduledoc false`)
- Test: `test/authzura/migration_baseline_test.exs`, `test/authzura/sources/hasura/transition_test.exs`

**Interfaces:**
- Produces:
  - `Transition.Baseline.steps(document) :: [step]`. It returns creation steps in this order: the source, tables, functions, relationships, permissions (in `Metadata.operations/0` order), then function permissions in their stored order. `Transition.apply(Transition.empty(), steps, :up)` must give `{:ok, document}` with the result `==` the input. The baseline replays its steps literally and never normalizes their result again.
  - `Authzura.Migration.baseline(steps)`:
    - when the stored row equals the result, up writes nothing and prints "metadata already matches the baseline";
    - when there is no row or no `hdb_catalog`, up bootstraps and writes;
    - on any other stored document, up refuses, naming the first differing address;
    - down raises `Ecto.MigrationError` with "the Authzura metadata baseline cannot be rolled back".

- [x] **Step 1: Write the failing tests.**
  - `steps/1` round trips each ported CLI fixture that normalizes cleanly and has no inherited roles (`test/fixtures/hasura_cli/**`), plus `test/fixtures/metadata/migratable`.
  - Create `test/fixtures/metadata/migratable`: a copy of `test/fixtures/metadata/supported` without `inherited_roles.yaml`. The original stays as the converter's inherited-roles refusal case.
  - The three up paths and the refused down each have a test.
  - The "first differing address" message names a table, never values.
- [x] **Step 2: Run them.** They fail.
- [x] **Step 3: Implement.**
- [x] **Step 4: Run.** The tests pass.
- [x] **Step 5: Record (no git).** Suggested message: `feat: Add the metadata baseline migration`

### Task 5: The converter (`mix authzura.metadata.convert`)

**Files:**
- Create: `lib/mix/tasks/authzura.metadata.convert.ex`, `lib/authzura/sources/hasura/migration_file.ex` (`@moduledoc false`, which renders steps as a migration module)
- Test: `test/mix/tasks/authzura_metadata_convert_test.exs`, `test/authzura/sources/hasura/migration_file_test.exs`

**Interfaces:**
- Consumes: `Project.read/2`, `Normalize.document/2`, `Transition.Baseline.steps/1`, `check_document/2` (`:own`) and `Authzura.MixTask`.
- Produces:
  - `MigrationFile.render(module_name, body_steps, kind) :: iodata`, where `kind` is `:baseline` or `:change`. The output is `Code.format_string!`-clean and values are string-keyed map literals.
  - The task takes `--dir` (required), `--repo` (required), `--source` (default `"default"`) and `--migrations-path` (default `priv/repo/migrations`). It prints the written path and three next steps:
    1. set `config :authzura, metadata: :migrations`;
    2. run `mix ecto.migrate`;
    3. delete the YAML directory.

The task runs in this order:
1. Read the directory and normalize it with the repo's stored row (from `Catalog.baseline/1`, or `nil`) as the normalizer's baseline.
2. Refuse non-empty actions, custom types, inherited roles and every other out-of-scope section. Name each, and do not offer `--skip-actions`.
3. Build the baseline steps.
4. Re-apply the steps to `Transition.empty()` and require `==` with the normalized document.
5. Validate against the repo, and refuse on a deny.
6. Write `<timestamp>_authzura_metadata_baseline.exs`. The timestamp uses Ecto's format (`Ecto.Migration` generator style).

- [x] **Step 1: Write the failing tests.**
  - The `migratable` fixture converts, and `supported` refuses on its inherited roles. Compile the written file and run it up on a database with no metadata row, then assert the stored row `==` what `Apply.run/2` writes for the same directory.
  - Each out-of-scope section refuses with its name, and no file is written.
  - A deny refuses with no file written.
  - The rendered file is formatted (`mix format --check-formatted` on it).
- [x] **Step 2: Run them.** They fail.
- [x] **Step 3: Implement.**
- [x] **Step 4: Run.** The tests pass.
- [x] **Step 5: Record (no git).** Suggested message: `feat: Add mix authzura.metadata.convert`

### Task 6: The switch and the generator

**Files:**
- Modify: `lib/authzura/sources/hasura/apply.ex` (the switch), `lib/mix/tasks/authzura.metadata.apply.ex`
- Create: `lib/mix/tasks/authzura.gen.metadata_migration.ex`
- Test: `test/authzura/sources/hasura/apply_test.exs`, `test/mix/tasks/authzura_gen_metadata_migration_test.exs`

**Interfaces:**
- Consumes: `MigrationFile.render/3` (Task 5), `Transition.fetch/2`, `Catalog.baseline/1`.
- Produces:
  - `Apply.run/2` refuses with `refused: metadata is managed by migrations (config :authzura, metadata: :migrations)` when the setting is `:migrations`, before reading the directory. Its `Result.error` is `:managed_by_migrations`.
  - `mix authzura.gen.metadata_migration NAME --repo R` takes repeatable address flags:
    - `--source`
    - `--table s.t`
    - `--permission s.t:op:role`
    - `--relationship s.t:object|array:name`
    - `--function s.f`
    - `--function-permission s.f:role`
  - Each address becomes one step with `from:` set to the live value (or `:absent`) and `to:` set to a copy.
  - `--drop` sets every `to:` to `:absent` and adds the dependents of each dropped table, function or source as drop steps, ordered so `Transition.apply` succeeds.
  - With no address, it writes `transition([])`.

- [x] **Step 1: Write the failing tests.**
  - The switch refuses and writes nothing.
  - The generated file for an existing permission runs up as a no-op change, with the row `==` before.
  - `--drop` of a table with relationships and permissions runs up and down cleanly.
  - Generating for an absent permission writes `from: :absent`.
- [x] **Step 2: Run them.** They fail.
- [x] **Step 3: Implement.**
- [x] **Step 4: Run.** The tests pass.
- [x] **Step 5: Record (no git).** Suggested message: `feat: Add the metadata migration switch and generator`

### Task 7: Parity, docs and the final gates

**Files:**
- Create: `test/parity/metadata_migrations_parity_test.exs`, `docs/guides/metadata-migrations.md`
- Modify: `test/support/parity/metadata_apply.ex` (reuse its fresh-engine helper), `docs/guides/metadata-apply.md` (a link and the switch), `mix.exs` (docs extras), `CHANGELOG.md`, `README.md` (one line in the Documentation list, nothing more), `test/readme_examples_test.exs` (`@guides`)

**Interfaces:**
- Consumes: stage 1's parity harness (`start_fresh_hasura!/0`, `stop_fresh_hasura!/0`).

- [x] **Step 1: Write the parity test.** Build the `migratable` fixture's metadata only through the converter's baseline plus two helper migrations (a replace and a drop). Then boot a fresh Hasura v2.51.6 on that database. Assert `export_metadata` succeeds with an empty `get_inconsistent_metadata`, and that the exported document `==` the stored row.
- [x] **Step 2: Run it.** Run `mix test test/parity/metadata_migrations_parity_test.exs --only hasura_parity` with the parity environment variables from `docs/guides/security.md#running-parity-tests`. It passes. Any difference becomes a Task 1 or Task 3 regression test and a fix.
- [x] **Step 3: Write the guide.** It covers:
  - When to switch, and that the switch is one-way.
  - The converter run, then the switch, migrate and delete steps.
  - The generator.
  - Every helper, with one example each.
  - Rollback rules: refusals, and a baseline that can't be rolled back.
  - Dependents, with nothing cascading.
  - Same repo, and transactions required.
  - Hosts whose schema comes from another migration tool run that tool first.
  - Stop editing metadata in the Hasura console after switching.
- [x] **Step 4: Run the final gates.**
  - `mix test` and `mix test --only host_app` pass.
  - `mix format --check-formatted` and `mix quality` are clean.
  - `mix docs` has no warnings.
  - A grep of the diff for host-app terms finds none.
- [x] **Step 5: Record (no git).** Suggested message: `docs: Document metadata migrations`
