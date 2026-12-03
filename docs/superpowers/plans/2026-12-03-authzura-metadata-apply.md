# Authzura Metadata Apply Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `mix authzura.metadata.apply` (and `Authzura.Sources.Hasura.Apply.run/2`) reads a Hasura v2 config v3 metadata directory, normalizes it the way the engine stores it, validates it through Authzura, and writes it into `hdb_catalog.hdb_metadata` without a Hasura server.

**Architecture:** The pipeline has four stages: `Project` (YAML directory to raw document), `Normalize` (the engine's pruning and sorting), `Sources.Hasura.check_document/2` (Authzura's existing translation and `Validator`), and `Catalog` (catalog bootstrap plus the engine's upsert SQL). `Apply.run/2` composes them without Mix. The mix task is a thin wrapper that shares diagnostic formatting with `authzura.check`.

**Tech Stack:** Elixir, Ecto SQL/Postgrex, `yaml_elixir` (optional dep, yamerl underneath), ExUnit, Hasura v2.51.6 in Docker for the opt-in parity profile.

**Spec:** `docs/superpowers/specs/2026-12-03-authzura-metadata-apply-design.md`

**Scope:** library only. Adopting it in a host app (the corpus check, a `MyApp.Release.apply_metadata/0`, retiring GraphQL-dependent checks and actions files, the deploy runbook change) gets its own plan in the host app's repo once this ships.

## Global Constraints

- **Hasura reference:** behavior from v2.50.1, checked against v2.51.6. Catalog version `"48"`.
- **No Hasura server, CLI or HTTP call** in library code. HTTP to Hasura is allowed only in the opt-in parity tests.
- **Generic library:** no host-app names, domain terms or fixtures. Before review, grep the diff for host terms.
- **Dependencies:** `{:yaml_elixir, "~> 2.12", optional: true}`. When it is missing, raise `"mix authzura.metadata.apply needs {:yaml_elixir, \"~> 2.12\"} in your deps"`.
- **Licensing:** vendored Hasura files (`initialise.sql` and the CLI fixtures) keep their Apache-2.0 attribution. List them in a new `NOTICE`, and add `NOTICE` to `package.files` in `mix.exs`.
- **Reuse:** no second introspection, translation, validation or diagnostic-line formatter. Extend the existing ones (Task 3, Task 6).
- **Equality:** `metadata::jsonb = $1::jsonb` in SQL, or decoded-map equality in Elixir. Never compare text.
- **Gates for every task:** `mix test` green, `mix format --check-formatted`, `mix quality` green at the end of each task.
- **Git:** never stage, commit, push, stash or unstage. Anything already staged belongs to Chase and stays as it is. Each "Record" step below only notes the suggested message in the task report.

## Review Focus

1. **A missing include path**, such as a typo'd `tables.yaml` entry. Expect a fatal error naming the including file and the missing path, with no write.
2. **A section with engine side effects, in the YAML or only in the stored row** (cron triggers, event triggers). Expect a refusal naming the section and which side has it, never a silent copy or a silent delete.
3. **Two applies racing.** Expect one to win and the other to fail with a version-conflict message naming both versions, with nothing half written.
4. **Applying over an engine-written row.** Expect "unchanged" when the YAML is the same: normalization must match what Hasura stored, actions carried over included.
5. **Running in a release, with no Mix.** `Apply.run/2` must work without `Mix` loaded and print through `:output`.

---

### Task 1: Read the metadata directory (`Project`)

**Files:**
- Modify: `mix.exs` (optional `yaml_elixir` dep; `NOTICE` in `package.files`)
- Create: `NOTICE`
- Create: `lib/authzura/sources/hasura/project.ex`
- Create: `lib/authzura/sources/hasura/project/include.ex` (yamerl node module or rewrite pass for the `!include` tag form)
- Create: `test/fixtures/hasura_cli/<object>/<case>/` (ported from `cli/internal/metadataobject/<object>/testdata/build_test/<case>/` at v2.50.1)
- Create: `test/authzura/sources/hasura/project_test.exs`

**Interfaces:**
- Produces: `Authzura.Sources.Hasura.Project.read(dir :: Path.t()) :: {:ok, map()} | {:error, Authzura.Sources.Hasura.Project.Error.t()}`. It returns the CLI-shaped document with string keys, before normalization.
- Produces: `%Project.Error{kind: :missing_include | :include_cycle | :parse | :empty_allowlist | :actions_present | :yaml_unavailable, file: Path.t(), detail: String.t() | nil}`. It implements `Exception`, and its message never contains file contents.
- Produces: `Project.read(dir, skip_actions: boolean())`. Without the option, a non-empty `actions.yaml` or `actions.graphql` returns `:actions_present`. With it, both files are ignored, and the result carries `"__skipped_actions" => true`, which Task 4 consumes and strips before writing.

- [x] **Step 1: Port the fixtures.** Copy these, each with a `SOURCE` file naming its upstream path and tag:
  - `sources/t1`;
  - `allowlist/t1` and `allowlist/t2`;
  - `cron_triggers/t1` and `cron_triggers/t2`;
  - `inherited_roles/t1`, `api_limits/t1`, `backend_configs/t1`, `graphql_schema_introspection/t1` and `metrics_config/t1`;
  - `network/t1` and `network/t2`;
  - `opentelemetry/t1`;
  - `querycollections/t1` and `querycollections/t2`;
  - `remoteschemas/t1` through `remoteschemas/t4`;
  - `rest_endpoints/t1` and `version/t1`;
  - `pkg/metadata/testdata/projectv3` with `actions.*` deleted, plus `config-v3.project.want.generated.golden.json` with `actions` and `custom_types` removed.

  Add every path to `NOTICE`.
- [x] **Step 2: Write the failing tests** in `project_test.exs`. Each test reads the directory and asserts the result equals the decoded `want.golden.json` for the keys that object owns:
  - `test "sources t1: include layout, both !include forms, directory names with spaces"`
  - one `test` per ported object case, generated from the fixture list
  - `test "projectv3 without actions matches the CLI's merged document"`
  - `test "missing file means absent key"`: only `version.yaml` gives `%{"version" => 3}`
  - `test "empty rest_endpoints list drops the key"` and `test "empty metrics_config map drops the key"`
  - `test "0-byte allow_list.yaml is an error"`: `{:error, %Project.Error{kind: :empty_allowlist}}`
  - `test "0-byte cron_triggers.yaml reads as []"`
  - `test "missing include names both files"`: `kind: :missing_include`, with `file` set to the includer and `detail` to the path
  - `test "include cycle is an error"`
  - `test "non-.yaml include inlines raw text"`
  - `test "includes resolve only under tables and functions"`: an `"!include x"` string inside `configuration` stays a string
  - `test "actions files refuse without skip_actions"` and `test "skip_actions marks the document"`
- [x] **Step 3: Run them.** `mix test test/authzura/sources/hasura/project_test.exs` fails with `Project` undefined.
- [x] **Step 4: Implement `Project.read/1,2` and `Include`.** Object table, file names and empty rules are in the spec's "Reading the directory" section. Include resolution: the first base is `<dir>/databases`, a nested base is the included file's directory, and resolution is depth-first. Track a visited set for cycles. The tag form `!include "x.yaml"` must parse. `yaml_elixir` errors on it (verified: "Tag \"!include\" unrecognized"), so either register a yamerl `node_mods` module or rewrite `!include "…"` to `"!include …"` before parsing. Either way, both forms have tests.
- [x] **Step 5: Run the tests.** `mix test test/authzura/sources/hasura/project_test.exs` passes.
- [x] **Step 6: Record (no git).** Suggested message: `feat: Read Hasura v2 metadata directories`

### Task 2: Parse and normalize like the engine (`Normalize`)

This task is the hardest in the plan. The spec's Normalization section is parse plus serialize, for the supported sections only.

**Files:**
- Create: `lib/authzura/sources/hasura/normalize.ex` (entry point and top level)
- Create: `lib/authzura/sources/hasura/normalize/source.ex`, `normalize/table.ex` and `normalize/permission.ex` (one parser-plus-serializer each; split further if a file passes about 300 lines)
- Create: `test/authzura/sources/hasura/normalize_test.exs`
- Create: `test/fixtures/metadata/supported/` (a supported-only YAML directory derived from upstream `sources/t1`: one `default` postgres source, its tables and functions, with logical models, native queries and stored procedures removed, and `SOURCE` noting the derivation), plus its hand-written expected normalized `want.json`. Used here and by the Task 7 parity test.

**Interfaces:**
- Consumes: the document from `Project.read/2`, plus the baseline document (`map() | nil`) from `Catalog.baseline/1` (Task 4) for the stored-side refusals.
- Produces: `Authzura.Sources.Hasura.Normalize.document(candidate :: map(), baseline :: map() | nil) :: {:ok, map()} | {:error, Normalize.Error.t()}`. On success it is pure and idempotent: `document(doc, b) == {:ok, n}` implies `document(n, b) == {:ok, n}`.
- Produces: `%Normalize.Error{kind: :unsupported_section | :invalid, side: :candidate | :stored, path: [String.t()], detail: String.t() | nil}`. The message names the path (for example `sources.default.tables.public.orders.event_triggers`) and never contains values.

- [x] **Step 1: Write the failing tests.** Write one `describe` per spec Normalization bullet: parse-side rules, structure check, top level, sorting, sources, tables, permissions and functions. Each rule gets a minimal input and its exact expected map. Required cases:
  - `"bare-string table expands to public"`: `"users"` becomes `%{"schema" => "public", "name" => "users"}`, and the same for a bare-string function
  - `"connection_info defaults filled"`: `use_prepared_statements: false` and `isolation_level: "read-committed"`
  - `"explicit extensions_schema public is omitted"`
  - `"update permission keeps check: null, prunes empty set"`
  - `"source without database_url is :invalid with its path"`
  - `"sources: [] is kept"`
  - `"empty select_permissions is dropped"`
  - `"allow_aggregations false is dropped, true kept"`
  - `"tables sorted by {schema, name}"`
  - `"inherited_roles sorted by role_name"`
  - `"empty sections are dropped"`: for each of `backend_configs: %{}`, `allowlist: []`, `cron_triggers: []`, `graphql_schema_introspection: %{"disabled_for_roles" => []}` and the rest of the spec's empty list
  - `"non-empty unsupported section refuses"`: one case each for `cron_triggers`, `remote_schemas`, `rest_endpoints`, a table's `event_triggers` and `remote_relationships`, and a source's `native_queries`
  - `"stored-side unsupported section refuses with side: :stored"`: the baseline has cron triggers and the candidate has none
  - `"actions and custom_types pass through"`
  - `"supported fixture normalizes to want.json"`: read `test/fixtures/metadata/supported/` with `Project.read/1` and compare with the hand-written expected output
  - `"upstream sources/t1 refuses"`: its logical models and native queries give `:unsupported_section`
  - `"idempotent"`, using StreamData over the supported fixture document with shuffled lists

  Do not use the CLI `export_test` documents as fixed points: they are CLI export inputs, not engine output (`backend_only: false`, array-form function identifiers). Engine-written fixed points come from the Task 7 parity run, which adds each one here as a regression golden.
- [x] **Step 2: Run them.** `mix test test/authzura/sources/hasura/normalize_test.exs` fails.
- [x] **Step 3: Implement `Normalize.document/2`.** Port each parser default and empty value (`emptyTableConfig`, `emptySourceCustomization`, `emptyFunctionConfig`, `PostgresConnConfiguration` defaults, `emptyApiLimit`, `emptyMetricsConfig`, `emptyNetwork`, introspection with no roles) from `server/src-lib/Hasura/**` at v2.50.1, with a comment citing the file and line. The keys `__skipped_actions`, `actions` and `custom_types` pass through. Get a second opinion from Codex on the parser port if any upstream rule is ambiguous.
- [x] **Step 4: Run the tests.** They pass.
- [x] **Step 5: Record (no git).** Suggested message: `feat: Normalize metadata the way Hasura stores it`

### Task 3: One snapshot path for stored and candidate documents

**Files:**
- Modify: `lib/authzura/sources/hasura.ex` (`read_data/2` and `snapshot/2` at the private functions around lines 205-240; add `check_document/2`)
- Test: `test/authzura/sources/hasura_test.exs` (add a `describe "check_document/2"`)

**Interfaces:**
- Produces: `Authzura.Sources.Hasura.check_document(json :: map(), opts :: keyword()) :: {:ok, Authzura.Model.Snapshot.t()} | {:error, term()}`.
  - Options: `:data_repo` (required), `:source_name` (default `"default"`) and `:adapter` (default `Authzura.Adapters.Postgres`).
  - The snapshot is already passed through `Authzura.Validator.validate/2`, and its `version` is `{:candidate, md5_hex(Jason.encode!(json))}`.
- Unchanged: `load/1`, `version/1,2` and `build_snapshot/6`. Their existing tests must pass untouched.

- [x] **Step 1: Write the failing tests:**
  - `test "a valid document gives a validated snapshot with no deny"`: use the fixture metadata that the current `hasura_test.exs` stores. Assert `{:ok, %Snapshot{version: {:candidate, _}}}` with the same `permissions` keys that `load/1` returns for the same stored document.
  - `test "a selected column that does not exist is denied"`: `{:unknown_column, name}` (`metadata.ex:731`).
  - `test "an unknown filter field is denied"`: `{:unknown_field, name}`.
  - `test "Validator runs"`: a `select_by_pk` root field on a permission with no selectable primary-key column gives the Validator's diagnostic, which translation alone does not produce. This test fails if `check_document/2` skips `Validator.validate/2`.
  - `test "unknown source name"`: `{:error, :source_not_found}`.
  - `test "non-postgres kind"`: the same `:deny` diagnostic `load/1` gives.
- [x] **Step 2: Run them.** They fail with `check_document/2` undefined.
- [x] **Step 3: Extract the shared function.**
  - `defp introspect_document(cfg, json) :: {:ok, %{tables: _, fks: _, fingerprint: binary()}} | {:error, term()}` takes the first half of today's `read_data/2` (`hasura.ex:~205-217`): tracked tables, kind check, `adapter.introspect/2` and the fingerprint.
  - `read_data/2` calls it and keeps its exact return shape, which `with_metadata/1`, `verify/3` and `snapshot/2` depend on. The retry verification and the `{{resource_version, digest}, fingerprint}` version are unchanged.
  - `check_document/2` calls `introspect_document/2` inside `read_only(data_repo, …)`, then `build_snapshot/6` with version `{:candidate, md5}`, then `Validator.validate(snapshot, adapter)`.
- [x] **Step 4: Run the tests.** `mix test test/authzura/sources/hasura_test.exs test/mix/tasks` passes, with no change to existing tests.
- [x] **Step 5: Record (no git).** Suggested message: `refactor: Share snapshot building with candidate documents`

### Task 4: Catalog bootstrap and the engine's write (`Catalog`)

**Files:**
- Create: `lib/authzura/sources/hasura/catalog.ex`
- Create: `lib/authzura/sources/hasura/catalog/initialise.sql` (v2.50.1 `server/src-rsr/initialise.sql` verbatim, with an Apache-2.0 header comment, `@external_resource`, read at compile time; it lives under `lib/` so it ships in the package)
- Create: `test/authzura/sources/hasura/catalog_test.exs` (`async: false`)

**Interfaces:**
- Produces: `Authzura.Sources.Hasura.Catalog.baseline(repo :: module()) :: {:ok, Catalog.Baseline.t()} | {:error, Catalog.Error.t()}`.
  - It reads all rows, as the engine does.
  - `%Catalog.Baseline{state: :no_schema | :ready, document: map() | nil, resource_version: pos_integer() | :absent}`.
  - A partial catalog, a foreign `hdb_version` or multiple rows return the error.
- Produces: `Catalog.write(repo :: module(), document :: map(), baseline :: Catalog.Baseline.t(), opts :: keyword()) :: {:ok, :unchanged | :applied | :would_apply, resource_version :: pos_integer() | :absent} | {:error, Catalog.Error.t()}`.
  - Option `:dry_run`: roll back, and return `:would_apply` or `:unchanged`.
  - Option `:sources`: the list of names for the notification payload.
- Produces: `%Catalog.Error{kind: :partial_catalog | :foreign_catalog_version | :version_conflict | :multiple_rows, expected: integer() | String.t() | :absent | nil, actual: integer() | String.t() | :absent | nil}`.
- Consumes: a normalized document with no marker keys. Task 5 does the actions carry-over before calling `write/4`.

- [x] **Step 1: Write the failing tests.** Single-connection tests run in the sandbox, so the catalog DDL rolls back (Postgres DDL is transactional). The file is `async: false` because it drops and recreates `hdb_catalog`. The two conflict tests cannot use the sandbox: a second process shares the sandbox connection, and an independent connection cannot see uncommitted setup. They use `Authzura.CommittedCase` (committed setup, independent connections, restoring the stand-in catalog in `on_exit`).
  - `test "fresh database: creates the full catalog, version 48, resource_version 1"`: `DROP SCHEMA hdb_catalog CASCADE`. Assert `baseline/1` returns `state: :no_schema`, then write. Assert `hdb_version.version = '48'` with a non-null `upgraded_on`, `pgcrypto` installed, the row `id = 1` holding the document, and `resource_version = 1`.
  - `test "stand-in catalog with only hdb_metadata is accepted"`: this is the test-migration catalog.
  - `test "schema without hdb_metadata is :partial_catalog"`
  - `test "hdb_version 47 is :foreign_catalog_version"`
  - `test "two rows is :multiple_rows"`: insert `id = 2`.
  - `test "absent baseline but a row appears before write is :version_conflict"`
  - `test "same document is :unchanged and keeps resource_version"`
  - `test "changed document bumps resource_version by 1"`
  - `test "notification row carries the new version and sources"`: create `hdb_schema_notifications` from the vendored DDL. Assert the payload equals `%{"metadata" => false, "remote_schemas" => [], "sources" => ["default"], "data_connectors" => []}`.
  - `test "no notification table: write still succeeds"`
  - `test "concurrent bump fails with :version_conflict naming both versions"`: take the baseline, bump the version from a second connection, then write. Assert the other writer's document is still stored.
  - `test "dry_run never writes"`
- [x] **Step 2: Run them.** `mix test test/authzura/sources/hasura/catalog_test.exs` fails.
- [x] **Step 3: Implement `Catalog.baseline/1` and `write/4`.** Steps and SQL are in the spec's "Writing" section, verbatim: lock and recheck against the baseline, the absent-row insert, the engine upsert with `$2` set to the baseline version, and the notification. The bootstrap order is `CREATE SCHEMA hdb_catalog`, `CREATE EXTENSION IF NOT EXISTS pgcrypto`, the vendored SQL, then `INSERT INTO hdb_catalog.hdb_version (version, upgraded_on) VALUES ('48', now())`. The `instance_id` is `Ecto.UUID.generate()`.
- [x] **Step 4: Run the tests.** They pass.
- [x] **Step 5: Record (no git).** Suggested message: `feat: Write Hasura metadata into hdb_catalog`

### Task 5: `Apply.run/2`

**Files:**
- Create: `lib/authzura/sources/hasura/apply.ex`
- Create: `lib/authzura/sources/hasura/apply/result.ex`
- Create: `lib/authzura/diagnostic_format.ex` (`line/1` and `summary/1`, moved from `lib/mix/tasks/authzura.check.ex`)
- Modify: `lib/mix/tasks/authzura.check.ex` (use `Authzura.DiagnosticFormat`)
- Create: `test/authzura/sources/hasura/apply_test.exs`

**Interfaces:**
- Consumes: `Project.read/2`, `Normalize.document/2`, `Hasura.check_document/2`, `Catalog.baseline/1` and `Catalog.write/4`.
- Produces: `Authzura.Sources.Hasura.Apply.run(dir :: Path.t(), opts :: keyword()) :: Apply.Result.t()`.
  - Required options: `:repo` (the data repo).
  - Other options:
    - `:metadata_repo`, default `:repo`;
    - `:source_name`, default `"default"`;
    - `:dry_run`, `:strict`, `:skip_actions` and `:allow_denied`, all default false;
    - `:output`, a `(String.t() -> any)` with default `&IO.puts/1`;
    - `:before_write`, a `(-> any) | nil` hook called after the baseline, validation and change summary, just before `Catalog.write/4`. It is test-only, documented as such, and modeled on `Sources.Hasura`'s existing `:before_verify` hook.
  - Validated with `NimbleOptions`, like `Authzura.Options`.
- Produces: `%Apply.Result{status: :applied | :unchanged | :dry_run | :refused | :failed, resource_version: integer() | :absent | nil, diagnostics: [Diagnostic.t()], changed: %{sections: [String.t()], tables: [String.t()]}, removed_grants: [{role :: String.t(), table :: String.t(), operation :: atom()}], error: term() | nil}`.
- Produces: `Apply.Result.exit_code(result) :: 0 | 1`.

- [x] **Step 1: Write the failing tests:**
  - `test "applies the projectv3 fixture to the test catalog"`: status `:applied`.
  - `test "second run is :unchanged"`
  - `test "a deny refuses and writes nothing"`: the fixture with a permission on a missing column gives `:refused` and the same `resource_version`.
  - `test "allow_denied writes and reports the denies"`: the last output line is `"applied resource_version N with M denied"`.
  - `test "strict refuses on a warning"`: put `computed_fields` inside a select permission (a table-level definition alone gives no warning; `metadata.ex:554-565`), which gives `{:unsupported, :computed_fields}`.
  - `test "event_triggers on a table refuses naming it"`
  - `test "dry_run lists changed sections and schema.table entries"`
  - `test "removed grants are listed before writing"`: the stored document grants `editor` select on `public.users` and the candidate drops it. Assert `removed_grants == [{"editor", "public.users", :select}]`, a printed `removed editor public.users select` line, and that the write still happens.
  - `test "skipped actions carry over from the baseline"`: the stored row has `actions` and `custom_types`, and a `skip_actions` run over the same YAML reports `:unchanged`. Assert both keys survive in the stored row, no `__skipped_actions` key is stored, and the line `actions and custom_types kept from the stored metadata` went through `:output`.
  - `test "absent actions files remove stored actions"`
  - `test "output goes only through :output"`: capture with a function, and assert nothing goes to `:stdio`.
  - `test "no static Mix calls"`: read the `:imports` chunk of each `Authzura.Sources.Hasura.*` and `Authzura.DiagnosticFormat` beam with `:beam_lib.chunks/2`, and assert no imported module's atom string starts with `"Elixir.Mix"`. The release smoke test in Task 7 covers dynamic calls and packaging.
  - `test "authzura.check output is byte-identical after the formatter move"`: the existing check tests pass untouched.
  - `test "error output never contains document contents"`
- [x] **Step 2: Run them.** They fail.
- [x] **Step 3: Implement `run/2`.**
  1. `Catalog.baseline/1`;
  2. `Project.read/2`;
  3. `Normalize.document/2` with the baseline document; unsupported sections refuse here;
  4. when the marker is set, copy the baseline's `actions` and `custom_types` in and drop the marker;
  5. check the document (skip the refusal when `:allow_denied`);
  6. compute the change summary and removed grants against the baseline;
  7. `Catalog.write/4` with the baseline.

  First, move `line/1` and `summary/1` out of `lib/mix/tasks/authzura.check.ex` (around lines 150-200) into `Authzura.DiagnosticFormat`, unchanged, and point the check task at it. The existing check tests must stay green. Diagnostic lines in `run/2` use that module. Last lines:
  - `"applied resource_version N"`
  - `"applied resource_version N with M denied"`
  - `"unchanged at resource_version N"`
  - `"dry run: N tables changed"`
  - `"refused: M denied"`
- [x] **Step 4: Run the tests.** They pass.
- [x] **Step 5: Record (no git).** Suggested message: `feat: Apply Hasura metadata without a Hasura server`

### Task 6: The mix task

**Files:**
- Create: `lib/mix/tasks/authzura.metadata.apply.ex`
- Create: `test/mix/tasks/authzura_metadata_apply_test.exs`
- Modify: `test/mix/tasks/authzura_check_host_test.exs` (add an apply run in the host fixture app, `test/fixtures/host_app`)

**Interfaces:**
- Consumes: `Apply.run/2` and `Apply.Result.exit_code/1` (Task 5).
- Produces: `mix authzura.metadata.apply --repo R --dir D [--metadata-repo R] [--source S] [--dry-run] [--strict] [--skip-actions] [--allow-denied]`. The repos start the way they do in `authzura.check`. Exit status: `exit({:shutdown, 1})` when `Result.exit_code/1` is 1.

- [x] **Step 1: Write the failing tests:**
  - `test "--dir is required"`
  - `test "refused run exits 1"`
  - `test "applied run exits 0 and prints the last line"`
  - `test "missing yaml_elixir message"`: run `mix authzura.metadata.apply` in the existing `test/fixtures/host_app`, which does not depend on `yaml_elixir`. It exits 1 with the Global Constraints message. No production-module switch.
  - A host test with YAML: a second fixture, `test/fixtures/host_app_yaml/` (a copy of `host_app` plus `{:yaml_elixir, "~> 2.12"}` and `priv/metadata/`, a copy of `test/fixtures/metadata/supported/` trimmed to its tables), runs `mix authzura.metadata.apply` and exits 0.
- These are `:host_app` tests, which plain `mix test` excludes. Run them explicitly with `mix test --only host_app test/mix/tasks/authzura_check_host_test.exs`.
- [x] **Step 2: Run them.** They fail.
- [x] **Step 3: Implement.** Write the task as option parsing, starting the repos, `Apply.run(dir, output: &Mix.shell().info/1, …)`, and the exit code.
- [x] **Step 4: Run.** `mix test` passes in full.
- [x] **Step 5: Record (no git).** Suggested message: `feat: Add mix authzura.metadata.apply`

### Task 7: Parity with a real Hasura, coverage record and docs

**Files:**
- Create: `test/parity/metadata_apply_parity_test.exs` (tag `:hasura_parity`, `--profile parity`, Hasura v2.51.6)
- Modify: `docs/hasura-test-coverage.md` (a new "Metadata apply" section)
- Modify: `README.md`, `docs/guides/configuration.md`, `usage-rules.md` and `CHANGELOG.md` (Unreleased, "Added")
- Modify: `mix.exs` (add `Mix.Tasks.Authzura.Metadata.Apply` and `Authzura.Sources.Hasura.Apply` to the docs groups)

**Interfaces:**
- Consumes: `Apply.run/2`, and the existing `Authzura.Parity.Hasura` HTTP client in `test/support/parity/`.

- [x] **Step 1: Write the parity test.** For each of `test/fixtures/metadata/supported/` (with its tables created in the parity database through `Parity.Fixture.migrate!/1` plus a fixture migration) and a fixture built from `test/support/hasura_fixture.ex`'s metadata:
  1. `Apply.run/2` against the parity database;
  2. call `reload_metadata` on the engine;
  3. assert `get_inconsistent_metadata` gives `is_consistent: true`;
  4. assert that `export_metadata`, decoded, equals the stored row, decoded;
  5. `replace_metadata` with the same document through the engine;
  6. assert the stored row is still equal, and that `Apply.run/2` now reports `:unchanged`.

  Add two more cases:
  - **Fresh-engine boot.**
    - Setup: a separate database `authzura_parity_fresh`, created and dropped by the test, with a dedicated repo module in `test/support/parity/`. `Parity.Fixture.migrate!/1` runs on it, and it excludes the stand-in catalog migration.
    - `Apply.run/2` bootstraps the catalog there.
    - A new compose service `hasura_fresh` (profile `parity`, v2.51.6, pointed at that database through `HASURA_GRAPHQL_DATABASE_URL`) is started with `docker compose --profile parity up -d --wait hasura_fresh` after the bootstrap. The test reads `AUTHZURA_PARITY_FRESH_HASURA_URL` through `Guard.env!/1`.
    - Assert `/healthz` and a consistent `get_inconsistent_metadata`. The `docker-compose.yml` and support files are this task's.
  - **Concurrent writers**, with `CommittedCase`. Two tasks run `Apply.run/2` with different documents. Each `:before_write` hook waits on a shared barrier, so both pass the baseline read before either writes. Exactly one gets `:applied`, and the other gets `:failed` with `%Catalog.Error{kind: :version_conflict}`. This one can also run in the normal suite. Put it in `apply_test.exs` if it needs no Hasura.
  - **Release smoke** (tag `:host_app`). In `test/fixtures/host_app_yaml`, run `MIX_ENV=prod mix release`, then `_build/prod/rel/host_app/bin/host_app eval "HostApp.Release.apply_metadata()"` against the test database. It exits 0 and prints `applied` or `unchanged`. `HostApp.Release` is a fixture module and is the README's release example.
- [x] **Step 2: Run it.** `docker compose --profile parity up -d --wait`, then `mix test --only hasura_parity test/parity/metadata_apply_parity_test.exs` passes, with the parity URL environment variables the existing parity suite documents (`docs/guides/security.md#running-parity-tests`) plus `AUTHZURA_PARITY_FRESH_HASURA_URL`. Then `mix test --only host_app` passes. Any normalization difference it finds is fixed in `Normalize`, and Task 2 gets a regression test for it.
- [x] **Step 3: Update the coverage record.** In `docs/hasura-test-coverage.md`, list every ported CLI fixture with its test, and every CLI test deliberately left out with the reason (`export_test`, `v3_export_test` and `write_diff` cover the reverse direction; actions need cli-ext).
- [x] **Step 4: Update the docs.**
  - README: a "Applying metadata" section with the mix task, plus the release pattern `MyApp.Release.apply_metadata/0` calling `Apply.run/2` through `bin/app eval`, and the note that `yaml_elixir` must be in the host's deps.
  - CHANGELOG: an Unreleased entry.
  - `usage-rules.md`: one rule, never hand-edit `hdb_metadata`; apply the directory.
  - `mix docs` builds with no warnings, and `test/docs_test.exs` and `test/readme_examples_test.exs` pass.
- [x] **Step 5: Run the final gates.** `mix test`, `mix format --check-formatted` and `mix quality` are green. `git diff main --stat` plus a grep for host-app terms finds none.
- [x] **Step 6: Record (no git).** Suggested message: `docs: Document metadata apply and record CLI test coverage`
