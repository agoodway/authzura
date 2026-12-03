# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

### Added

- Metadata migrations (see the Metadata migrations guide,
  `docs/guides/metadata-migrations.md`). `use Authzura.Migration` adds Ecto
  migration helpers (`transition/1`, `replace_source/2`, `replace_table/2`,
  `replace_permission/4`, `replace_relationship/4`, `replace_function/2`,
  `replace_function_permission/3`) that edit the metadata in
  `hdb_catalog.hdb_metadata` with exact rollback: each step states the value
  before (`from:`) and after (`to:`), up checks `from:`, down checks `to:`,
  and a migration validates the whole document on its own connection inside
  its transaction. Steps never cascade, and a refusal raises
  `Authzura.Migration.Error`. `mix authzura.metadata.convert --dir DIR --repo
  Repo` turns a metadata directory into a baseline migration, and
  `mix authzura.gen.metadata_migration NAME --repo Repo` writes a migration
  with `from:` read from the live row, with `--drop` adding an object's
  dependents and warning about the permissions a drop breaks. Both are
  Igniter tasks (`Igniter.Libs.Ecto.gen_migration/4` names, places and
  formats the file), need the optional `igniter` dependency, take `--yes`,
  and report refusals as Igniter issues. The converter validates the
  configured `metadata_source`. `config :authzura, metadata: :migrations`
  makes `mix authzura.metadata.apply` and `mix authzura.metadata.convert`
  refuse. `Authzura.Sources.Hasura.Apply.run/2` reads no application
  environment: it refuses when given `metadata: :migrations`, which the
  apply task passes from that config. `config :authzura, metadata_source:`
  names the source the helpers address (default `"default"`). A baseline
  writes over the row Hasura seeds when it boots on an empty database.
- `mix authzura.metadata.apply` writes a Hasura v2 metadata directory into
  `hdb_catalog.hdb_metadata` without a Hasura server, and
  `Authzura.Sources.Hasura.Apply.run/2` does the same from a release (see the
  Applying metadata guide, `docs/guides/metadata-apply.md`). It reads the directory as the Hasura CLI
  does (`!include` in both forms), normalizes it to the document the engine
  stores, validates it against the data repo as `mix authzura.check` does,
  and writes it with the engine's optimistic version check and schema
  notification, creating the catalog on an empty database. Its options
  match `Authzura.Sources.Hasura.load/1`: `:repo` holds `hdb_catalog` and
  `:data_repo` the tables (`--metadata-repo` and `--repo` on the command
  line). It refuses, writing nothing, on a denied permission (unless
  `--allow-denied`), on a warning with `--strict`, on any section Authzura
  does not write, and when sources other than `--source` hold tables or
  functions (unless `--allow-unvalidated-sources`). Every run prints the
  changed sections and tables, each widening (new grants, removed or
  changed filters, added select columns, allowed aggregations, changed
  inherited roles) and the removed grants, naming no metadata values;
  `--dry-run` compares with the stored row without a lock or a write, and
  `--skip-actions` keeps the stored actions. The write runs under a 5s
  `lock_timeout` and refuses a catalog version that changed after it was
  read. Needs the optional
  `{:yaml_elixir, "~> 2.12"}` (Authzura pins `yaml_elixir` 2.12.x and
  `yamerl` 0.10.x). Checked against the Hasura CLI's build-test
  goldens and, in the opt-in parity suite, against Hasura v2.51.6, including
  a fresh engine booting on a catalog the task created
  (`docs/hasura-test-coverage.md`, "Metadata apply").
- Function execute permissions. `Authzura.Sources.Hasura.Metadata.translate_functions/2`
  reads `sources[].functions[]` (a string name or `{schema, name}` object, schema
  `"public"` by default, `permissions: [{role: ...}]`) into the new
  `Authzura.Model.Snapshot` `functions` field: `{schema, name}` to the `MapSet` of
  granted roles. `Authzura.authorize_function/3` (`:ok` or `{:error, :forbidden | :not_ready |
  :stale_permissions}`), its boolean form `Authzura.function_allowed?/3` and
  `Authzura.function_roles/2` answer from the active generation (the admin role
  may execute any tracked function). A function listed twice is granted to no
  role (`:duplicate_function`). Only explicit grants count, so Hasura's
  `infer_function_permissions` (a server setting, not in the metadata) is never
  applied. Malformed entries are `:deny` diagnostics carrying the new
  `Authzura.Model.Diagnostic` `function` field.
- `root_field:` option of `Authzura.filter_rows/3` (`:select` by default,
  `:select_by_pk`, or `false`). `false` skips the `root_fields` check for a table
  reached only through a relationship embed; the select permission, row filter
  and columns still apply.
- `Authzura.Scope.root_field/2` checks `:select_aggregate`: a root aggregate
  read needs `select_aggregate` in the permission's `root_fields`.
- The PgRest example (test only) is a single `authorize_query/5` built on
  `Authzura.filter_rows/3`, against PgRest pinned from GitHub, and now runs in
  CI. Resources must set `@schema_prefix` to the instance's `default_prefix`.
- Optional `c:Authzura.Adapter.lossless_join_pair?/2` callback (absent: no
  join-lift) and `Authzura.Model.Table.strict_key?` for strictly unique keys.
- Bench scenarios `input-rel-broad-limit` and `input-col-broad-limit`, role
  `broad`, and `--db-only` seeding without contacting Hasura.
- Opt-in instance option `input_index_pushdown` (default `false`): an AND-ed
  `_eq`, or an `_in` of up to 100 values, on a plain table column whose
  `pg_catalog` equality Postgres marks leakproof (integers, floats, text,
  varchar, bpchar, name, uuid, bool, date, timestamp, timestamptz) also runs
  outside the input fence, so Postgres can use an index on it. Everything else
  stays fenced. Rows are identical; the cost is a timing side channel on hidden
  rows. See [Security](docs/guides/security.md#input-index-push-down).
- `Authzura.filter_rows/3`, an advanced integration primitive that ANDs the
  role's row permission into a query and returns the permission from the same
  policy generation, without a select, limit or ordering.
- Compatibility evidence: metamorphic property tests (in `mix test` and CI),
  and, on demand, a randomized differential suite against Hasura v2 with
  reviewed divergences, a port of Hasura's select-permission tests, and a
  benchmark against Hasura. See [Compatibility](docs/guides/compatibility.md).
- Telemetry events `[:authzura, :input]`, `[:authzura, :query]` and
  `[:authzura, :preload]`; query and preload events carry `:instance`.
- `Authzura.get` and `Authzura.get!` read one row by primary key.
- `read_only: :connection` option, for repos whose connections are read-only.
- `input_pattern_timeout` instance option (default `5_000` ms per
  statement, `nil` to disable): each statement of an `all_input/4` read
  whose filter has a `SIMILAR TO` or regex pattern runs under that
  transaction-local `statement_timeout`, set by the pattern pre-check at no
  extra round trip and never above a lower session `statement_timeout`; a
  statement it cancels is `{:invalid_input, :statement_timeout}`. It does not apply inside a
  caller's transaction or to `read_only: :connection` reads without
  preloads.
- `Authzura.JWT.prepare/1` validates the options and builds the key once;
  `Authzura.JWT.verify/2` accepts its result in place of the options.

### Changed

- The metadata writer encodes the document once with `Jason` and stores
  those bytes as text, so the stored `md5(metadata::text)` equals the
  `{:candidate, md5}` version of `Authzura.Sources.Hasura.check_document/2`
  whatever JSON library the repo's Postgrex types use. The writer's catalog
  queries run through the repo module, so they follow `put_dynamic_repo/1`.
- `Authzura.Sources.Hasura.load/1` and `version/1,2` apply the writer's
  catalog-row rule: more than one `hdb_metadata` row, or a sole row whose id
  is not 1, fails with `Authzura.Sources.Hasura.Catalog.Error`
  (`:multiple_rows`, `:unexpected_row_id`) instead of reading the row with
  the highest `resource_version`. The read that returns the metadata
  document no longer logs or emits query telemetry.
- A metadata migration that sets no `lock_timeout` (neither the migration
  nor the session) writes under a 5 second one, and the value in force
  before the write is put back after it.
- A `citext` operand is cast to the extension's schema-qualified type
  (`$1::"public"."citext"`), so the cast never resolves through
  `search_path`.
- `Authzura.Validator` denies select permissions on a table whose schema,
  name or column name holds `"`, which Ecto cannot quote
  (`{:unquotable_identifier, name}`), and a relationship to such a table is
  not preloadable.
- `mix authzura.check` and `mix authzura.metadata.apply` default `--source`
  to `config :authzura, metadata_source:` (else `"default"`), the source
  the migration tasks use.
- perf: Fully liftable relationship permissions on `all_input/4` reads compile
  as joins inside the CASE fence; small `input-rel-permission` buffers fall
  from 3.9x to 1.0x Hasura and DB time from 2.2x to ~1.0x (CV 0.53,
  inconclusive). At large, DB time falls from 2.98x to 1.14x and buffers
  from 4.61x to 1.00x; the large index target still fails.
  `input-rel-broad-limit` has a buffer regression and remains a gap: small
  buffers rise from 1.67x to 9.64x (lifted 9072 vs unlifted 1585 buffers),
  while DB time falls from 9.88x to 3.59x. The release gate and hidden-row
  regression evidence are PG18 only; hidden-row tests are evidence, not proof.
  The 10% estimate wrapper was chosen by a PG16-small-only spike.
  Deferred: the broad-limit gap, text-pair lifting, array relationships unique
  through an index, and PG17/PG18/large-scale spike measurements.
  No public switch; rollback is a release revert.
- Extension-type columns that the data repo's Postgrex types module decodes (a
  PostGIS `geography`, say) are now in the default projection, like Hasura's.
  Introspection asks the repo's Postgrex types module (no query) whether it has
  an extension for each type the default types do not decode; if so the column
  is `:decodable`, otherwise it stays `:other`, and `mix authzura.check` no
  longer warns about it. They are still not comparable or orderable.
  Composites and arrays are unchanged. A schema query now selects such a column
  by default, so a schema field type that does not match the decoded value
  (`:map` against a `%Geo.Point{}`) surfaces as an Ecto load error.
- Telemetry metadata is bounded and never carries a reason, stacktrace or
  error term: scope and execute `:stop` events carry `reason_class` (was
  `reason`), load and reload `:stop` events carry `error_class` (was
  `error`), and `:exception` events carry `kind` and `exception_class`.
  Handlers that match `%{reason: _, stacktrace: _}` no longer match.
- Pattern pre-check rejections are `:stop` events with `result: :rejected`,
  not exceptions.
- The `version` callback of `Authzura.Source` takes two arguments (was one),
  and the `check_input` and `cast_value` callbacks of `Authzura.Adapter`
  take four (were three; `cast_value` gained the comparison mode).
- Permission predicates on json columns are denied at load.
- `computed_fields` grants are ignored, with a warning.
- A `select_by_pk` root field for a role that cannot select every primary
  key column, or on a table without a primary key, denies the permission at
  load with the diagnostic reason `{:select_by_pk_without_primary_key,
  missing}`, as Hasura rejects such metadata.
- `preloadable?` defaults to false; the store validates every source.
- Session values are parsed strictly and cast eagerly, and fail closed
  (reviewed divergences from Hasura, see the compatibility guide).
- `Authzura.Options.call!/1` validates string columns without building
  rejections, which removes per-read overhead.
- `real` (`float4`) columns compare against a `real` parameter, as Hasura
  types the operand: `_eq`, `_neq`, `_gt`, `_lt` and the rest now give
  Postgres's results for values such as `0.1` (they compared against a
  `float8` before, which admitted rows a `_neq` or `_gt` should hide).
- An operand beyond the column type's range (`smallint`, `integer`, `real`)
  is refused as for array elements: a permission literal at load, a session
  value at request time (`{:invalid_session_value, name, {:invalid_value,
  type}}`) and an input literal (`{:invalid_literal, {:invalid_value,
  type}}`), where it used to be compared.
- A `timestamptz` permission literal or session value without an offset is
  refused (`{:invalid_value, "timestamptz"}`): Postgres reads such text in
  its session `TimeZone`, which Authzura cannot know. Input literals are
  still read as UTC. A reviewed divergence from Hasura.
- An input regular expression or `SIMILAR TO` pattern (`_regex`,
  `_iregex`, `_nregex`, `_niregex`, `_similar`, `_nsimilar`) with a
  backreference (`\1` to `\9`) is
  `{:invalid_input, [{path, {:invalid_literal, :backreference}}]}`.
- Input `order_by` on an array whose element type cannot be ordered
  (`point[]`, `json[]`) is `{:invalid_input, {:order_by, :unorderable}}`;
  it raised a `Postgrex.Error`. `Authzura.Model.Column` has an
  `element_kind` field.
- The Hasura source's version is `{{resource_version, digest}, fingerprint}`
  (was `{resource_version, fingerprint}`), with `digest` the `md5` of the
  metadata document, so metadata replaced at the same `resource_version`
  reloads.
- A binary JWT `:key` holding `-----BEGIN` anywhere is read as a PEM from
  that marker on (BOM, zero-width characters, quotes and `Bag Attributes`
  preambles no longer turn it into an HMAC secret); one that is not a valid
  key, or that holds a disguised `BEGIN`/`END` armour line (typographic
  dashes, spaces, zero-width characters or BOMs inside, any case), is
  `{:invalid_jwt_config, :invalid_key}`.
- The per-call `isolation:` and `between_levels:` test hooks are accepted
  only when the application is compiled with
  `config :authzura, :test_hooks, true`; otherwise they are unknown options.
- `all_input/4` runs its statements without Ecto's query cache and as
  unnamed statements, so client-chosen request shapes never accumulate in a
  cache. Run a `scope_input/4` query with `query_cache: false` likewise.
- The executor's `SET TRANSACTION`, isolation check and pattern pre-check
  are named, cached statements: one round trip each instead of two.
- A reload that keeps failing for the same observed version is retried with
  exponential backoff (1 s doubling to 30 s) instead of at every poll;
  reads still go stale on `max_staleness`. `Authzura.reload/1` always loads.
- The configured admin role's permissions are built once per generation.
- `get/4`'s key equality names its operator `OPERATOR(pg_catalog.=)`, so an
  operator the database owner defines on a domain or operand type can never be
  chosen for it (it runs beside the permission, not behind it).
- `mix authzura.check` loads the host application's config before resolving
  `--repo`, so it finds the repo in an application that depends on Authzura,
  and it no longer logs the introspection queries.

### Documentation

- The security guide documents that Ecto logs data queries with their bound
  parameters (session values, input literals) at the repo's `:log` level,
  and how to keep them out of production logs (`repo_opts: [log: false]`).
- Validated with `mix authzura.check`, installed as a dependency of a real
  application, against its Hasura v2 metadata: 215 tables, 900 select
  permissions, 0 denied, 37 warnings (20 ignored `computed_fields` grants, 17
  columns of other kinds left out of the default projection).
- Verified against Hasura v2.51.6: the parity suite, the randomized
  differential suite (default and deep runs) and a full benchmark rerun (both
  scales, both modes, 17 scenarios); see `bench/REPORT.md` and
  [benchmark triage](https://github.com/agoodway/authzura/blob/main/bench/TRIAGE.md).
