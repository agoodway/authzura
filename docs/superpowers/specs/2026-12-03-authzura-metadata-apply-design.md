# Authzura metadata apply: design

## Intent

Authzura reads Hasura v2 permissions from `hdb_catalog.hdb_metadata`, and
PgRest enforces them through it. A host app that has moved its runtime off
Hasura still needs the Hasura CLI and a running engine for one job: getting
its metadata YAML into that table (`hasura metadata apply`). This design
removes that dependency.

`mix authzura.metadata.apply` reads a Hasura v2 metadata directory (config v3
layout), builds the document the Hasura engine would store, checks it with
Authzura's own loader and validator against the live database, and writes it
straight into `hdb_catalog.hdb_metadata`. No Hasura server, CLI or HTTP call
is involved.

This is stage 1. The YAML directory stays the source of truth.

**Later stages (not designed here):**
- Stage 2: metadata becomes part of Ecto migrations. A one-off converter
  turns the YAML into a baseline migration. After that, helpers such as
  `grant_select/3` edit the metadata row from inside migrations, and the
  YAML directory goes away.
- Separate follow-up: a one-time port of a host's Hasura SQL migrations
  (`migrations/<db>/<version>_<name>/up.sql`) to Ecto migrations. Ecto then
  runs them, and nothing calls `hasura migrate apply`.

## Goals

1. Read a config v3 metadata directory exactly as the Hasura v2.50/2.51 CLI
   does: the object files, `!include` in both forms, nested include
   directories, and the per-object rules for empty and missing files.
2. Produce the document the engine stores, normalized the way the engine
   normalizes it (§ Normalization). The result is `jsonb`-equal to what
   Hasura writes for the same YAML, except for the sections stage 1 leaves
   out.
3. Refuse to write a document Authzura would deny. The check runs the same
   code path as `mix authzura.check`: `Sources.Hasura` translation plus
   `Authzura.Validator`, against the live schema.
4. Write with the engine's own SQL semantics: row `id = 1`, an optimistic
   `resource_version` check, one transaction, and the
   `hdb_schema_notifications` upsert so a running engine reloads.
5. Do nothing when the stored document already equals the new one: no
   write, and no `resource_version` bump.
6. Work on a database where `hdb_catalog` does not exist yet.
7. Stay generic. Nothing in the library names a host app or its domain.

## Non-goals

- **Actions and custom types.** Building them needs `actions.graphql`
  converted to JSON, which the CLI does with a bundled Node helper. Neither
  Authzura nor PgRest uses actions. A directory with a non-empty
  `actions.yaml` or `actions.graphql` is refused unless the caller passes
  `--skip-actions`. Then the task does not build those sections. It copies
  the stored row's `actions` and `custom_types` unchanged into the new
  document, and prints one line saying so. A Hasura engine still serving
  actions keeps them, and a repeat run stays "unchanged". When the
  directory has no actions files at all, the keys are absent, as with the
  CLI, so deleting the files is how a host removes them.
- **Hasura's server-side consistency checks** in full (the schema cache
  build). Authzura's validator covers the permissions Authzura enforces.
- **Sections Authzura does not read, unless they are empty.** This was
  revised after review. Supported content is `version`, `inherited_roles`,
  and `sources` of kind `postgres` with their tables, relationships,
  permissions, computed fields and functions. Every other section must be
  absent or equal to its empty value in **both** the candidate and the
  stored row:
  - `remote_schemas`, `query_collections`, `allowlist`, `cron_triggers`
    and `rest_endpoints`;
  - `network`, `opentelemetry`, `api_limits`, `metrics_config` and
    `backend_configs`;
  - `graphql_schema_introspection` with no roles;
  - `native_queries`, `stored_procedures` and `logical_models` on a
    source;
  - `remote_relationships` and `event_triggers` on a table.

  Anything else is refused, naming the section. Two reasons. Cron and
  event triggers have engine side effects on replace (event population,
  trigger creation and removal, preserved `include_in_metadata: false`
  crons; `Hasura/RQL/DDL/Metadata.hs:368-445,505-515`), which a direct
  write would skip. And for the supported sections only, we can port the
  engine's parse-and-serialize behavior faithfully. Each refused section
  can be added later with its parser and parity test. The host corpus
  this was built for uses only supported content.
- **Export** (database to YAML), the Hasura console, `migrate apply`,
  `allow_inconsistent_metadata` and remote metadata storage.
- **Byte equality** with Hasura's stored text. The stored column is `json`,
  and Hasura's own key order is not stable across its encoders. Equality is
  defined as `metadata::jsonb = other::jsonb`.

## Anti-goals

- A write that leaves the metadata half applied. Everything runs in one
  transaction, or nothing happens.
- A silently dropped section. Every omission is either a documented
  normalization rule or a refusal with a message.
- A typo that quietly breaks a role's access in production. Denials block
  the write by default. A permission deleted outright is not a denial: the
  task lists every role, table and operation grant present in the stored
  row but absent from the candidate ("removed grants") before writing, and
  in dry runs. Removals are reported, not blocked.
- Host domain terms, fixtures or names in the library.

## Constraints

- **Hasura versions.** Behavior is taken from v2.50.1 (the CLI and engine source read) and checked
  against v2.51.6 (Authzura's parity image). Catalog version 48 in both.
- **Licensing.** Hasura is Apache-2.0. A vendored `initialise.sql` and any
  ported CLI fixtures keep their license header and are listed in a
  `NOTICE` file. Authzura stays MIT.
- **Dependencies.** `yaml_elixir` becomes an optional dependency. The task
  raises a clear message when it is missing. `yaml_elixir` rejects the
  unquoted tag form `!include "x.yaml"` ("Tag !include unrecognized"), so
  the reader registers a yamerl node module for `!include`, or rewrites the
  tag to the quoted form before parsing (builder's call, test both forms).
- **Reuse first.** `Authzura.Sources.Hasura` already turns a document into
  a snapshot (`build_snapshot/6`) after introspection (`read_data/2`,
  private today). The check task already reports diagnostics
  (`Mix.Tasks.Authzura.Check`). The apply task must reuse both. The
  smallest extension is a public
  `Sources.Hasura.check_document(json, opts) :: {:ok, Snapshot.t()} | {:error, term()}`
  that introspects the tables the document tracks and returns the
  validated snapshot. *(My call:)* `load/1` keeps its read-only
  transaction, version re-check and retries, and `authzura.check` keeps
  calling `load/1`, so the check still sees exactly what an instance
  loads. The shared path is the step below both: the private
  `read_data/2` plus `build_snapshot/6` become one internal function
  that `load/1` and `check_document/2` call, and `Authzura.Validator`
  runs on both results. `load/1`'s existing tests stay green unchanged.
  A candidate snapshot's version is `{:candidate, md5}` of the normalized
  document, since it has no `resource_version` yet.
- Repo conventions apply: `mix quality`, `mix format`, Credo strict,
  Dialyzer, and the existing doc tests over the README and guides.

## Approaches considered

1. **Read, check, then write (chosen).** Build the engine-shaped document,
   validate it through Authzura, and write it transactionally with a
   dry-run mode. It reuses the validator Authzura already trusts, and gives
   the strongest guarantee where it matters: the permissions Authzura
   enforces.
2. **Read and write only.** Same reader and writer with no validation.
   Smaller, but a broken permission only shows at runtime as lost access.
   Rejected.
3. **Also port Hasura's schema-cache checks.** The most faithful option and
   by far the largest. It mostly duplicates the validator for the parts
   Authzura enforces, and checks sections nobody reads anymore. Rejected
   for stage 1. Individual checks can be added later if a real gap shows
   up.

## Reading the directory

Source: `cli/internal/projectmetadata/`, `cli/internal/metadataobject/*`
and `cli/internal/metadatautil/yaml.go` at v2.50.1.

- **Objects** for config v3, each from `<dir>/<file>`:
  - `version` from `version.yaml` (`{version: 3}` gives `version: 3`);
  - `sources` from `databases/databases.yaml`;
  - `remote_schemas`, `query_collections`, `allowlist` (`allow_list.yaml`),
    `actions`, `cron_triggers`, `network`, `rest_endpoints`,
    `inherited_roles`, `opentelemetry`, `backend_configs`, `api_limits`,
    `graphql_schema_introspection` and `metrics_config`.
- **A missing file** means the key is absent. Other read or parse errors
  are fatal, and the message names the file.
- **Empty-value rules per object:**
  - an empty `rest_endpoints` list drops the key;
  - an empty `metrics_config` map drops the key;
  - a 0-byte `allow_list.yaml` is an error (the CLI's decoder hits EOF);
  - a 0-byte list file such as `cron_triggers.yaml` reads as `[]`;
  - a file holding no YAML document (blank or only comments) counts as
    0-byte, and a file with several documents reads the first, as yaml.v3's
    `Unmarshal` does.
- **`!include`:**
  - **Where it applies.** Only in a source's `tables` and `functions`
    values, and recursively in the files they include. Other fields, for
    example `configuration` with `from_env`, pass through untouched.
  - **Forms.** The tag form `!include "x.yaml"` and the quoted-string form
    `"!include x.yaml"` are both accepted. In the string form, the first
    space-separated token is dropped, and the rest is trimmed of `"`.
  - **Path resolution.** The first base directory is `<dir>/databases`.
    Inside an included file, the base becomes that file's directory.
    Directory names may contain spaces.
  - **Non-`.yaml` includes.** A file with any other extension is inlined as
    its raw text.
  - **Failures.** A missing include is fatal and names both the including
    file and the path. An include cycle is fatal.

## Normalization

The engine stores `toJSON` of its **parsed** metadata
(`server/src-lib/Hasura/RQL/Types/Metadata/Serialization.hs`). So the
stored form is parse plus serialize: the parser fills in defaults and
expands short forms, then the serializer prunes and sorts. The task ports
both, for the supported sections only, so `jsonb` equality holds. *(This
was revised after review.)*

- **Parse-side rules, confirmed by review:**
  - A table or function given as a bare string `"users"` is stored as
    `{"schema": "public", "name": "users"}`
    (`Hasura/Backends/Postgres/SQL/Types.hs:290-308`).
  - Postgres `connection_info` fills in and stores
    `use_prepared_statements: false` and
    `isolation_level: "read-committed"` when they are absent. An explicit
    default `extensions_schema: public` is omitted
    (`Hasura/Backends/Postgres/Connection/Settings.hs:380-398,556-576`).
  - An update permission always stores `check`, even when it is
    absent or `null`, and prunes an empty `set`
    (`Serialization.hs:308-322`).
  - The builder ports the remaining parsers for the supported sections in
    the same way: source configuration, tables, relationships, the four
    permission kinds, computed fields, functions and inherited roles. Each
    one cites its file.
- **Structure check.** Parsing the supported sections is also the
  structural validation the engine would apply on boot. A source without
  `configuration.connection_info.database_url`, or a permission missing a
  required key, is refused with the path. Authzura's validator alone does
  not catch these.
- **Top level.**
  - `version` and `sources` are always present.
  - `inherited_roles` and `actions` are present only when non-empty.
  - Every other section is either refused, or empty and dropped (see
    Non-goals).
- **Sorting.**
  - `inherited_roles` by `role_name`.
  - Sources by `name`.
  - Within a source, tables and functions are sorted by their
    `{schema, name}` identity.
  - Relationships, computed fields, remote relationships and permissions
    are sorted by name or role.
- **Sources.**
  - Always present: `name`, `kind`, `tables` and `configuration`.
  - `functions`, `native_queries`, `stored_procedures` and
    `logical_models` are kept only when non-empty.
  - `customization` is dropped when empty.
- **Tables.**
  - `table` is always present.
  - `is_enum` is kept only when true.
  - `configuration` is dropped when empty.
  - Every relationship, computed-field, remote-relationship, permission and
    event-trigger list is kept only when non-empty.
- **Permissions.**
  - `comment` is dropped when absent.
  - `backend_only` and `allow_aggregations` are kept only when true.
  - `computed_fields` and insert `set` are kept only when non-empty.
  - `limit`, `query_root_fields`, `subscription_root_fields` and
    `validate_input` are kept only when present.
- **Functions.**
  - `function` is always present.
  - `configuration` is dropped when empty.
  - `permissions` is dropped when empty.
  - `comment` is dropped when absent.

"Empty" for each struct means the engine's empty value, for example
`emptyTableConfig` and `emptySourceCustomization`. The builder ports each
definition from source and cites it in a comment. Where a rule turns out
wrong against the parity check or a host corpus check, the check wins
and the rule is fixed, with a golden case added.

## Validation

`Sources.Hasura.check_document/2` takes the normalized document and the
data repo:

1. It introspects the tracked tables.
2. It builds the snapshot.
3. It runs `Authzura.Validator`.

The task exits non-zero without writing when any diagnostic is a `deny`,
or when `--strict` is given and any diagnostic is a `warning`.
`--allow-denied` writes anyway: the denials still print, and the last line
becomes `applied resource_version N with M denied`. It exists so an
already-broken permission cannot block an unrelated fix. *(My call.)* Diagnostics
print in `authzura.check`'s one-line format (shared code, not a copy). A
`--source` option names the source, `default` by default, as in the check
task. A document with no source of that name is refused.

## Writing

**Baseline first (revised after review).** Before building the candidate,
read the baseline: `SELECT id, metadata::jsonb, resource_version FROM
hdb_catalog.hdb_metadata`, all rows, as the engine does
(`Catalog.hs:44-57`). More than one row is an error. The baseline gives
the expected `resource_version`, or `:absent` when there is no row. It is
also where the carried-over actions and the stored-side section refusals
come from, and what the "removed grants" list compares against. If
another writer changes the row after this point, the write below fails
instead of overwriting the other writer's change.

Then one transaction on the metadata repo:

1. **Catalog.** There are three cases.
   - **No `hdb_catalog` schema.** Bootstrap it in this order:
     `CREATE SCHEMA hdb_catalog`, `CREATE EXTENSION IF NOT EXISTS
     pgcrypto`, the vendored v2.50.1 `initialise.sql` (which does neither
     of those itself), then `INSERT INTO hdb_catalog.hdb_version (version,
     upgraded_on) VALUES ('48', now())`. A real engine booted later finds
     a complete catalog at its own version and does nothing.
   - **`hdb_metadata` exists.** Write. If `hdb_version` exists and its
     `version` is not `48`, refuse: the catalog belongs to another engine
     version. A catalog with `hdb_metadata` but no `hdb_version`, such as
     Authzura's test stand-in, is accepted for writing. The docs say
     plainly that a real engine cannot boot from that shape, because
     without `hdb_version` it re-runs initialization
     (`Server/Migrate.hs:132-147`).
   - **The schema exists without `hdb_metadata`.** Refuse it as a partial
     catalog.
2. **Lock and recheck.** `SELECT resource_version FROM
   hdb_catalog.hdb_metadata FOR UPDATE`. It must still equal the baseline
   (or still be absent). Otherwise fail with `:version_conflict` naming
   both versions. A second row found here fails with `:multiple_rows`.
   When the baseline found no schema and another writer creates it first,
   the bootstrap fails with `:concurrent_bootstrap` ("another writer
   created hdb_catalog at the same time; run again").
3. **Compare.** If the baseline `jsonb` equals the new document, stop and
   report "unchanged".
4. **Write.** When the baseline was `:absent`, use `INSERT ... ON CONFLICT
   (id) DO NOTHING RETURNING resource_version`. No row returned is a
   conflict. Otherwise use the engine's upsert with `$2` set to the
   baseline version:

   ```sql
   INSERT INTO hdb_catalog.hdb_metadata (id, metadata) VALUES (1, $1::json)
   ON CONFLICT (id) DO UPDATE SET metadata = $1::json,
     resource_version = hdb_catalog.hdb_metadata.resource_version + 1
     WHERE hdb_catalog.hdb_metadata.resource_version = $2
   RETURNING resource_version
   ```

   No row returned means another writer moved the version. Roll back and
   fail with a message naming both versions.
5. **Notify.** Upsert `hdb_catalog.hdb_schema_notifications` (id 1) with
   the new `resource_version`, a `CacheInvalidations` payload naming every
   source, and a random `instance_id`. The payload is
   `{"metadata": false, "remote_schemas": [], "sources": [<names>], "data_connectors": []}`
   (`Hasura/RQL/Types/SchemaCache/Build.hs:214`, `hasuraJSON` snake case,
   and `Hasura/RQL/DDL/Metadata.hs:352`). When the catalog has no
   `hdb_schema_notifications` table, skip this step. A running engine then reloads, and
   one that never runs ignores it.

Validation runs before the transaction, against the data repo. When the
data and metadata repos are the same, the builder may run both in one
transaction. Otherwise a schema change between the check and the write is
accepted, which matches how Authzura loads today.

## The mix task

```
mix authzura.metadata.apply --repo MyApp.Repo [--metadata-repo R]
  [--dir priv/hasura/metadata] [--source default]
  [--dry-run] [--strict] [--skip-actions] [--allow-denied]
```

- **`--dir`** points at the metadata directory. It is required, because
  Hasura projects put it anywhere.
- **`--dry-run`** reads, normalizes and validates, then prints the
  diagnostics and a short change summary without writing. The summary
  lists the top-level sections and the `schema.table` entries whose
  normalized JSON differs from the stored document. The write itself runs
  and is rolled back, so a dry run needs the same privileges as a real one
  and briefly locks the `hdb_metadata` row.
- **Exit codes** follow `authzura.check`: 1 on a refusal, a deny, a failed
  load or a version conflict, and 0 otherwise.
- **The last line** states the result: `applied resource_version N`,
  `unchanged at resource_version N`, or `dry run: N tables changed`;
  a refusal or failure prints a `refused: ...` or `failed: ...` line
  (on stderr from the task), with database errors reduced to
  `failed: database error <code>` or `failed: database connection error`
  and a failed load to `failed: load <kind>`.
- **Raw errors are never printed.** As in the check task, only bounded
  error kinds reach output, never metadata contents.

There is also a public function,
`Authzura.Sources.Hasura.Apply.run(dir, opts)`. Hosts call it from a
release (`bin/app eval "MyApp.Release.apply_metadata()"`), where Mix does
not exist. So it never calls `Mix.*`. It takes the repos as options,
returns a result struct (status, `resource_version`, diagnostics, change
summary), and prints through an `:output` function option, `IO.puts/1` by
default. The mix task is a thin wrapper that starts the repos, calls it
with `Mix.shell().info/1`, and maps the result to an exit code. The README
documents the release pattern, including that `yaml_elixir` must be in the
host's own deps for the release to include it.

## Tests

- **CLI golden ports.** These are "YAML directory in, JSON out", compared
  after normalization:
  - `sources/testdata/build_test/t1` covers the include layout, both
    forms, and directory names with spaces;
  - the per-object `build_test/t*` cases for `allowlist`, `cron_triggers`,
    `inherited_roles`, `api_limits`, `backend_configs`,
    `graphql_schema_introspection`, `metrics_config`, `network`,
    `opentelemetry`, `query_collections`, `remote_schemas`,
    `rest_endpoints` and `version`;
  - `cli/pkg/metadata/testdata/projectv3` with actions removed.

  Fixtures go under `test/fixtures/hasura_cli/`, each citing its upstream
  path. They are listed in `NOTICE`.
- **Normalization unit tests**, one per rule above, using the CLI export
  goldens (`*/testdata/export_test/*/metadata.json`) as server-shaped
  references where one exists.
- **Writer integration tests** against Postgres:
  - a fresh database gets the catalog created, with version 48 and
    `resource_version` 1;
  - an unchanged document makes no write;
  - a changed document bumps the version and the notification row;
  - a concurrent bump fails with a conflict;
  - a partial catalog and a foreign catalog version are refused;
  - a denied permission blocks the write, and with `--strict` a warning
    does too;
  - `--dry-run` never writes.
- **Parity (opt-in, `--profile parity`, Hasura v2.51.6).**
  1. Apply a fixture directory with the task.
  2. Make the engine reload its metadata.
  3. Assert that `get_inconsistent_metadata` is empty and that
     `export_metadata` is `jsonb`-equal to the stored row.
  4. Then `replace_metadata` the same document through the engine and
     assert the stored row is still equal.

  This proves the engine accepts the document and stores it the same
  way. It cannot detect a field the reader already dropped, because the
  engine only sees our output (review finding). That gap is covered from
  the YAML side by two independent checks: the CLI goldens, which compare
  against upstream's own expected JSON, and a host corpus check, where
  the Hasura CLI itself reads the same YAML. Two more parity cases:
  - **Fresh-engine boot.** Bootstrap the catalog with the task on an
    empty database, start a Hasura engine against it, and assert it boots
    and reports consistent metadata.
  - **Concurrent writers.** Two `Apply.run/2` calls race from the same
    baseline. One applies, the other gets `:version_conflict`.
- **Coverage record.** Extend `docs/hasura-test-coverage.md` with a
  metadata-apply section listing every ported CLI test, and every one
  deliberately left out with its reason.

## Adopting in a host app (outside the library)

Adoption gets its own plan in the host app's repo. Recorded here because it
shapes the library work:

1. **Develop against a local checkout.** Point the host app at it with a
   path dependency (`{:authzura, path: "../authzura"}`). This is a local
   change only, and it is switched back to a pinned release or commit
   before anything is committed.
2. **Corpus check.** On a scratch database cloned from the host's test
   template, never a shared database:
   1. `hasura metadata apply` with the host's real metadata directory,
      capturing `hdb_metadata`;
   2. run `mix authzura.metadata.apply --skip-actions` over that row. It
      must report "unchanged", because the actions are carried over and
      everything else must normalize to exactly what Hasura stored;
   3. on a second scratch database with no `hdb_catalog`, run the task
      and compare its row with Hasura's, with `actions` and
      `custom_types` removed.

   Both must hold, and `mix authzura.check` must report the same result
   as before the switch. Keep it as a repeatable script or an opt-in test.
3. **Retire GraphQL-dependent checks.** Tests that exercise the Hasura
   GraphQL API only to confirm permissions, and action-permission
   comparisons against an `actions.yaml`, are removed or rewritten to
   assert the host's own gates directly. Replacing broader GraphQL
   coverage is a separate follow-up.
4. **Switch the callers.** Test-database setup scripts, the README and any
   restart scripts move from `hasura metadata apply` to the task. Hasura
   remains only for what the task does not do, such as `migrate apply`.
5. **Production, by hand (decided).** The host adds a standard release
   module, `MyApp.Release.apply_metadata/0`, which calls `Apply.run/2` on
   the metadata directory shipped in the release's `priv/`. The deploy
   runbook's metadata step becomes
   `bin/my_app eval "MyApp.Release.apply_metadata()"`, run in the
   deployed environment. It is not a release command at first; once the
   host's schema migrations also run from the release module, the two can
   become one release command. Because actions are carried over, this can
   ship while a Hasura engine still serves GraphQL. That engine reloads
   through the schema notification.

## Left to the builder

- Module names and file layout under `lib/authzura/sources/hasura/`.
- How the `!include` tag form is handled: a yamerl node module, or a
  rewrite pass before parsing.
- The change-summary format.
- Whether data and metadata checks share a transaction when the repos are
  the same.
