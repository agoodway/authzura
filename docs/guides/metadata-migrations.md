# Metadata migrations

`Authzura.Migration` edits the Hasura v2 metadata stored in
`hdb_catalog.hdb_metadata` from Ecto migrations, so metadata changes ship,
roll back and run in the same order as the schema changes they depend on.
Every step states the value an object holds before (`from:`) and after
(`to:`), so a rollback restores exactly what was there.

A migration validates the whole document against your database on its own
connection, inside its transaction, with the checks `mix authzura.check`
runs. A table created earlier in the same migration is visible to the
permissions granted on it.

## When to switch

Use metadata migrations when the metadata should change together with the
schema, in the same release and the same `mix ecto.migrate`. Keep
[`mix authzura.metadata.apply`](metadata-apply.md) when you want to keep a
metadata directory in your repository as the source of truth. To take over
metadata that Hasura already stores, such as a production database, follow
[Moving from a metadata directory](#moving-from-a-metadata-directory).

The switch is one way. Once `config :authzura, metadata: :migrations` is
set, `mix authzura.metadata.apply` and `mix authzura.metadata.convert`
refuse, because migration-made metadata is never overwritten from YAML.
`Authzura.Sources.Hasura.Apply.run/2` does not read the config: it refuses
when you pass `metadata: :migrations`, as the apply task does when the
config is set. There is no task that turns migrations back into a
directory: the files [`mix authzura.metadata.dump`](#reading-the-current-metadata)
writes are for reading, not for applying.

## Generator dependencies

`mix authzura.metadata.convert` and `mix authzura.gen.metadata_migration`
are [Igniter](https://hexdocs.pm/igniter) tasks: they write the migration
with `Igniter.Libs.Ecto.gen_migration/4`, which picks the timestamp, the
file name and the module name, and formats the file. Add Igniter to your
dependencies, and `yaml_elixir` for the converter, as
`mix authzura.metadata.apply` needs it:

```elixir
def deps do
  [
    {:authzura, "~> 0.2"},
    {:igniter, "~> 0.8", only: [:dev, :test]},
    {:yaml_elixir, "~> 2.12"}
  ]
end
```

Igniter shows the new file and asks before it writes it; `--yes` writes
without asking. A refusal is listed as an Igniter issue, and nothing is
written. The migration goes into the repo's migrations directory
(`priv/repo/migrations` for `MyApp.Repo`).

## Moving from a metadata directory

Follow this from top to bottom, and stop at the first step that refuses. Every
step up to Migrate only reads. Dry run and Convert come before the switch,
because `mix authzura.metadata.apply` and `mix authzura.metadata.convert` refuse
once it is made.

| Step    | What you run                                                        | You are done when                                     |
| ------- | ------------------------------------------------------------------- | ----------------------------------------------------- |
| Read    | `mix authzura.metadata.dump`                                        | you have read the files and every `not covered:` line |
| Dry run | `mix authzura.metadata.apply --dry-run`                             | it prints `unchanged at resource_version N`           |
| Check   | `mix authzura.check --strict`                                       | you have read every line                              |
| Convert | `mix authzura.metadata.convert`                                     | it wrote the baseline migration                       |
| Edit    | the baseline file                                                   | `create:` is read from configuration                  |
| Migrate | set `metadata: :migrations`, stop Hasura, run `mix ecto.migrate`    | the log says `metadata already matches the baseline`  |
| Verify  | `mix authzura.check --strict`, `mix authzura.metadata.dump --check` | nothing differs from Read and Check                   |

### Before you start

- Use the metadata directory production serves: run `hasura metadata export`
  against the production server, so the directory is not an older branch.
- Add `igniter` and `yaml_elixir` to the dependencies (see
  [Generator dependencies](#generator-dependencies)).
- Migrations use one repo for the data and `hdb_catalog`. A database that keeps
  `hdb_catalog` elsewhere cannot use them. Neither can one that stores a section
  the helpers do not write (actions, custom types, inherited roles, remote
  schemas, cron triggers and the other sections the dump lists as
  `not covered`), or a second source that holds tables: convert and the baseline
  refuse them.
- Save the row as exact text. Do not use `pg_dump`, whose COPY text doubles
  every backslash, or `jsonb`, which reorders keys and drops repeated ones:
  `PSQL_HISTORY=/dev/null psql "$DATABASE_URL" -At -c "SELECT metadata FROM hdb_catalog.hdb_metadata WHERE id = 1" -o row.json`.
  The file may hold secrets: keep it out of the repository.
- Rehearse the whole list on a restored copy of the production database.
- Point the repo at the production database for every step up to Convert (they
  only read; Convert writes one file), in the dev environment where Igniter is
  installed. Migrate runs in the production environment (see Migrate).
- Reading is safe while Hasura runs. Only Migrate needs it stopped.

### Read

```bash
mix authzura.metadata.dump --repo MyApp.Repo --dir priv/metadata
```

Read every file and every `not covered: <name>` line. `--repo` is the repo that
holds `hdb_catalog`; the dump has no `--metadata-repo`. When the dump refuses it
writes nothing (see [When a step refuses](#when-a-step-refuses)). After a refusal
for an inline credential, go on to Dry run. The dump does not
recognise every secret, so read the files before you commit them (see
[What it refuses to dump](#what-it-refuses-to-dump)).

### Dry run

```bash
mix authzura.metadata.apply --repo MyApp.Repo --dir hasura/metadata --dry-run --allow-denied
```

Always pass `--dry-run`. A run without it writes the directory over the stored
metadata and changes the permissions production enforces. `--allow-denied` only
keeps a dry run from stopping at a denied rule, so the change lines print; the
Check step deals with the denials.

The goal is `unchanged at resource_version N`. On `dry run: N tables changed`
the lines above it name where the directory differs from the stored row. The
stored row is what production enforces, so bring the directory to it (export it
again, or edit it) and dry run again. A directory that still differs gives a
baseline that does not equal the stored row, and Migrate refuses.

### Check

```bash
mix authzura.check --repo MyApp.Repo --strict
```

Read every line, not the exit code. A `deny` line is a select permission that
Authzura refuses at run time. A `warning` on `insert`, `update` or `delete` is a
write rule that Authzura cannot enforce and so denies, such as `validate_input`
or an operator it does not read:

```text
warning editor public.posts insert validate_input: {:unsupported, :validate_input}
```

Hasura honours such a rule. Only `--strict` makes the task exit 1 for it; without
it the write denial passes unseen. For each line decide whether the denial is
acceptable or the rule must be rewritten in a later migration.

`mix authzura.metadata.convert` refuses while a select denial remains
(`refused: N denied`). Clear those in Hasura, export the directory again and
repeat the dry run before you go on. Write denials stop neither convert, the
migration nor `apply`.

### Convert

```bash
mix authzura.metadata.convert --dir hasura/metadata --repo MyApp.Repo
```

Run it before the switch. It writes `<timestamp>_authzura_metadata_baseline.exs`
and refuses when that migration already exists, so delete an unmigrated one
before you convert again. It validates the configured source,
`config :authzura, metadata_source:` (default `"default"`), the one source the
migration helpers validate. For its refusals see
[When a step refuses](#when-a-step-refuses).

### Edit

The baseline's `create:` decides what it may do to a database. A database that
already stores its metadata, such as production, must only confirm it
(`create: false`). Dev, test and new databases must write it (`create: true`,
the default). One file serves both when it reads the option from configuration.
Change the converter's `baseline([...])` call, keeping its steps:

```elixir
defmodule MyApp.Repo.Migrations.AuthzuraMetadataBaseline do
  use Ecto.Migration
  use Authzura.Migration

  def change do
    baseline(
      [
        {{:source, "default"},
         from: :absent,
         to: %{
           "kind" => "postgres",
           "configuration" => %{
             "connection_info" => %{"database_url" => %{"from_env" => "DATABASE_URL"}}
           }
         }},
        {{:table, "default", "public.posts"}, from: :absent, to: %{}}
      ],
      create: Application.get_env(:my_app, :create_metadata, false)
    )
  end
end
```

```exs
# config/dev.exs and config/test.exs only
config :my_app, create_metadata: true
```

Production never sets `create_metadata`, so it resolves to `false`. That is what
protects it. With `create: true` a baseline writes the metadata when the
database stores none, and writes over the row Hasura seeds on an empty database.
A production run that reached the wrong, empty or restored database would then
install the directory's rules as the permissions instead of refusing. With
`create: false` that run raises `:missing_parent` and Ecto does not record the
migration.

A baseline with `create: false` writes nothing, to the metadata or the catalog.
It passes only when the stored metadata equals the baseline, and it validates
the metadata against the database as `mix authzura.check` does.

### Migrate

Switch first:

```elixir
config :authzura, metadata: :migrations
```

Run Migrate in the production environment, never in the dev shell where you
converted: dev sets `create_metadata: true`, and `mix ecto.migrate` there would
run `create: true`. Use `MIX_ENV=prod mix ecto.migrate` or the release's
migrate command, against the production database. First check what that
environment resolves:
`bin/my_app eval 'Application.load(:my_app); IO.inspect(Application.get_env(:my_app, :create_metadata, false))'`
must print `false`. Without a release, run the same expression with
`MIX_ENV=prod mix run --no-start -e '...'`. `mix ecto.migrations` lists every other pending migration,
which the same command runs too.

1. Stop Hasura and everything else that writes metadata. The baseline reads
   the row under an `EXCLUSIVE` lock on `hdb_catalog.hdb_metadata`, held to the end
   of its transaction, so a writer waits for the commit instead of changing the
   row between the check and the recorded version. Readers are not blocked.
   Stopping the writers still keeps a waiting write from running afterwards.
2. Note the row: `SELECT resource_version, md5(metadata::text) FROM hdb_catalog.hdb_metadata`.
3. Run `mix ecto.migrate`. The log line `metadata already matches the baseline`
   (logged at `:info`) means it passed. An equal row that holds event triggers
   or a second source that is not Postgres is refused (`unsupported_section`),
   not confirmed.
4. Read the row again. Both values must be the ones you noted.

A refusal writes nothing and Ecto does not record the migration, so Hasura may
be started again (migrations that ran before it in the same command stay run).
See [When a step refuses](#when-a-step-refuses). To repeat the dry run, take
`metadata: :migrations` out of the configuration again first.

A warning that says `every later metadata migration is refused until the denials
are cleared` means the stored rules include denied ones. The baseline accepts
them because they are already in force, but validation refuses every later
metadata migration while any denial remains. The migration that clears them
must rewrite or drop all of them: put every fix in one `transition/1`. The
warning also names a second source that holds tables, which later migrations
refuse the same way.

### Verify

```bash
mix authzura.check --repo MyApp.Repo --strict
mix authzura.metadata.dump --repo MyApp.Repo --dir priv/metadata --check
```

Both commands only read: point the repo at the production database. The check
must print what the Check step printed. The dump check exits 1 and
prints `stale: <path>` for every file that differs from the files you read and
committed. A row with an inline credential never passes Read, so the dump check
cannot run: compare the row's `resource_version` and md5 with the values noted
in Migrate instead. Start Hasura only now. Do not edit metadata in its console from now
on: the next migration compares each `from:` with what is stored, so a console
edit makes it refuse (see [Rollback rules](#rollback-rules)). Delete the YAML
directory last.

### New databases

A new database needs no care: dev, test and CI set `create_metadata: true`. The
baseline validates the result and creates the catalog if it is missing. The
`hdb_catalog` schema may already exist: when it holds none of the catalog's
objects, the catalog is created beside what it holds. A partial catalog (some of
its objects, but no `hdb_metadata` table), or an object of yours under a name
the catalog needs, is refused, and so is a database Hasura uses only as a source
(see [Applying metadata: Refusals](metadata-apply.md#refusals); a migration has
no `--metadata-repo`, its own repo must hold the catalog). Before the first run
on an existing schema, check who owns it and what others may do in it (see
[Security: Writing metadata](security.md#writing-metadata)).

The row Hasura seeds when it first boots on an empty database counts as no row:
no tables, functions or other sections, and every source either the baseline's
source of the same name or the `default` source Hasura stores with its default
server settings. A source seeded with other settings (a different pool size,
say) does not qualify. Against any other stored metadata `create: true` refuses,
naming the first differing address.

### When a step refuses

Every refusal names a place and never a value. A migration that refuses writes
nothing.

- "differs from the baseline at ..." (`:mismatch`): the directory is not what is
  stored. Take the switch out, repeat Dry run until it is unchanged, delete the
  unmigrated baseline and convert again. A place that names only a source or a
  table points at its form or position, such as a different `connection_set`
  order. When Dry run is already unchanged, the row may store that object more
  than once: see the next item.
- "is stored more than once" (`:mismatch`, from a step or the generator, and
  behind a baseline place whose object the row repeats): someone edited the row
  outside Hasura. Keep the copy you intend and
  [repair the row](#repairing-a-stored-row-by-hand).
- "holds a key more than once at ..." (`:repeated_key`): JSON readers disagree on
  which copy counts. [Repair the row](#repairing-a-stored-row-by-hand).
- "does not read back exactly as it is stored" (`:inexact_document`): a number
  has more digits than a float holds, or the text is not JSON, so a write would
  change it. Shorten the number in the row.
- "holds a \u0000 character" (`:null_character`): PostgreSQL cannot store it as
  `jsonb`. Remove it from the row.
- "unexpected keys in ..." and `invalid (stored)` or `invalid (candidate)`
  (`:invalid_value`): Hasura ignores a key it does not know, so a rule that holds
  one reads tighter than it is. Remove it (`localPresets` in old YAML is one), in
  the directory or in the row. `unsupported_section` names a section that
  migrations do not write; remove it, or do not use migrations.
- A credential in a `validate_input` header or URL, or inline in a connection:
  see [A secret in a validation webhook](#a-secret-in-a-validation-webhook).
- `refused: N denied` from convert or `apply`: clear the select denials (see
  Check). From a migration (`:denied`): the result holds a denied permission;
  rewrite it. Rolling back the repair of a null schema (down restores the
  `schema: null` that the runtime reader denies) is refused as `:denied` too.
- `:missing_parent`: no `hdb_catalog`, or no metadata row. This is the wrong
  database or an empty restore. Do not set `create: true` to make it pass.
- `:catalog`: the message says `hdb_catalog` is partial, holds several rows or a
  row id other than 1, or "belongs to another engine version" (Authzura supports
  catalog version 48, see
  [Supported Hasura engine versions](metadata-apply.md#supported-hasura-engine-versions)).
  "changed since it was read" and "locked by another writer" mean another writer
  holds or changed the row: stop it and run again. "did not take the write"
  means a trigger or rule on `hdb_metadata` changed it: remove it.
- `:unvalidated_sources`, `:source_not_found`: another source holds tables, or
  the configured `metadata_source` is not stored. Migrations validate one source.

#### A secret in a validation webhook

The dump, the converter and the generator refuse a `validate_input` header with a
literal `value`, a `validate_input` URL with userinfo or a query string, and an
inline `database_url` or password, because they would write the secret to a file.
Hasura accepts them, so a database may hold one. A token in the path of a URL is
not caught.

A step is Elixir, so the file can read the secret when the migration runs. Run
Convert on a copy of the directory in which the header says
`value_from_env: NAME` and the URL is an env template such as `{{NAME_URL}}`.
Then edit the migration: replace the `"value_from_env" => "NAME"` pair with
`"value" => System.fetch_env!("NAME")`, and the `"url"` value with
`System.fetch_env!("NAME_URL")`. The baseline equals the stored row only while
the variable holds the stored value, so set it wherever the migration runs.

Changing only the YAML to `value_from_env` does not remove the literal from the
row, and `create: false` then refuses with `:mismatch`. To remove it, add a later
migration with a `replace_permission/4` whose `from:` holds the
`System.fetch_env!` value and whose `to:` holds `value_from_env`, and give Hasura
that variable too.

#### Repairing a stored row by hand

`apply` cannot fix a row that Authzura refuses to read. The change is live at
once for an application that reads it through Authzura, so repair a restored
copy first and run Read, Dry run and Check there. Then, on production:

1. For a repeated key, first export the metadata from Hasura while it still runs:
   the export shows the copy Hasura enforces. Then stop Hasura, export the row as
   in "Before you start", and note
   `SELECT resource_version, md5(metadata::text) FROM hdb_catalog.hdb_metadata`.
2. Copy `row.json` to `fixed.json` and change only the place the refusal named.
   For a repeated key keep the copy Hasura's export shows. Until the row is
   repaired, `jsonb` and so a running Authzura read the last copy, so the repair
   can change what Authzura enforces.
3. Save this as `repair.sql`. It reads the text from the file, so the secret
   reaches neither the shell history nor `psql`'s history, and it commits only
   when exactly one row still matches the export:

```sql
\set ON_ERROR_STOP on
\set fixed `cat fixed.json`
BEGIN;
WITH u AS (
  UPDATE hdb_catalog.hdb_metadata
     SET metadata = :'fixed'::json, resource_version = resource_version + 1
   WHERE id = 1 AND resource_version = :version AND md5(metadata::text) = :'digest'
  RETURNING 1)
SELECT count(*) = 1 AS ok FROM u \gset
\if :ok
  COMMIT;
\else
  ROLLBACK;
  \echo refused: the row changed since it was exported
\endif
```

4. Keep the text out of the server log, which holds whole statements when one
   fails, is slow or is logged by default. Run `jq empty fixed.json`, which fails
   on invalid JSON, and check that `SHOW log_statement` is `none` or `ddl` and
   `SHOW log_min_duration_statement` is `-1`.
5. Run `PSQL_HISTORY=/dev/null psql "$DATABASE_URL" -v version=N -v digest=MD5 -f repair.sql`.
6. Check that `md5(metadata::text)` equals `printf %s "$(cat fixed.json)" | md5`
   (`md5sum` on Linux; the file ends with a newline the row does not hold), then
   run Read and Dry run again.

To restore the saved row, run the same file with `row.json` in place of
`fixed.json`, and the current version and md5. The text comes back byte for byte;
only `resource_version` has moved. This is the one case where editing
`hdb_catalog.hdb_metadata` by hand is right.

## Generating a migration

```bash
mix authzura.gen.metadata_migration grant_editor_comments --repo MyApp.Repo \
  --permission public.comments:select:editor
```

The first argument, `NAME`, is required and names the migration, as
`mix ecto.gen.migration` does: the file is `<timestamp>_NAME.exs`, and when a
migration named `NAME` already exists the next free name (`NAME_1`, ...) is
taken. The file starts with `use Ecto.Migration` and
`import Authzura.Migration`, the helpers `use Authzura.Migration` imports.

Each address flag becomes one step, in the order given, and the task reads
`from:` from the live `hdb_metadata` row (`:absent` when nothing is stored),
so nobody types a starting value by hand. `to:` starts as a copy of `from:`
for you to edit, and `:absent` when nothing is stored: fill it in before
migrating. With no address the file holds `transition([])`.

| Flag                             | Address                                                |
| -------------------------------- | ------------------------------------------------------ |
| `--source NAME`                  | the source's own value (must be the configured source) |
| `--table s.t`                    | a table's own value                                    |
| `--permission s.t:op:role`       | `op` is `select`, `insert`, `update` or `delete`       |
| `--relationship s.t:kind:name`   | `kind` is `object` or `array`                          |
| `--function s.f`                 | a function's own value                                 |
| `--function-permission s.f:role` | a function's execute permission for `role`             |

`--drop` sets every `to:` to `:absent` and adds what the drop has to take
with it, because a step never cascades. Dropping a table first drops its
permissions, then its relationships and the relationships of other tables
that resolve to it (found from the metadata and the database's foreign
keys). Dropping a function first drops its function permissions, highest
index first, each with `at:`. A source is never dropped.

After a drop, the task warns once for each permission it left behind
that no longer validates (it uses a dropped relationship, or `_exists` on a
dropped table). It never drops or rewrites those for you: edit or drop them
in the same migration. All the steps go into one `transition/1`, so the
edit is validated once and rolls back as one unit.

## The helpers

`use Authzura.Migration` imports the helpers into an `Ecto.Migration`. Each
one is a step of `transition/1` and returns what `Ecto.Migration.execute/2`
returns, so it works in `change/0`. A table or function is `"schema.name"` or
`{schema, name}`; a name that holds a dot needs the tuple form. Every helper
but `replace_source/2` takes `source:` (default: the configured
`config :authzura, metadata_source:`, `"default"`).

`from:` and `to:` hold the stored form at the address, or `:absent` for no
object: `from: :absent` creates and `to: :absent` drops. `%{}` is a real,
empty value. The value at each address is:

| Address             | Value                                                          |
| ------------------- | -------------------------------------------------------------- |
| source              | the source entry without `name`, `tables` and `functions`      |
| table               | the table entry without `table`, permissions and relationships |
| permission          | the `<op>_permissions` entry without `role`                    |
| relationship        | the `<kind>_relationships` entry without `name`                |
| function            | the function entry without `function` and `permissions`        |
| function permission | the `permissions` entry without `role`                         |

On up, `from:` is compared with the stored value after both are normalized
(defaults filled in), so a `from:` that leaves a default out still matches.
`to:` is stored in normalized form. Objects no step names are written back
exactly as stored.

`replace_source/2` needs a value on both sides: only the baseline creates a
source, and nothing drops one.

```elixir
defmodule MyApp.Repo.Migrations.ChangeSourceUrl do
  use Ecto.Migration
  use Authzura.Migration

  def change do
    replace_source("default",
      from: %{
        "kind" => "postgres",
        "configuration" => %{"connection_info" => %{"database_url" => %{"from_env" => "OLD_URL"}}}
      },
      to: %{
        "kind" => "postgres",
        "configuration" => %{"connection_info" => %{"database_url" => %{"from_env" => "NEW_URL"}}}
      }
    )
  end
end
```

`replace_table/2` creates a table's own entry (its configuration, computed
fields and the like) and drops it:

```elixir
defmodule MyApp.Repo.Migrations.TrackPosts do
  use Ecto.Migration
  use Authzura.Migration

  def change do
    replace_table("public.posts", from: :absent, to: %{})
  end
end
```

`replace_permission/4` takes the table, the operation (`:select`, `:insert`,
`:update` or `:delete`), the role and the options:

```elixir
defmodule MyApp.Repo.Migrations.GrantPostsToEditor do
  use Ecto.Migration
  use Authzura.Migration

  def change do
    replace_permission("public.posts", :select, "editor",
      from: :absent,
      to: %{"permission" => %{"columns" => ["id", "title"], "filter" => %{}}}
    )
  end
end
```

`replace_relationship/4` takes the table, the kind (`:object` or `:array`),
the name and the options:

```elixir
defmodule MyApp.Repo.Migrations.AddPostAuthor do
  use Ecto.Migration
  use Authzura.Migration

  def change do
    replace_relationship("public.posts", :object, "author",
      from: :absent,
      to: %{
        "using" => %{
          "manual_configuration" => %{
            "remote_table" => %{"schema" => "public", "name" => "users"},
            "column_mapping" => %{"author_id" => "id"}
          }
        }
      }
    )
  end
end
```

`replace_function/2` replaces a tracked function's own entry:

```elixir
defmodule MyApp.Repo.Migrations.RenameSearchFunction do
  use Ecto.Migration
  use Authzura.Migration

  def change do
    replace_function("public.search",
      from: %{},
      to: %{"configuration" => %{"custom_name" => "find"}}
    )
  end
end
```

`replace_function_permission/3` takes the function, the role and the
options. Function permissions keep their order, so `at:` is the index a
created or restored entry goes to, and a step that drops an entry needs `at:`
equal to its current index:

```elixir
defmodule MyApp.Repo.Migrations.AllowSearchForEditor do
  use Ecto.Migration
  use Authzura.Migration

  def change do
    replace_function_permission("public.search", "editor", from: :absent, to: %{}, at: 0)
  end
end
```

`transition/1` is the helper the others call: it checks, applies, validates
and writes a list of steps as one unit. A step is
`{address, from: value, to: value}` (with `at:` on a function permission).
Use it when intermediate states would not validate on their own, such as a
drop that takes a permission and the relationship it uses together:

```elixir
defmodule MyApp.Repo.Migrations.DropPostAuthor do
  use Ecto.Migration
  use Authzura.Migration

  def change do
    transition([
      {{:permission, "default", {"public", "posts"}, :select, "editor"},
       from: %{"permission" => %{"columns" => ["id", "author_id"], "filter" => %{}}},
       to: :absent},
      {{:relationship, "default", {"public", "posts"}, :object, "author"},
       from: %{
         "using" => %{
           "manual_configuration" => %{
             "remote_table" => %{"schema" => "public", "name" => "users"},
             "column_mapping" => %{"author_id" => "id"}
           }
         }
       },
       to: :absent}
    ])
  end
end
```

Down applies the steps in reverse order with `from` and `to` swapped. The
addresses are `{:source, source}`, `{:table, source, table}`,
`{:permission, source, table, op, role}`,
`{:relationship, source, table, kind, name}`,
`{:function, source, function}` and
`{:function_permission, source, function, role}`.

`baseline/2` is the converter's helper and is not written by hand: it
replays creation steps onto an empty document. Its one option is `create:`
(default `true`); see [Edit](#edit).

## Rollback rules

Down checks that the stored value at each address is the step's `to:`, then
restores `from:` exactly as written and validates again. It refuses, writing
nothing, when a later migration or a console edit changed the same object:
the error is an `Authzura.Migration.Error` of kind `:mismatch`, it names the
object, and the resource version is unchanged. Roll the later migration back
first and the original is restored.

A refusal raises `Authzura.Migration.Error` and the migration's transaction
rolls back. Its message names addresses and diagnostics, never metadata
values. The kinds, and what raises each, are listed in the module's
documentation.

The baseline cannot be rolled back: down raises `Ecto.MigrationError`.

## Reading the current metadata

Migrations record changes, not the result. To keep the current rules where
people can read and review them, dump the stored metadata into your
repository after each metadata migration, and commit both together:

```bash
mix ecto.migrate
mix authzura.metadata.dump --repo MyApp.Repo --dir priv/metadata
```

The task only reads the database. It writes one JSON file per table and
function, each holding the stored entry:

| File                                 | Holds                                         |
| ------------------------------------ | --------------------------------------------- |
| `source.json`                        | the source entry without tables and functions |
| `tables/<schema>.<table>.json`       | one table's entry, with its permissions       |
| `functions/<schema>.<function>.json` | one function's entry, with its permissions    |

Keys are sorted at every depth and lists keep their stored order, so the same
metadata always gives the same bytes, and a diff shows only what changed.

| Flag            | Meaning                                                                      |
| --------------- | ---------------------------------------------------------------------------- |
| `--repo R`      | required: the repo holding `hdb_catalog.hdb_metadata` (no `--metadata-repo`) |
| `--dir DIR`     | required: the directory to write to, created when missing                    |
| `--check`       | compare the directory with the database and write nothing                    |
| `--source NAME` | the source (default: `config :authzura, metadata_source:`, else `"default"`) |

The files cover that one source, and neither mode compares anything else. When
the database stores another source, or another top-level section that is not
empty (actions, say), both modes print `not covered: <name>` for it. Inherited
roles change what a role may read, so a database that stores any is refused.

Writing owns the `tables/` and `functions/` folders inside `--dir`: it deletes
any other `.json` file or symbolic link directly inside them (`.JSON` too), so
a dropped table's file goes away, and any `.authzura-tmp` file an interrupted
run left there or in `--dir` itself (`.source.json.authzura-tmp`), and prints
`deleted: <path>` for each. It deletes nothing else, and leaves other files in
`--dir` alone. To protect files of your own it refuses to write when
`source.json` names another source, when there is no `source.json` and either
folder holds a `.json` file, when `--dir` is empty text, and when `tables`,
`functions` or a file it would write is a symbolic link. `--check` deletes
nothing: it reports those files as `stale`.

It prints names and paths, never metadata values, and ends with
`dumped N files`. A write that fails can leave a partial dump: run it again.
With `--check` it ends with `unchanged`, or prints one `stale: <path>` line for
each file that differs, is missing or is extra, and exits 1.

### Checking the files in a test

Run the check in CI against a migrated database:

```bash
mix authzura.metadata.dump --repo MyApp.Repo --dir priv/metadata --check
```

or assert in your test suite that this call returns `:ok`. It returns
`{:stale, paths}` when the files do not match. The source defaults to
`config :authzura, metadata_source:`; `source_name:` names another:

```elixir
Authzura.Sources.Hasura.Dump.check(MyApp.Repo, "priv/metadata", source_name: "default")
```

### What it refuses to dump

Everything is checked before the first file is written or deleted. The task
refuses, naming the place and never the value (a database whose source has
event triggers, for example, cannot be dumped):

- a source that may hold a credential inline, in its main connection, a read
  replica or a connection set member: a `database_url` that is a string, a
  `password` in `connection_parameters`, a `from_env` that is no environment
  variable name, a setting that holds a URL or a `password=` pair, or a
  setting Authzura does not know. Give the URL as
  `from_env` or `dynamic_from_file`; `connection_parameters` without a
  password is accepted
- a permission's `validate_input` with a header that holds a literal `value`,
  or a `url` with userinfo or a query string (see
  [A secret in a validation webhook](#a-secret-in-a-validation-webhook))
- a table or function entry, or a permission in it, with a key Authzura does not
  know. Hasura ignores such a key, so a misspelt `check` or `backend_only`
  would make a rule read tighter than it is
- inherited roles, and a section of the source Authzura does not write, such
  as event triggers, whose headers may hold a secret
- a schema, table or function name that holds anything but ASCII letters,
  digits and `_`, and two names that differ only by letter case, which some
  file systems store as one file
- a source the database does not store, a source whose `tables` is missing or
  null, and a database that stores no metadata
- a row that does not read back as stored (see
  [When a step refuses](#when-a-step-refuses))

Read the first dump before you commit it. These are not recognised as secrets
and are written as stored:

- a literal in a permission filter, a check or a column preset
- the free text of any `comment`
- a token in the path of a `validate_input` URL
- the text of a `connection_template`
- a credential in the `username`, `host` or `database` of
  `connection_parameters`, or in `dynamic_from_file`, unless it looks like a
  URL or a `password=` pair
- a password given as a `from_env` name, when it holds only letters, digits
  and `_`

## Dependents

A step never cascades. Dropping an object that has dependents (a table with
permissions or relationships, a function with permissions) refuses with
`:has_dependents`, and creating an object under a missing parent refuses with
`:missing_parent`. List every dependent object in the migration yourself, or
generate the list with `--drop`.

## Limits

- The migration must run in a transaction. `@disable_ddl_transaction true`
  makes it refuse before it touches the row.
- The write waits for the metadata row's lock for at most the migration's
  `lock_timeout`, as the migration or the session set it. When neither sets
  one, the write applies a 5 second `lock_timeout` to itself, so a migration
  never waits forever behind another writer (the baseline's lock on the
  table waits the same way), and puts back the value it
  found, so the migration's later commands are unaffected. A lock not
  granted in time raises `Authzura.Migration.Error` of kind `:catalog`, and
  the migration rolls back.
- The metadata repo and the data repo are the migration's repo. A setup that
  keeps `hdb_catalog` in another database cannot use migrations.
- Steps address one source, `config :authzura, metadata_source:`, and no
  other source may hold tables or functions.
- Validation reads your database, so a schema built by another migration
  tool must be migrated by that tool before the metadata migration runs.
- Only the baseline creates a source, and nothing drops one.

