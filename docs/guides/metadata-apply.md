# Applying metadata

`mix authzura.metadata.apply` writes a Hasura v2 metadata directory (the
layout `hasura metadata export` writes) into `hdb_catalog.hdb_metadata`,
the way the Hasura engine stores it, without a Hasura server. From a
release, `Authzura.Sources.Hasura.Apply.run/2` does the same. At runtime
Authzura only reads `hdb_catalog`; this is its one writer, and it is opt-in.

To change metadata from Ecto migrations instead, with exact rollback, see
[Metadata migrations](metadata-migrations.md). To take over metadata that Hasura
already stores, such as a production database, follow
[Moving from a metadata directory](metadata-migrations.md#moving-from-a-metadata-directory):
it uses this task with `--dry-run` only. Once a host sets
`config :authzura, metadata: :migrations`, this task and
`Authzura.Sources.Hasura.Apply.run/2` refuse before reading the directory
(`refused: metadata is managed by migrations`), so migration-made metadata is
never overwritten from YAML. `Apply.run/2` reads that setting from its
`:metadata` option, which the task fills from the configuration; a release
passes `metadata: Application.get_env(:authzura, :metadata)`.
`mix authzura.metadata.convert --dir DIR --repo MyApp.Repo` turns this
directory into the baseline migration; it is an Igniter task, so it needs
the optional `igniter` dependency and takes `--yes`.

It needs the optional `yaml_elixir` dependency:

```elixir
def deps do
  [
    {:authzura, "~> 0.2"},
    {:yaml_elixir, "~> 2.12"}
  ]
end
```

## Running it

```bash
mix authzura.metadata.apply --repo MyApp.Repo --dir hasura/metadata --dry-run
mix authzura.metadata.apply --repo MyApp.Repo --dir hasura/metadata
```

| Flag                          | Meaning                                                                                       |
| ----------------------------- | --------------------------------------------------------------------------------------------- |
| `--repo` (required)           | the data repo, the one holding the tables the directory is validated against                  |
| `--dir` (required)            | the Hasura metadata directory                                                                 |
| `--metadata-repo`             | the repo holding `hdb_catalog` (default: `--repo`)                                            |
| `--source`                    | the Hasura source to validate (default: `config :authzura, metadata_source:`, else `default`) |
| `--dry-run`                   | print what would change and write nothing                                                     |
| `--strict`                    | refuse when validation reports warnings                                                       |
| `--skip-actions`              | ignore the directory's actions and keep the stored `actions` and `custom_types`               |
| `--allow-denied`              | write even when validation reports denies                                                     |
| `--allow-unvalidated-sources` | write even when sources other than `--source` hold tables or functions                        |

`Apply.run/2` takes the same settings as options. Its `:repo` is the repo
holding `hdb_catalog` and `:data_repo` the one holding the tables, as for
`Authzura.Sources.Hasura.load/1`, so `--metadata-repo` maps to `:repo` and
`--repo` to `:data_repo`. Both may be the same repo.

The task validates the directory against your database as
`mix authzura.check` does. On a database without `hdb_catalog`, or whose
`hdb_catalog` schema holds none of the catalog's objects, it creates the
catalog a Hasura engine boots on, and leaves any other object in the schema
as it is. A running Hasura engine reloads
through its schema notification, and a running Authzura instance picks the
change up at its next poll, or at once with `Authzura.reload/1`.

## Refusals

It refuses, writing nothing:

- when the directory, or the stored metadata, holds a section Authzura does
  not write (the refusal names the section and whether it is in the
  directory or the stored row)
- on a denied permission, unless `--allow-denied`
- on a warning, with `--strict`
- when sources other than `--source` hold tables or functions, unless
  `--allow-unvalidated-sources`. Validation covers one source, while the
  write replaces every source, so the others would be stored unchecked. When
  allowed, each is printed as `unvalidated source <name>`.
- when `hdb_catalog` has no `hdb_metadata` table but holds another of the
  catalog's tables (a partial catalog), or an object of yours under a name the
  catalog needs: one of its tables or indexes, or a `gen_hasura_uuid` function
  with any arguments. Your function is never replaced. This also refuses a
  database Hasura uses as a source but not for its metadata: Hasura keeps its
  own `gen_hasura_uuid` in that database's `hdb_catalog` and uses it there, so
  do not drop or rename it. Write the metadata to another database with
  `--metadata-repo` (a metadata migration has no such option).
- when the stored row does not read back as stored: a key repeated in one
  object, a `\u0000` character, or a number with more digits than a float
  holds. The refusal names the place; repair the row by hand (see
  [Repairing a stored row by hand](metadata-migrations.md#repairing-a-stored-row-by-hand)),
  because a write would change it

`--allow-denied` writes rules Authzura refuses to enforce; a Hasura engine
reading the same row still enforces them. The run then reports
`applied resource_version N with M denied` and exits 0.

## Output

Before the outcome, every run prints what changes against the stored row,
naming roles, tables and operations but never metadata values:

```text
changed section sources
changed table public.articles
widened user public.articles select new grant
widened user public.articles select filter removed
widened user public.articles update filter changed
widened user public.articles select columns added
widened user public.articles select aggregations allowed
widened inherited_roles
removed editor public.articles delete
```

`filter removed` means a filter or check went from a condition to none;
`filter changed` is any other filter or check change. Widenings are
reported, never refused, so read them on a dry run before a real run.

The last line states the outcome:

| Line                                         | Exit |
| -------------------------------------------- | ---- |
| `applied resource_version N`                 | 0    |
| `applied resource_version N with M denied`   | 0    |
| `unchanged at resource_version N`            | 0    |
| `dry run: N tables changed`                  | 0    |
| `refused: <reason>`                          | 1    |
| `refused: M denied`, `refused: W warnings`   | 1    |
| `failed: <catalog error>`                    | 1    |
| `failed: database error <Postgres code>`     | 1    |
| `failed: database connection error`          | 1    |

A `refused:` or `failed:` line goes to stderr, every other line to stdout.
`Apply.run/2` sends every line to its `:output` function and returns an
`Authzura.Sources.Hasura.Apply.Result`; `Result.exit_code/1` gives the exit
status.

## Dry run

A dry run compares the directory with the stored row. It takes no lock,
creates no catalog and writes nothing, so it needs only `USAGE` on the
`hdb_catalog` schema and `SELECT` on its `hdb_metadata` and `hdb_version`: only
`USAGE` when the schema exists without the catalog, and nothing when there is no
`hdb_catalog` yet.
It prints the same change lines, then `dry run: N tables changed` (or
`unchanged at resource_version N`) with the version a write would store.

It applies the same refusals as a run that writes: a denied rule, and a warning
with `--strict`, end it with `refused:` after the change lines. Since a dry run
writes nothing, add `--allow-denied` to read the changes past a denial.

## Supported Hasura engine versions

The writer creates and accepts catalog version 48, the one Hasura v2.50 and
v2.51 use, and refuses a catalog whose `hdb_version` holds another version
or changes while it writes. Support for a new catalog version ships as a
minor release. A stand-in catalog with `hdb_metadata` but no `hdb_version`
(as some test setups build) is written to, but a real engine cannot boot on
it; starting from a database with no `hdb_catalog`, or with none of the
catalog's objects in it, creates the full catalog.

The write waits at most 5 seconds for another writer's lock on the row, and
refuses with `failed: the metadata row is locked by another writer; run
again` after that.

## Privileges

Run the apply through a dedicated deploy role, never the role your
application serves requests with, and give each source's `database_url` as
`from_env`. The grants are listed in
[Security: Writing metadata](security.md#writing-metadata).

## From a release

A release has no Mix. Ship the directory in `priv/` and call
`Authzura.Sources.Hasura.Apply.run/2` from a release module, the way Ecto
migrations run. It does not start repos, so start both first. Here the
metadata repo is a separate repo connected as the deploy role:

```elixir
defmodule MyApp.Release do
  alias Authzura.Sources.Hasura.Apply
  alias Authzura.Sources.Hasura.Apply.Result

  @app :my_app
  @not_started "failed: could not start the repos; check their connection settings"

  def apply_metadata do
    Application.load(@app)
    dir = Application.app_dir(@app, "priv/metadata")

    result =
      Ecto.Migrator.with_repo(MyApp.MetadataRepo, fn metadata_repo ->
        Ecto.Migrator.with_repo(MyApp.Repo, fn repo ->
          Apply.run(dir,
            repo: metadata_repo,
            data_repo: repo,
            metadata: Application.get_env(:authzura, :metadata),
            output: &IO.puts/1
          )
        end)
      end)

    case result do
      {:ok, {:ok, %Result{} = result, _apps}, _metadata_apps} -> halt_on_failure(result)
      {:ok, {:error, _reason}, _metadata_apps} -> fail(@not_started)
      {:error, _reason} -> fail(@not_started)
    end
  end

  defp halt_on_failure(result) do
    case Result.exit_code(result) do
      0 -> :ok
      code -> System.halt(code)
    end
  end

  defp fail(message) do
    IO.puts(:stderr, message)
    System.halt(1)
  end
end
```

```bash
bin/my_app eval "MyApp.Release.apply_metadata()"
```
