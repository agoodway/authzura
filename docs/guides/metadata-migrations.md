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
metadata directory in your repository as the source of truth.

The switch is one way. Once `config :authzura, metadata: :migrations` is
set, `mix authzura.metadata.apply` and `mix authzura.metadata.convert`
refuse, because migration-made metadata is never overwritten from YAML.
`Authzura.Sources.Hasura.Apply.run/2` does not read the config: it refuses
when you pass `metadata: :migrations`, as the apply task does when the
config is set. There is no task that turns migrations back into a
directory.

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
    {:authzura, "~> 0.1"},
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

First, run the converter against a database that already holds the tables
the directory tracks:

```bash
mix authzura.metadata.convert --dir hasura/metadata --repo MyApp.Repo
```

It writes `<timestamp>_authzura_metadata_baseline.exs`, and refuses when that
migration already exists. It validates the configured source,
`config :authzura, metadata_source:` (default `"default"`), the one source
the migration helpers validate when the baseline runs. It refuses, writing
nothing, when the directory defines actions, custom types or inherited
roles, or any other section the helpers do not write, and when validation
reports a deny.

Second, switch:

```elixir
config :authzura, metadata: :migrations
```

Third, run `mix ecto.migrate`. The baseline migration writes the metadata.
On a database whose stored metadata already equals the baseline (a database
you applied the directory to) it writes nothing and logs
`metadata already matches the baseline`. On a database with no metadata row,
or no `hdb_catalog`, it validates the result and creates the catalog if it is
missing. It treats the row Hasura seeds when it first boots on an empty
database the same way: a row with no tables, functions or other sections,
whose every source is either the baseline's source of the same name or the
`default` source Hasura stores with its default server settings. A source
Hasura seeded with other settings (a different pool size, say) does not
qualify. Against any other stored metadata it refuses, naming the first
differing address and never a value.

Last, delete the YAML directory. Do not edit metadata in the Hasura console
from now on: the next migration compares each `from:` with what is stored, so
a console edit makes it refuse (see Rollback rules).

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

`baseline/1` is the converter's helper and is not written by hand: it
replays creation steps onto an empty document.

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
  never waits forever behind another writer, and puts back the value it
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

