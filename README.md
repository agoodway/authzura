# Authzura

[![Hex.pm](https://img.shields.io/hexpm/v/authzura.svg)](https://hex.pm/packages/authzura)
[![Hex Docs](https://img.shields.io/badge/hex-docs-blue.svg)](https://hexdocs.pm/authzura)
[![License](https://img.shields.io/hexpm/l/authzura.svg)](https://github.com/agoodway/authzura/blob/main/LICENSE)

> Database-first role-based access control for Ecto and PostgreSQL.

Authzura stores roles and permissions in PostgreSQL and enforces them on Ecto
queries. Each role defines the rows and columns it can read or write, per table
and operation. Access is denied by default, and any rule that cannot be enforced
is refused rather than ignored.

- **Row and column permissions** for reads, inserts, updates and deletes.
- **Permissions as migrations**: reviewed, versioned and reversible.
- **Tenant roles**: tenants can define their own roles, which can only narrow
  the system roles.
- **Role assignments** per user and tenant, with expiry and an audit trail.
- **Safe request input**: filters and sorting from a request cannot reach hidden
  rows or columns.
- **Hasura adapter**: enforces existing Hasura v2 permissions.

## Installation

Authzura needs Elixir 1.19 or later and PostgreSQL 18.

```elixir
def deps do
  [
    {:authzura, "~> 0.2"}
  ]
end
```

Install its tables with a migration:

```elixir
defmodule MyApp.Repo.Migrations.InstallAuthzura do
  use Ecto.Migration

  def up, do: Authzura.Native.Schema.up(version: 1)
  def down, do: Authzura.Native.Schema.down(version: 0)
end
```

## Quick start

### 1. Define a role

The `reader` role may read three columns of the articles in its own
organization:

```elixir
defmodule MyApp.Repo.Migrations.AddReaderRole do
  use Ecto.Migration
  use Authzura.Native.Migration

  def change do
    transition([
      {{:role, "reader"},
       from: :absent, to: %{"id" => "cb0454f0-b938-49e5-ac69-70227d3a313f"}},
      {{:tracked_table, "public.articles"}, from: :absent, to: %{}},
      {{:permission, "reader", "public.articles", :select},
       from: :absent,
       to: %{
         "columns" => ["id", "title", "status"],
         "filter" => %{
           "v" => 1,
           "where" => %{"org_id" => %{"eq" => %{"session" => "org-id"}}}
         }
       }}
    ])
  end
end
```

### 2. Start Authzura after your repo

```elixir
children = [
  MyApp.Repo,
  {Authzura, name: MyApp.Authz, repo: MyApp.Repo}
]
```

### 3. Give a user the role

```elixir
{:ok, _} =
  Authzura.Assignments.grant(MyApp.Authz,
    tenant: "org-1",
    subject: {"user", "42"},
    role: "cb0454f0-b938-49e5-ac69-70227d3a313f",
    actor: "admin-7"
  )
```

### 4. Read as that user

Build a session for each request, from values your code has already verified:

```elixir
{:ok, session} =
  Authzura.Assignments.session(MyApp.Authz,
    tenant: "org-1",
    subject: {"user", "42"},
    vars: %{"x-authzura-org-id" => "1"}
  )

{:ok, articles} = Authzura.all(MyApp.Article, session, instance: MyApp.Authz)
```

Pass filters and sorting from a request through `all_input/4`:

```elixir
request = %{"columns" => ["id", "title"], "filter" => %{"status" => %{"eq" => "draft"}}}

{:ok, drafts} =
  Authzura.all_input(MyApp.Article, session, request, instance: MyApp.Authz)
```

To run the query yourself, use `Authzura.scope/3` as the last step before your
`Repo` call. `Authzura.write_scope/4` does the same job for writes.

## Hasura compatibility

The Hasura adapter enforces existing Hasura v2 permissions, with or without a
running Hasura server. See
[Hasura compatibility](docs/guides/hasura.md).

Version 0.2 adds a path from Hasura permissions to native ones.
`mix authzura.native.convert` writes the stored Hasura rules as one native
migration, and that migration is rolled back if the two rule sets differ. See
[moving from the Hasura source](docs/guides/native.md#moving-from-the-hasura-source).

## Documentation

- [Native permissions](docs/guides/native.md): roles, filters, tenant roles, assignments and audit, and
  [moving from the Hasura source](docs/guides/native.md#moving-from-the-hasura-source)
- [Querying](docs/guides/querying.md): sessions and JWT, reads, request input, preloads and errors
- [Configuration](docs/guides/configuration.md): options, freshness, reloading and telemetry
- [Security](docs/guides/security.md): what is denied, database privileges and side channels
- [Hasura compatibility](docs/guides/hasura.md): use or take over Hasura permissions, with
  [evidence](docs/guides/compatibility.md)
- [API reference](https://hexdocs.pm/authzura)

For PostgREST-style APIs, see [PgRest](https://github.com/agoodway/pgrest),
from the same author.

## AI agents

The `authzura` skill in the
[GoodSkills](https://github.com/agoodway/GoodSkills/tree/main/skills/authzura)
repository teaches an AI agent how to set up Authzura, change permissions with
migrations, move off Hasura and manage native roles and assignments. Install it
in the current project, or globally with `-g`:

```bash
npx skills add agoodway/GoodSkills --skill authzura
npx skills add agoodway/GoodSkills --skill authzura -g
```

`usage-rules.md` ships in the Hex package. It holds the rules that always apply
and points agents to the skill.

## Development

```bash
docker compose up -d postgres
mix test
mix quality
```

The test database is built from `priv/test_migrations` by `mix test`.
Every Elixir example in this README and
the guides is run by `test/readme_examples_test.exs`.

SQL for the stored permission tables lives only in their data modules
(`sources/hasura/catalog`, `native/policy`, `native/user_roles`, `native/audit`
and `native/schema`). `test/authzura/data_layer_test.exs` fails when it appears
anywhere else.

When public behavior changes, update the guide, `usage-rules.md`,
`CHANGELOG.md` and the `authzura` skill in GoodSkills.

The PgRest examples run by default using the pinned GitHub test dependency;
see [Using with PgRest](docs/guides/querying.md#using-with-pgrest).

The opt-in `mix authzura.check` host-project test: `mix test --only host_app`.

The opt-in Hasura parity suite: [Running parity tests](docs/guides/security.md#running-parity-tests).

Before tagging a release:

1. `mix quality` and `mix test` pass, and `mix docs` has no warnings.
2. Run `mix authzura.check` against at least one large real-world Hasura v2
   metadata set (hundreds of tables).
3. Record the result in the release notes as counts only (tables, select
   permissions, denials, warnings), never any metadata.
4. Never commit third-party metadata to this repository.

## License

MIT. See [LICENSE](https://github.com/agoodway/authzura/blob/main/LICENSE).
