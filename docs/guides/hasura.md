# Hasura compatibility

The Hasura adapter enforces the permissions of an existing Hasura v2 project. It
reads the metadata from `hdb_catalog` and adds no schema of its own. The Hasura server
can keep running beside it, or be retired.

## Quick start

Add an instance after the repo it reads through, with the Hasura source:

```elixir
children = [
  MyApp.Repo,
  {Authzura,
   name: MyApp.Authz,
   repo: MyApp.Repo,
   source: {Authzura.Sources.Hasura, []}}
]
```

Build a session from values your code already authenticated, then read:

```elixir
alias MyApp.Article

{:ok, session} =
  Authzura.Session.new(
    %{"x-hasura-user-id" => "42", "x-hasura-org-id" => "1"},
    allowed_roles: ["user", "editor"],
    default_role: "user"
  )

{:ok, articles} =
  Authzura.all(Article, session,
    instance: MyApp.Authz,
    columns: [:id, :title],
    preload: [:author, comments: [columns: [:id, :body]]]
  )
```

Filters from a request use Hasura's operators:

```elixir
alias MyApp.Article

request = %{"columns" => ["id", "title"], "filter" => %{"status" => %{"_eq" => "draft"}}}

{:ok, input_rows} = Authzura.all_input(Article, session, request, instance: MyApp.Authz)
```

Run `mix authzura.check` in CI. It lists every permission that is denied or
narrowed because Authzura cannot enforce it.

## Change permissions without Hasura

| Task                            | Does                                                     |
| ------------------------------- | -------------------------------------------------------- |
| `mix authzura.metadata.apply`   | writes a Hasura metadata directory to the database       |
| `mix authzura.metadata.dump`    | writes the stored metadata to JSON files for review      |
| `mix authzura.metadata.convert` | turns the metadata into a baseline Ecto migration        |
| `mix authzura.native.convert`   | turns the rules into a native migration, with a check    |

To leave the Hasura source for native rules, see
[Moving from the Hasura source](native.md#moving-from-the-hasura-source).

- [Applying metadata](metadata-apply.md): flags, output, privileges and releases.
- [Metadata migrations](metadata-migrations.md): change permissions from Ecto
  migrations, and
  [retire a production Hasura server](metadata-migrations.md#moving-from-a-metadata-directory)
  step by step.
- [Compatibility](compatibility.md): how Authzura is compared with Hasura, and
  the reviewed differences.
