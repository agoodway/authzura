defmodule Authzura.MigrationValues do
  @moduledoc false
  # The stored document every migration test starts from, and values at its
  # addresses.

  alias Authzura.HasuraFixture
  alias Authzura.Sources.Hasura.{Normalize, Transition}

  @articles {"public", "articles"}
  @users {"public", "users"}

  @doc "The stored document every migration test starts from."
  @spec stored() :: map()
  def stored do
    {:ok, document} = Normalize.document(raw(), nil)
    document
  end

  @doc "`stored/0` with a key no parser reads in the `user` select permission of articles."
  @spec stored_with_unknown_key() :: map()
  def stored_with_unknown_key do
    address = {:permission, "default", @articles, :select, "user"}
    value = put_in(at(address), ["permission", "chekc"], %{})

    {:ok, document} =
      Transition.apply_steps(stored(), [{address, from: at(address), to: value}], :up)

    document
  end

  defp raw do
    HasuraFixture.metadata(
      [
        %{
          table: @articles,
          object_relationships: [
            HasuraFixture.object_relationship("author", @users, %{"author_id" => "id"})
          ],
          select_permissions: HasuraFixture.select_permissions("user", ["id", "title"])
        },
        %{table: {"public", "comments"}},
        %{
          table: @users,
          select_permissions:
            HasuraFixture.select_permissions("auditor", []) ++
              HasuraFixture.select_permissions("editor", ["id"])
        }
      ],
      functions: [HasuraFixture.function_grants({"public", "search"}, ["b", "a"])]
    )
  end

  @doc "The stored value at `address`."
  @spec at(tuple()) :: map()
  def at(address) do
    {:ok, value} = Transition.fetch(stored(), address)
    value
  end

  @doc "A select permission value."
  @spec select([String.t()], map()) :: map()
  def select(columns, filter \\ %{}) do
    [entry] = "" |> HasuraFixture.select_permissions(columns, filter) |> HasuraFixture.json()
    Map.delete(entry, "role")
  end

  @doc "The source value with its database URL read from `env`."
  @spec source_with_env(String.t()) :: map()
  def source_with_env(env) do
    put_in(at({:source, "default"}), ["configuration", "connection_info", "database_url"], %{
      "from_env" => env
    })
  end

  @doc "The users table value with a custom select root field."
  @spec rooted_users(map()) :: map()
  def rooted_users(entry),
    do: %{"configuration" => %{"custom_root_fields" => %{"select" => entry}}}

  @doc "A stored row, not in normalized form, whose root field comment is nil."
  @spec rooted_stored() :: map()
  def rooted_stored do
    put_in(
      stored(),
      [
        "sources",
        Access.at(0),
        "tables",
        Access.filter(&(&1["table"]["name"] == "users")),
        "configuration"
      ],
      rooted_users(%{"name" => "people", "comment" => nil})["configuration"]
    )
  end

  @doc "The tables of a document's first source."
  @spec tables(map()) :: [map()]
  def tables(document), do: hd(document["sources"])["tables"]

  @doc "A relationship value from users to articles."
  @spec users_relationship() :: map()
  def users_relationship do
    "posts"
    |> HasuraFixture.array_relationship(@articles, %{"id" => "author_id"})
    |> HasuraFixture.json()
    |> Map.delete("name")
  end
end
