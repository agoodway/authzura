defmodule Authzura.Parity.MetadataApplySupportTest do
  @moduledoc """
  The metadata-apply parity suite's comparison helper. Pure, so it runs in
  the default suite without Hasura.
  """

  use ExUnit.Case, async: true

  alias Authzura.Parity.MetadataApply

  @url %{"database_url" => %{"from_env" => "HASURA_GRAPHQL_DATABASE_URL"}}

  defp source(configuration),
    do: %{"name" => "default", "configuration" => configuration}

  describe "sort_hash_sets/1" do
    test "sorts role_set and connection_set members" do
      metadata = %{
        "inherited_roles" => [%{"role_name" => "staff", "role_set" => ["user", "editor"]}],
        "sources" => [
          source(%{
            "connection_info" => @url,
            "connection_set" => [
              %{"name" => "b", "connection_info" => @url},
              %{"name" => "a", "connection_info" => @url}
            ]
          })
        ]
      }

      assert %{
               "inherited_roles" => [%{"role_set" => ["editor", "user"]}],
               "sources" => [
                 %{"configuration" => %{"connection_set" => [%{"name" => "a"}, %{"name" => "b"}]}}
               ]
             } = MetadataApply.sort_hash_sets(metadata)
    end

    test "leaves absent keys absent" do
      metadata = %{"version" => 3, "sources" => [source(%{"connection_info" => @url})]}
      assert MetadataApply.sort_hash_sets(metadata) == metadata
    end

    test "an absent key and an empty one do not compare equal" do
      absent = %{"version" => 3, "sources" => [source(%{"connection_info" => @url})]}
      empty = Map.put(absent, "inherited_roles", [])

      refute MetadataApply.sort_hash_sets(absent) == MetadataApply.sort_hash_sets(empty)

      with_set =
        update_in(
          absent,
          ["sources", Access.at(0), "configuration"],
          &Map.put(&1, "connection_set", nil)
        )

      refute MetadataApply.sort_hash_sets(absent) == MetadataApply.sort_hash_sets(with_set)
    end
  end
end
