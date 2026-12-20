defmodule Authzura.Store.GenerationTest do
  use ExUnit.Case, async: true

  alias Authzura.Model.{Permission, Snapshot, Table}
  alias Authzura.Sources.Native
  alias Authzura.Store.Generation

  @search {"public", "search"}

  defp generation(config \\ %{admin_role: nil}) do
    %Generation{
      instance: __MODULE__,
      owner: self(),
      incarnation: make_ref(),
      seq: 1,
      version: nil,
      snapshot: %Snapshot{
        version: nil,
        functions: %{
          @search => MapSet.new(["user", "editor"]),
          {"public", "locked"} => MapSet.new()
        }
      },
      templates: %{},
      config: config,
      freshness: :atomics.new(2, signed: true)
    }
  end

  describe "function_roles/2" do
    test "sorts the granted roles and rejects an untracked function" do
      assert Generation.function_roles(generation(), @search) == {:ok, ["editor", "user"]}
      assert Generation.function_roles(generation(), {"public", "locked"}) == {:ok, []}
      assert Generation.function_roles(generation(), {"public", "nope"}) == :error
    end

    test "gives the names of roles the source keys by id, sorted by name" do
      generation =
        update_in(generation().snapshot, fn snapshot ->
          roles = %{
            "1" => %{name: "user", system?: true},
            "2" => %{name: "editor", system?: true}
          }

          %{snapshot | roles: roles, functions: %{@search => MapSet.new(["1", "2"])}}
        end)

      assert Generation.function_roles(generation, @search) == {:ok, ["editor", "user"]}
    end
  end

  describe "function_allowed?/3" do
    test "a granted role may execute, others may not" do
      assert Generation.function_allowed?(generation(), "user", @search)
      refute Generation.function_allowed?(generation(), "viewer", @search)
      refute Generation.function_allowed?(generation(), "user", {"public", "locked"})
    end

    test "an untracked function is never executable, even by the admin role" do
      generation = generation(%{admin_role: "root"})
      refute Generation.function_allowed?(generation, "root", {"public", "nope"})
      assert Generation.function_allowed?(generation, "root", {"public", "locked"})
    end

    test "a nil role is refused without an admin role" do
      refute Generation.function_allowed?(generation(), nil, @search)
    end
  end

  describe "admin_role?/2" do
    test "matches only a configured admin role" do
      assert Generation.admin_role?(%{admin_role: "root"}, "root")
      refute Generation.admin_role?(%{admin_role: "root"}, "user")
      refute Generation.admin_role?(%{admin_role: nil}, nil)
    end
  end

  test "native admin requires a resolved system role id for both reads and functions" do
    g = generation(%{admin_role: "root", source: {Native, []}})
    refute Generation.admin_role?(g, "root")

    roles = %{
      "system-id" => %{name: "root", system?: true},
      "tenant-id" => %{name: "root", system?: false}
    }

    g = %{g | snapshot: Map.put(g.snapshot, :roles, roles)}
    assert Generation.admin_role?(g, "system-id")
    assert Generation.function_allowed?(g, "system-id", @search)

    for role <- [nil, "root", "tenant-id", "absent"] do
      refute Generation.admin_role?(g, role)
      refute Generation.function_allowed?(g, role, @search)
    end
  end

  describe "permission/4" do
    test "backend-only selects cannot reach root or preload access" do
      ref = {"public", "articles"}
      table = %Table{schema: "public", name: "articles", columns: %{}}
      grant = %Permission{role: "reader", table: ref, operation: :select, backend_only: true}
      generation = generation()

      g = %{
        generation
        | snapshot: %{generation.snapshot | tables: %{ref => table}},
          templates: %{{"reader", ref} => {grant, {:and, []}}}
      }

      assert {:error, :forbidden} = Generation.permission(g, "reader", ref, :select)
      assert {:error, :forbidden} = Generation.access(g, "reader", ref)
    end

    test "selects and writes use separate indexes and refuse backend-only grants" do
      table = {"public", "articles"}
      select = %Permission{role: "user", table: table, operation: :select}
      update = %{select | operation: :update}
      private = %{update | operation: :delete, backend_only: true}

      generation = %{
        generation()
        | templates: %{{"user", table} => {select, {:and, []}}},
          write_permissions: %{
            {"user", table, :update} => update,
            {"user", table, :delete} => private
          }
      }

      assert {:ok, ^select} = Generation.permission(generation, "user", table, :select)
      assert {:ok, ^update} = Generation.permission(generation, "user", table, :update)
      assert {:error, :forbidden} = Generation.permission(generation, "user", table, :delete)
      assert {:error, :forbidden} = Generation.permission(generation, "user", table, :insert)
    end
  end
end
