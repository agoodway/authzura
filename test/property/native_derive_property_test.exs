defmodule Authzura.NativeDerivePropertyTest do
  use Authzura.CommittedCase
  use ExUnitProperties

  alias Authzura.{Gen, HasuraFixture, NativeFixture}
  alias Authzura.Sources.Native
  alias Authzura.Test.{PermissionOracle, Seed}

  @ref {"public", "articles"}
  @oracle Module.concat(__MODULE__, Oracle)
  @moduletag :property

  setup do
    Seed.insert!(Repo)
    metadata = HasuraFixture.metadata([%{table: @ref}])
    HasuraFixture.start_instance!(@oracle, Repo, metadata, admin_role: "oracle")
    select = %{operation: :select, table: @ref, columns: ["id"]}
    base = NativeFixture.system_role(Repo, "reader", [select])
    tenant = NativeFixture.tenant_role(Repo, "a", "subset", base, [select])

    start_supervised!(
      {Authzura, name: __MODULE__, repo: Repo, source: {Native, []}, poll_interval: nil}
    )

    %{base: base, tenant: tenant}
  end

  @tag timeout: 180_000
  property "tenant rows equal the oracle intersection and columns stay within the base", ids do
    check all pair <- Gen.native_pair(), max_runs: 200 do
      apply_pair(pair)
      vars = %{"x-hasura-floor" => to_string(pair.floor)}
      base = NativeFixture.stamped_session(__MODULE__, :system, ids.base, "reader", vars)
      tenant = NativeFixture.stamped_session(__MODULE__, "a", ids.tenant, "reader", vars)
      assert {:ok, visible} = Authzura.all("articles", base, instance: __MODULE__)
      assert {:ok, narrowed} = Authzura.all("articles", tenant, instance: __MODULE__)
      oracle = %{instance: @oracle, auth: {:admin_impersonate, "oracle", %{}}, vars: %{}}

      filter = %{
        "id" => %{"_gte" => pair.floor, "_lte" => pair.ceiling},
        "is_published" => %{"_eq" => pair.published}
      }

      base_filter = update_in(filter["id"], &Map.delete(&1, "_lte"))
      assert {:ok, expected_base} = PermissionOracle.rows(oracle, @ref, base_filter)
      assert Enum.sort(visible) == Enum.sort(Enum.map(expected_base, &Map.take(&1, pair.base)))
      assert {:ok, expected} = PermissionOracle.rows(oracle, @ref, filter)
      columns = Enum.filter(pair.tenant, &(&1 in pair.base))
      assert Enum.sort(narrowed) == Enum.sort(Enum.map(expected, &Map.take(&1, columns)))

      assert Enum.all?(narrowed, fn row -> Enum.any?(visible, &(Map.take(&1, columns) == row)) end)
    end
  end

  defp apply_pair(pair) do
    {:ok, _} =
      Repo.transaction(fn ->
        Repo.query!("UPDATE articles SET is_published = id = ANY($1)", [pair.published_ids])
        Repo.query!("SET LOCAL authzura.system_write = 'on'")

        change(true, pair.base, %{
          "and" => [
            %{"id" => %{"gte" => %{"session" => "floor"}}},
            %{"is_published" => %{"eq" => pair.published}}
          ]
        })

        change(false, pair.tenant, %{"id" => %{"lte" => pair.ceiling}})
      end)

    :ok = Authzura.reload(__MODULE__)
  end

  defp change(system?, columns, expr) do
    Repo.query!(
      """
      UPDATE authzura.permissions p SET columns=$1, filter=$2
      FROM authzura.roles r WHERE r.id=p.role_id AND r.is_system=$3
      """,
      [columns, %{"v" => 1, "where" => expr}, system?],
      log: false,
      telemetry_event: nil
    )
  end
end
