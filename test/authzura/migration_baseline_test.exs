defmodule Authzura.MigrationBaselineTest.Migrations do
  @moduledoc false

  alias Authzura.MigrationValues, as: V
  alias Authzura.Sources.Hasura.Transition.Baseline

  defmodule Create do
    use Ecto.Migration
    use Authzura.Migration

    def change, do: baseline(Baseline.steps(V.stored()))
  end

  defmodule SecondSource do
    use Ecto.Migration
    use Authzura.Migration

    def change do
      baseline(
        Baseline.steps(V.stored()) ++
          [{{:source, "other"}, from: :absent, to: V.at({:source, "default"})}]
      )
    end
  end

  defmodule NoTransaction do
    use Ecto.Migration
    use Authzura.Migration

    @disable_ddl_transaction true

    def change, do: baseline(Baseline.steps(V.stored()))
  end
end

defmodule Authzura.MigrationBaselineTest do
  use Authzura.CommittedCase

  alias Authzura.{HasuraFixture, Migration, MigrationHelpers}
  alias Authzura.MigrationBaselineTest.Migrations, as: M
  alias Authzura.MigrationValues, as: V
  alias Authzura.Sources.Hasura.Transition

  @version 20_261_204_000_001

  setup do
    MigrationHelpers.clean!(Repo, @version, @version + 1)
  end

  defp up(module), do: MigrationHelpers.up(Repo, {@version, module})
  defp down(module), do: MigrationHelpers.down(Repo, {@version, module})

  defp changed(address, columns) do
    {:ok, document} =
      Transition.apply_steps(
        V.stored(),
        [{address, from: V.at(address), to: V.select(columns)}],
        :up
      )

    document
  end

  defp source, do: {:source, "default"}

  defp seeded(sources), do: %{"version" => 3, "sources" => sources}

  defp empty_source(name, value), do: Map.merge(value, %{"name" => name, "tables" => []})

  defp comments_table, do: %{"table" => %{"schema" => "public", "name" => "comments"}}

  # The source Hasura v2.51.6 stores when it boots with default settings on
  # an empty database (read from such a database).
  defp hasura_seeded_source, do: seeded_as("default")

  defp seeded_as(name) do
    empty_source(name, %{
      "kind" => "postgres",
      "configuration" => %{
        "connection_info" => %{
          "database_url" => %{"from_env" => "HASURA_GRAPHQL_DATABASE_URL"},
          "isolation_level" => "read-committed",
          "pool_settings" => %{
            "connection_lifetime" => 600,
            "idle_timeout" => 180,
            "max_connections" => 50,
            "retries" => 1
          },
          "use_prepared_statements" => true
        }
      }
    })
  end

  describe "up" do
    test "writes nothing and says so when the stored row equals the result" do
      HasuraFixture.reset_catalog!(Repo)
      HasuraFixture.put_metadata!(Repo, V.stored(), 7)

      output = MigrationHelpers.capture_info_log(fn -> assert :ok = up(M.Create) end)

      assert output =~ "metadata already matches the baseline"
      assert {V.stored(), 7} == HasuraFixture.stored!(Repo)
    end

    test "writes when there is no metadata row" do
      HasuraFixture.reset_catalog!(Repo)

      assert MigrationHelpers.capture_info_log(fn -> assert :ok = up(M.Create) end) == ""
      assert {V.stored(), 1} == HasuraFixture.stored!(Repo)
    end

    test "bootstraps hdb_catalog and writes when it does not exist" do
      HasuraFixture.drop_catalog!(Repo)

      assert :ok = up(M.Create)
      assert {V.stored(), 1} == HasuraFixture.stored!(Repo)
    end

    test "refuses any other stored document, naming the first differing address" do
      address = {:permission, "default", {"public", "articles"}, :select, "user"}
      HasuraFixture.reset_catalog!(Repo)
      HasuraFixture.put_metadata!(Repo, changed(address, ["id", "secret_column"]), 3)

      error = assert_raise Migration.Error, fn -> up(M.Create) end

      assert error.kind == :mismatch

      assert error.message =~
               "source default, table public.articles, select permission for role user"

      refute error.message =~ "secret_column"
      assert {changed(address, ["id", "secret_column"]), 3} == HasuraFixture.stored!(Repo)
    end

    test "names a stored object the baseline does not hold" do
      {:ok, stored} =
        Transition.apply_steps(
          V.stored(),
          [{{:table, "default", {"public", "extra"}}, from: :absent, to: %{}}],
          :up
        )

      HasuraFixture.reset_catalog!(Repo)
      HasuraFixture.put_metadata!(Repo, stored, 3)

      error = assert_raise Migration.Error, fn -> up(M.Create) end
      assert error.message =~ "source default, table public.extra"
    end

    test "names a top-level section the baseline cannot hold" do
      HasuraFixture.reset_catalog!(Repo)

      HasuraFixture.put_metadata!(
        Repo,
        Map.put(V.stored(), "inherited_roles", [%{"role_name" => "x", "role_set" => ["user"]}]),
        3
      )

      error = assert_raise Migration.Error, fn -> up(M.Create) end
      assert error.message =~ "inherited_roles"
      refute error.message =~ "role_set"
    end

    test "writes over the row Hasura seeds on an empty database" do
      HasuraFixture.reset_catalog!(Repo)
      HasuraFixture.put_metadata!(Repo, seeded([hasura_seeded_source()]), 1)

      assert :ok = up(M.Create)
      assert {V.stored(), 2} == HasuraFixture.stored!(Repo)
    end

    test "writes over an empty row whose source equals the baseline's" do
      HasuraFixture.reset_catalog!(Repo)
      HasuraFixture.put_metadata!(Repo, seeded([empty_source("default", V.at(source()))]), 1)

      assert :ok = up(M.Create)
      assert {V.stored(), 2} == HasuraFixture.stored!(Repo)
    end

    test "refuses an empty row whose source configuration differs" do
      stored = seeded([empty_source("default", V.source_with_env("OTHER_URL"))])
      HasuraFixture.reset_catalog!(Repo)
      HasuraFixture.put_metadata!(Repo, stored, 1)

      error = assert_raise Migration.Error, fn -> up(M.Create) end
      assert error.kind == :mismatch
      assert error.message =~ "differs from the baseline at source default;"
      refute error.message =~ "OTHER_URL"
      assert {stored, 1} == HasuraFixture.stored!(Repo)
    end

    test "refuses Hasura's seeded source under another name" do
      stored = seeded([empty_source("default", V.at(source())), seeded_as("other")])
      HasuraFixture.reset_catalog!(Repo)
      HasuraFixture.put_metadata!(Repo, stored, 1)

      error = assert_raise Migration.Error, fn -> up(M.Create) end
      assert error.kind == :mismatch
      assert {stored, 1} == HasuraFixture.stored!(Repo)
    end

    test "refuses a row whose source holds a table" do
      source = Map.put(empty_source("default", V.at(source())), "tables", [comments_table()])
      HasuraFixture.reset_catalog!(Repo)
      HasuraFixture.put_metadata!(Repo, seeded([source]), 1)

      error = assert_raise Migration.Error, fn -> up(M.Create) end
      assert error.kind == :mismatch
      assert {seeded([source]), 1} == HasuraFixture.stored!(Repo)
    end

    test "refuses the seeded row with a source key normalizing would drop" do
      stored = seeded([Map.put(hasura_seeded_source(), "unknown_key", 1)])
      HasuraFixture.reset_catalog!(Repo)
      HasuraFixture.put_metadata!(Repo, stored, 1)

      error = assert_raise Migration.Error, fn -> up(M.Create) end
      assert error.kind == :mismatch
      assert {stored, 1} == HasuraFixture.stored!(Repo)
    end

    test "refuses the seeded row with a top-level key normalizing would drop" do
      stored = Map.put(seeded([hasura_seeded_source()]), "zzz", 1)
      HasuraFixture.reset_catalog!(Repo)
      HasuraFixture.put_metadata!(Repo, stored, 1)

      error = assert_raise Migration.Error, fn -> up(M.Create) end
      assert error.kind == :mismatch
      assert {stored, 1} == HasuraFixture.stored!(Repo)
    end

    test "refuses an empty row that holds another section" do
      stored =
        Map.put(seeded([hasura_seeded_source()]), "inherited_roles", [
          %{"role_name" => "x", "role_set" => ["user"]}
        ])

      HasuraFixture.reset_catalog!(Repo)
      HasuraFixture.put_metadata!(Repo, stored, 1)

      error = assert_raise Migration.Error, fn -> up(M.Create) end
      assert error.kind == :mismatch
    end

    test "creates an empty second source on a fresh database" do
      HasuraFixture.drop_catalog!(Repo)

      assert :ok = up(M.SecondSource)
      {document, 1} = HasuraFixture.stored!(Repo)
      assert Enum.map(document["sources"], & &1["name"]) == ["default", "other"]
    end

    test "refuses outside a transaction" do
      HasuraFixture.drop_catalog!(Repo)

      error = assert_raise Migration.Error, fn -> up(M.NoTransaction) end
      assert error.kind == :no_transaction
    end
  end

  describe "down" do
    test "raises Ecto.MigrationError and leaves the row" do
      HasuraFixture.reset_catalog!(Repo)
      HasuraFixture.put_metadata!(Repo, V.stored(), 7)
      MigrationHelpers.capture_info_log(fn -> assert :ok = up(M.Create) end)

      error = assert_raise Ecto.MigrationError, fn -> down(M.Create) end
      assert error.message == "the Authzura metadata baseline cannot be rolled back"
      assert {V.stored(), 7} == HasuraFixture.stored!(Repo)
    end
  end
end
