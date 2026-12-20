defmodule Mix.Tasks.Authzura.Native.ConvertTest do
  use Authzura.CommittedCase

  import Igniter.Test

  alias Authzura.{Compare, HasuraFixture, MigrationHelpers, MixTaskHelpers}
  alias Authzura.Native.Migration.Runner
  alias Authzura.Parity.Fixture
  alias Mix.Tasks.Authzura.Native.Convert

  @repo "Authzura.Test.Repo"
  @articles {"public", "articles"}
  @users {"public", "users"}
  @name "convert_hasura_permissions_to_native"
  @module "Authzura.Test.Repo.Migrations.ConvertHasuraPermissionsToNative"

  defmodule Install do
    use Ecto.Migration
    alias Authzura.Native.Schema

    def up, do: Schema.up(prefix: "other-policy", version: 1)
    def down, do: Schema.down(prefix: "other-policy", version: 0, force: true)
  end

  defp put!(permission \\ %{}, opts \\ []) do
    grant = Map.merge(%{columns: ["id", "title"], filter: %{"author_id" => 7}}, permission)

    HasuraFixture.put_metadata!(
      Repo,
      HasuraFixture.metadata(
        [
          %{
            table: @articles,
            object_relationships: [HasuraFixture.fk_relationship("author", "author_id")],
            select_permissions: [%{role: "reader", permission: grant}]
          },
          %{table: @users, configuration: %{custom_name: "People"}}
        ],
        opts
      )
    )
  end

  # How the run ended, its Igniter (nil when it exited) and what it printed.
  defp run_task(flags, project \\ test_project()) do
    {{status, igniter}, output, errors} =
      MixTaskHelpers.capture_split(fn -> compose(project, ["--repo", @repo | flags]) end)

    {status, igniter, output, errors}
  end

  defp compose(project, argv) do
    {:ok, Igniter.compose_task(project, Convert, argv)}
  catch
    :exit, reason -> {reason, nil}
  end

  defp converted(flags) do
    assert {:ok, igniter, output, ""} = run_task(flags)
    assert igniter.issues == []
    assert [{path, source}] = MigrationHelpers.created_migrations(igniter)
    assert path =~ ~r"^priv/repo/migrations/[0-9]{14}_#{@name}[.]exs$"
    {igniter, source, output}
  end

  defp refuses(flags, project \\ test_project()) do
    assert {{:shutdown, 1}, nil, output, errors} = run_task(flags, project)
    assert output == ""
    errors
  end

  defp last_line(source) do
    source
    |> String.split("\n", trim: true)
    |> Enum.map(&String.trim/1)
    |> Enum.reject(&(&1 == "end"))
    |> List.last()
  end

  test "writes one transition and the check, and prints what it ignored and the counts" do
    put!(%{computed_fields: ["total"]})
    {_igniter, source, output} = converted(["--accept-warning", "computed_fields"])

    assert source =~ "defmodule #{@module} do"
    assert source =~ "use Authzura.Native.Migration"
    assert [_before, _after] = String.split(source, "transition([")

    assert last_line(source) ==
             ~s|check_hasura_equivalence(source_name: "default", accept_warnings: [:computed_fields])|

    assert source =~ ~r/# Delete the line below once every database .*\n    check_hasura/

    assert source == (source |> Code.format_string!() |> IO.iodata_to_binary()) <> "\n"

    assert output == """
           ignored: computed_fields public.articles reader
           ignored: graphql_names public.users
           1 roles, 2 tables, 0 functions, 1 relationships, 1 permissions, 0 function grants
           """
  end

  test "the migration runs up, compares clean and runs down" do
    put!(%{computed_fields: ["total"]})
    {igniter, _source, _output} = converted(["--accept-warning", "computed_fields"])
    migration = MigrationHelpers.compile_created!(igniter, Repo)

    assert :ok = MigrationHelpers.up(Repo, migration)
    accept = [accept_warnings: [:computed_fields]]
    assert {:ok, %{differences: [], counts: %{permissions: 1}}} = Compare.run(Repo, accept)
    assert :ok = MigrationHelpers.down(Repo, migration)
    assert Repo.query!("SELECT count(*) FROM authzura.roles").rows == [[0]]
  end

  test "the file for a document that uses every permission field runs up and down" do
    document = Fixture.metadata() |> Fixture.with_full_role() |> Fixture.with_function_grant()
    HasuraFixture.put_metadata!(Repo, document)
    {igniter, _source, _output} = converted([])
    migration = MigrationHelpers.compile_created!(igniter, Repo)

    assert :ok = MigrationHelpers.up(Repo, migration)

    assert %{"row_limit" => 7, "allow_aggregations" => true, "root_fields" => [_, _]} =
             Runner.fetch(Repo, {:permission, "full", @articles, :select})

    assert %{"backend_only" => true, "presets" => %{"set" => %{"author_id" => _}}} =
             Runner.fetch(Repo, {:permission, "full", @articles, :insert})

    assert :ok = MigrationHelpers.down(Repo, migration)
    assert Repo.query!("SELECT count(*) FROM authzura.roles").rows == [[0]]
  end

  test "the migration refuses a database whose rules are not the ones converted" do
    put!()
    {igniter, source, _output} = converted([])
    assert last_line(source) == ~s|check_hasura_equivalence(source_name: "default")|
    migration = MigrationHelpers.compile_created!(igniter, Repo)

    put!(%{limit: 3})

    assert_raise Authzura.Migration.Error, ~r/not_equivalent/, fn ->
      MigrationHelpers.up(Repo, migration)
    end

    assert Repo.query!("SELECT count(*) FROM authzura.roles").rows == [[0]]
  end

  test "a filter value survives the generated file, up and down" do
    value = "quote \" backslash \\ open \#{ newline \n emoji \u{1F600}"
    put!(%{filter: %{"title" => %{"_eq" => value}}})
    {igniter, _source, _output} = converted([])
    migration = MigrationHelpers.compile_created!(igniter, Repo)
    permission = {:permission, "reader", @articles, :select}

    assert :ok = MigrationHelpers.up(Repo, migration)

    assert Runner.fetch(Repo, permission)["filter"] ==
             %{"v" => 1, "where" => %{"title" => %{"eq" => value}}}

    assert :ok = MigrationHelpers.down(Repo, migration)
    assert Runner.fetch(Repo, permission) == :absent
  end

  test "--accept-warning takes a kind, reaches the check and migrates" do
    HasuraFixture.put_metadata!(
      Repo,
      HasuraFixture.metadata([
        %{
          table: @articles,
          object_relationships: [
            HasuraFixture.object_relationship("titled", @users, %{"title" => "email"})
          ]
        },
        %{table: @users}
      ])
    )

    assert refuses([]) ==
             "refused: warning public.articles titled: hasura, :incompatible_key_kinds\n"

    {igniter, source, _output} =
      converted([
        "--accept-warning",
        "computed_fields",
        "--accept-warning",
        ":incompatible_key_kinds"
      ])

    assert source =~
             ~r/accept_warnings: \[:computed_fields, :incompatible_key_kinds\]/

    migration = MigrationHelpers.compile_created!(igniter, Repo)
    assert :ok = MigrationHelpers.up(Repo, migration)
    assert :ok = MigrationHelpers.down(Repo, migration)
  end

  test "what was not read is printed before the counts" do
    put!(%{}, sources: [%{name: "other", kind: "postgres", tables: []}])
    {_igniter, _source, output} = converted(["--source", "default"])
    assert output =~ ~r/^not read: sources.other\n1 roles, /m
  end

  test "--prefix and --source reach both calls" do
    put!(%{}, source: "main")
    :ok = MigrationHelpers.up(Repo, {1, Install})
    on_exit(fn -> MigrationHelpers.down(Repo, {1, Install}) end)

    {igniter, source, _output} = converted(["--prefix", "other-policy", "--source", "main"])
    assert source =~ ~r/\],\s+prefix: "other-policy"\s+\)/

    assert last_line(source) ==
             ~s|check_hasura_equivalence(prefix: "other-policy", source_name: "main")|

    migration = MigrationHelpers.compile_created!(igniter, Repo)
    assert :ok = MigrationHelpers.up(Repo, migration)

    assert {:ok, %{differences: []}} =
             Compare.run(Repo, prefix: "other-policy", source_name: "main")

    assert :ok = MigrationHelpers.down(Repo, migration)
  end

  describe "a refusal exits 1 and writes nothing" do
    test "naming the reason, role, table and operation of every rule, without a value" do
      put!(%{filter: %{"gone" => "marker_value"}}, inherited_roles: [%{role_name: "both"}])

      assert refuses([]) == """
             refused: inherited_roles both
             refused: denied public.articles select reader filter: hasura, :unknown_field
             """
    end

    test "for a warning that was not accepted" do
      put!(%{computed_fields: ["total"]})

      assert refuses([]) ==
               "refused: warning public.articles select reader: hasura, :computed_fields\n"
    end

    test "for several sources without --source, naming them" do
      put!(%{}, sources: [%{name: "other", kind: "postgres", tables: []}])

      assert refuses([]) ==
               "refused: the metadata holds the sources default, other; name one with --source\n"
    end

    test "with the next step for a refusal the Hasura metadata has to resolve" do
      put!()
      {document, 1} = HasuraFixture.stored!(Repo)
      renamed = document |> Jason.encode!() |> String.replace(~s("reader"), ~s("Reader"))
      HasuraFixture.put_metadata!(Repo, Jason.decode!(renamed))
      assert ["refused: role_name Reader", next] = String.split(refuses([]), "\n", trim: true)
      assert next =~ "rename the role"
    end

    test "when the migration already exists" do
      put!()
      file = "priv/repo/migrations/20200101000000_#{@name}.exs"
      project = test_project(files: %{file => "defmodule #{@module} do\nend\n"})
      assert refuses([], project) == "refused: a #{@name} migration already exists\n"
    end

    test "when the rules cannot be read" do
      assert refuses([]) == "failed: the rules were not read: :no_metadata\n"
    end

    test "with the message of a refused catalog row, and no connection hint" do
      put!()
      Repo.query!("UPDATE hdb_catalog.hdb_metadata SET id = 2")

      assert refuses([]) ==
               "failed: the rules were not read: hdb_metadata holds a row with id 2, expected id 1\n"
    end

    test "with the hint when the catalog cannot be reached" do
      HasuraFixture.drop_catalog!(Repo)
      on_exit(fn -> HasuraFixture.reset_catalog!(Repo) end)
      assert refuses([]) =~ ~r/:undefined_table\. Check the repo's connection/
    end
  end

  describe "arguments" do
    test "--repo is required and an unknown option is rejected" do
      assert_raise Mix.Error, ~r/--repo is required/, fn ->
        Igniter.compose_task(test_project(), Convert, [])
      end

      assert_raise Mix.Error, ~r/invalid arguments/, fn -> run_task(["--drop"]) end
    end

    test "a kind that names nothing is rejected" do
      assert_raise Mix.Error, ~r/invalid arguments/, fn ->
        run_task(["--accept-unsupported", "computed_fields"])
      end

      assert_raise Mix.Error, ~r/unknown --accept-warning kind/, fn ->
        run_task(["--accept-warning", "no_such_kind_#{System.unique_integer([:positive])}"])
      end
    end
  end
end
