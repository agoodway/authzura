defmodule Authzura.MigrationBaselineTest.Migrations do
  @moduledoc false

  alias Authzura.MigrationValues, as: V
  alias Authzura.Sources.Hasura.Transition.Baseline

  defmodule Create do
    use Ecto.Migration
    use Authzura.Migration

    def change, do: baseline(Baseline.steps(V.stored()))
  end

  defmodule Confirm do
    use Ecto.Migration
    use Authzura.Migration

    def change, do: baseline(Baseline.steps(V.stored()), create: false)
  end

  defmodule UnknownKey do
    use Ecto.Migration
    use Authzura.Migration

    def change, do: baseline(Baseline.steps(V.stored_with_unknown_key()), create: false)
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

  alias Authzura.{CommittedCase, HasuraFixture, Migration, MigrationHelpers}
  alias Authzura.MigrationBaselineTest.Migrations, as: M
  alias Authzura.MigrationValues, as: V
  alias Authzura.Sources.Hasura.{Catalog, MigrationRunner, Transition}
  alias Authzura.Sources.Hasura.Transition.Baseline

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

  # The schema, its objects and the metadata rows, with the exact stored text.
  defp catalog do
    objects = HasuraFixture.catalog_objects!(Repo)

    rows =
      if ["relation", "hdb_metadata", nil] in objects do
        HasuraFixture.rows!(
          Repo,
          "SELECT id, metadata::text, resource_version FROM hdb_catalog.hdb_metadata ORDER BY id"
        )
      end

    {HasuraFixture.rows!(Repo, "SELECT to_regnamespace('hdb_catalog')::text"), objects, rows}
  end

  defp migrated?, do: @version in Ecto.Migrator.migrated_versions(Repo, log: false)

  # Runs the baseline `module`, which must refuse with `kind` and leave the
  # catalog and the migration's version as they were.
  defp refused(kind, module \\ M.Confirm) do
    before = catalog()
    refute migrated?()

    error = assert_raise Migration.Error, fn -> up(module) end

    assert error.kind == kind
    assert before == catalog()
    refute migrated?()
    error
  end

  # Lands the baseline in a transaction in which PostgreSQL refuses every
  # write, so a write that a rollback would hide raises `Postgrex.Error`.
  defp land_read_only(opts) do
    Repo.transaction(fn ->
      Repo.query!("SET TRANSACTION READ ONLY")
      MigrationRunner.run_baseline(Repo, Baseline.steps(V.stored()), "default", opts)
    end)
  end

  # The stored document with `fun` applied to the list under its source's `key`.
  defp edited(key, fun), do: update_in(V.stored(), ["sources", Access.at(0), key], fun)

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

    test "bootstraps into an hdb_catalog schema a host created" do
      HasuraFixture.empty_catalog!(Repo)
      Repo.query!("CREATE TABLE hdb_catalog.host_note AS SELECT 'kept' AS body")

      assert :ok = up(M.Create)
      assert {V.stored(), 1} == HasuraFixture.stored!(Repo)
      assert [["kept"]] = HasuraFixture.rows!(Repo, "SELECT body FROM hdb_catalog.host_note")
    end

    test "refuses a partial hdb_catalog" do
      HasuraFixture.empty_catalog!(Repo)
      Repo.query!("CREATE TABLE hdb_catalog.hdb_version (version text NOT NULL)")

      error = assert_raise Migration.Error, fn -> up(M.Create) end
      assert error.kind == :catalog
      assert error.message =~ "hdb_catalog has no hdb_metadata table but holds other objects"

      assert [[nil]] =
               HasuraFixture.rows!(Repo, "SELECT to_regclass('hdb_catalog.hdb_metadata')::text")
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

  describe "create: false outside a transaction" do
    test "refuses, leaving the row" do
      HasuraFixture.put_metadata!(Repo, V.stored(), 7)
      before = catalog()

      error =
        assert_raise Migration.Error, fn ->
          MigrationRunner.run_baseline(Repo, Baseline.steps(V.stored()), "default", create: false)
        end

      assert error.kind == :no_transaction
      assert before == catalog()
    end
  end

  describe "up with create: false" do
    test "writes nothing and says so when the stored row equals the result" do
      HasuraFixture.put_metadata!(Repo, V.stored(), 7)
      before = catalog()

      output = MigrationHelpers.capture_info_log(fn -> assert :ok = up(M.Confirm) end)

      assert output =~ "metadata already matches the baseline"
      assert before == catalog()
      assert {V.stored(), 7} == HasuraFixture.stored!(Repo)
      assert migrated?()
    end

    test "refuses a baseline and a stored row that hold the same unknown key" do
      HasuraFixture.put_metadata!(Repo, V.stored_with_unknown_key(), 7)
      before = catalog()

      error = assert_raise Migration.Error, fn -> up(M.UnknownKey) end

      assert error.kind == :invalid_value
      assert before == catalog()
      assert {V.stored_with_unknown_key(), 7} == HasuraFixture.stored!(Repo)
      refute migrated?()
    end

    for {state, prepare} <- [
          {"no hdb_catalog", :drop_catalog!},
          {"an hdb_catalog schema without the catalog", :empty_catalog!},
          {"a catalog with no row", :reset_catalog!}
        ] do
      test "refuses #{state}" do
        apply(HasuraFixture, unquote(prepare), [Repo])

        error = refused(:missing_parent)
        assert error.message =~ "the database stores no metadata"
      end
    end

    test "refuses the row Hasura seeds on an empty database" do
      HasuraFixture.put_metadata!(Repo, seeded([hasura_seeded_source()]), 1)

      error = refused(:mismatch)
      assert error.message =~ "differs from the baseline at source default;"
      refute error.message =~ "HASURA_GRAPHQL_DATABASE_URL"
    end

    test "refuses an empty row whose source equals the baseline's" do
      HasuraFixture.put_metadata!(Repo, seeded([empty_source("default", V.at(source()))]), 1)

      error = refused(:mismatch)
      assert error.message =~ "at source default, table public.articles;"
    end

    test "refuses a document that differs in one permission, naming its address" do
      address = {:permission, "default", {"public", "articles"}, :select, "user"}
      HasuraFixture.put_metadata!(Repo, changed(address, ["id", "secret_column"]), 3)

      error = refused(:mismatch)
      assert error.message =~ Transition.label(address)
      assert error.message =~ "with create: false"
      refute error.message =~ "secret_column"
    end

    test "refuses two rows with the catalog error" do
      HasuraFixture.put_metadata!(Repo, V.stored(), 1)

      Repo.query!(
        "INSERT INTO hdb_catalog.hdb_metadata SELECT 2, metadata, 1 FROM hdb_catalog.hdb_metadata"
      )

      error = refused(:catalog)
      assert error.message =~ "hdb_metadata holds 2 rows"
    end

    test "refuses a row whose id is not 1 with the catalog error" do
      HasuraFixture.put_metadata!(Repo, V.stored(), 1)
      Repo.query!("UPDATE hdb_catalog.hdb_metadata SET id = 2")

      error = refused(:catalog)
      assert error.message =~ "hdb_metadata holds a row with id 2"
    end
  end

  describe "an equal document is still validated" do
    defp confirm(document, source \\ "default") do
      HasuraFixture.put_metadata!(Repo, document, 7)

      MigrationHelpers.capture_info_log(fn ->
        Repo.transaction(fn ->
          MigrationRunner.run_baseline(Repo, Baseline.steps(document), source, create: false)
        end)
      end)
    end

    test "an unknown source refuses" do
      HasuraFixture.put_metadata!(Repo, V.stored(), 7)

      error =
        assert_raise Migration.Error, fn ->
          Repo.transaction(fn ->
            MigrationRunner.run_baseline(Repo, Baseline.steps(V.stored()), "nowhere",
              create: false
            )
          end)
        end

      assert error.kind == :source_not_found
      assert {V.stored(), 7} == HasuraFixture.stored!(Repo)
    end

    test "a denied permission is logged with its place, and does not refuse" do
      document =
        changed({:permission, "default", {"public", "articles"}, :select, "user"}, ["nope"])

      output = confirm(document)

      assert output =~ "deny user public.articles"
      assert output =~ "every later metadata migration is refused until the denials are cleared"

      # One fault is reported once: not again as the loader reads it as written.
      refute output =~ "as written"
      assert [_before, _after] = String.split(output, "every later metadata migration")
      assert {document, 7} == HasuraFixture.stored!(Repo)
    end

    test "a second source that holds tables is named" do
      document =
        Map.update!(V.stored(), "sources", fn [source] ->
          [source, %{source | "name" => "other"}]
        end)

      output = confirm(document)

      assert output =~ ~s(other)
      assert output =~ "not validated"
      assert {document, 7} == HasuraFixture.stored!(Repo)
    end

    for {what, edit} <- [
          {"an _exists table with a null schema",
           quote do
             fn document ->
               put_in(
                 document,
                 [
                   "sources",
                   Access.at(0),
                   "tables",
                   Access.at(0),
                   "select_permissions",
                   Access.at(0),
                   "permission",
                   "filter"
                 ],
                 %{
                   "_exists" => %{
                     "_table" => %{"schema" => nil, "name" => "comments"},
                     "_where" => %{}
                   }
                 }
               )
             end
           end},
          {"a remote_table with a null schema",
           quote do
             fn document ->
               put_in(
                 document,
                 [
                   "sources",
                   Access.at(0),
                   "tables",
                   Access.at(0),
                   "object_relationships",
                   Access.at(0),
                   "using"
                 ],
                 %{
                   "manual_configuration" => %{
                     "remote_table" => %{"schema" => nil, "name" => "comments"},
                     "column_mapping" => %{"id" => "article_id"}
                   }
                 }
               )
             end
           end},
          {"a source with a kind",
           quote(do: fn document -> put_in(document, ["sources", Access.at(0), "kind"], "pg") end)}
        ] do
      test "#{what} is logged as denied when the loader reads it as written" do
        document = unquote(edit).(V.stored())
        output = confirm(document)

        assert output =~ "as written"
        assert output =~ "every later metadata migration is refused until the denials are cleared"
        assert {document, 7} == HasuraFixture.stored!(Repo)
      end
    end

    for {what, edit} <- [
          {"an event trigger",
           quote(
             do: fn document ->
               put_in(
                 document,
                 ["sources", Access.at(0), "tables", Access.at(0), "event_triggers"],
                 [%{"name" => "t", "definition" => %{}, "retry_conf" => %{}, "webhook" => "x"}]
               )
             end
           )},
          {"a second source that is not Postgres",
           quote(
             do: fn document ->
               Map.update!(document, "sources", fn [source] ->
                 [
                   source,
                   %{"name" => "other", "kind" => "mssql", "tables" => [], "configuration" => %{}}
                 ]
               end)
             end
           )}
        ] do
      test "an equal document with #{what} refuses to confirm" do
        document = unquote(edit).(V.stored())
        HasuraFixture.put_metadata!(Repo, document, 7)

        error =
          assert_raise Migration.Error, fn ->
            Repo.transaction(fn ->
              MigrationRunner.run_baseline(Repo, Baseline.steps(document), "default",
                create: false
              )
            end)
          end

        assert error.kind == :invalid_value
        assert error.message =~ "unsupported_section"
        assert {document, 7} == HasuraFixture.stored!(Repo)
      end
    end

    test "a clean document logs only that it matches" do
      output = confirm(V.stored())
      assert output =~ "metadata already matches the baseline"
      refute output =~ "denied"
    end
  end

  describe "up with create: false in a read-only transaction" do
    test "reads and confirms an equal document" do
      HasuraFixture.put_metadata!(Repo, V.stored(), 7)
      assert {:ok, :ok} = land_read_only(create: false)
    end

    test "reads and refuses the row Hasura seeds, which the default writes over" do
      HasuraFixture.put_metadata!(Repo, seeded([hasura_seeded_source()]), 1)

      assert %{kind: :mismatch} =
               assert_raise(Migration.Error, fn -> land_read_only(create: false) end)

      assert %{postgres: %{code: :read_only_sql_transaction}} =
               assert_raise(Postgrex.Error, fn -> land_read_only(create: true) end)
    end

    test "reads and refuses a database with no hdb_catalog, which the default creates" do
      HasuraFixture.drop_catalog!(Repo)

      assert %{kind: :missing_parent} =
               assert_raise(Migration.Error, fn -> land_read_only(create: false) end)

      assert %{postgres: %{code: :read_only_sql_transaction}} =
               assert_raise(Postgrex.Error, fn -> land_read_only(create: true) end)
    end
  end

  describe "a stored document that differs from the baseline" do
    @differing [
      "a permission that differs",
      "an extra table",
      "an extra source",
      "inherited roles",
      "another version",
      "a table stored twice",
      "a table stored twice, the second looser",
      "tables in another order"
    ]

    defp differing("a permission that differs"),
      do: changed({:permission, "default", {"public", "articles"}, :select, "user"}, ["id", "x"])

    defp differing("an extra table"),
      do:
        edited("tables", fn tables ->
          tables ++ [%{"table" => %{"schema" => "public", "name" => "extra"}}]
        end)

    defp differing("an extra source") do
      Map.update!(V.stored(), "sources", fn [source] ->
        [source, %{source | "name" => "extra", "tables" => []}]
      end)
    end

    defp differing("inherited roles"),
      do: Map.put(V.stored(), "inherited_roles", [%{"role_name" => "x", "role_set" => ["user"]}])

    defp differing("another version"), do: Map.put(V.stored(), "version", 4)

    defp differing("a table stored twice"),
      do: edited("tables", fn [first | _rest] = tables -> tables ++ [first] end)

    defp differing("a table stored twice, the second looser") do
      edited("tables", fn [first | _rest] = tables ->
        looser = put_in(first, ["select_permissions", Access.at(0), "permission", "columns"], "*")
        tables ++ [looser]
      end)
    end

    defp differing("tables in another order"), do: edited("tables", &Enum.reverse/1)

    for module <- [M.Create, M.Confirm], what <- @differing do
      test "#{inspect(module)} refuses #{what} and keeps the row" do
        document = differing(unquote(what))
        HasuraFixture.put_metadata!(Repo, document, 3)

        refused(:mismatch, unquote(module))
        assert {document, 3} == HasuraFixture.stored!(Repo)
      end
    end
  end

  describe "a mismatch that no address value shows" do
    test "a table stored twice is named" do
      duplicated = edited("tables", fn [first | _rest] = tables -> tables ++ [first] end)
      HasuraFixture.put_metadata!(Repo, duplicated, 1)

      error = refused(:mismatch, M.Confirm)
      assert error.message =~ "at source default, table public.articles;"
    end

    test "tables stored in another order name the first that moved" do
      reordered = edited("tables", &Enum.reverse/1)
      HasuraFixture.put_metadata!(Repo, reordered, 1)

      error = refused(:mismatch, M.Confirm)
      assert error.message =~ ~r/at source default, table public\.(articles|users);/
    end

    test "a table stored in short form is named" do
      short =
        edited("tables", fn tables ->
          for %{"table" => %{"schema" => "public", "name" => name}} = table <- tables,
              do: %{table | "table" => name}
        end)

      HasuraFixture.put_metadata!(Repo, short, 1)

      error = refused(:mismatch, M.Confirm)
      assert error.message =~ "at source default, table public.articles;"
    end

    test "a source stored in another form is named" do
      [source] = V.stored()["sources"]
      other = Map.put(source, "customization", %{})
      HasuraFixture.put_metadata!(Repo, Map.put(V.stored(), "sources", [other]), 1)

      assert refused(:mismatch, M.Confirm).message =~ "at source default;"
    end

    test "a section outside the addresses is named" do
      HasuraFixture.put_metadata!(Repo, Map.put(V.stored(), "inherited_roles", []), 1)
      error = refused(:mismatch, M.Confirm)
      assert error.message =~ "at its inherited_roles section;"
    end
  end

  describe "a stored document not in normalized form" do
    for module <- [M.Confirm, M.Create] do
      test "#{inspect(module)} refuses names without a schema" do
        short =
          edited("functions", fn [function] -> [%{function | "function" => "search"}] end)

        HasuraFixture.put_metadata!(Repo, short, 1)
        assert refused(:mismatch, unquote(module)).message =~ "at source default;"
      end

      test "#{inspect(module)} names the address of a difference under such a name" do
        short =
          edited("tables", fn tables ->
            for %{"table" => %{"name" => name}} = table <- tables,
                do: Map.merge(table, %{"table" => name, "configuration" => "marker_value"})
          end)

        HasuraFixture.put_metadata!(Repo, short, 1)
        error = refused(:mismatch, unquote(module))
        assert error.message =~ "at source default, table public.articles;"
        refute error.message =~ "marker_value"
      end

      for {name, sources} <- [
            {"sources that are not a list", "marker_value"},
            {"a source that is a string", ["marker_value"]},
            {"a source without a name", [%{"tables" => [], "marker_value" => 1}]},
            {"null tables",
             [%{"name" => "default", "tables" => nil, "configuration" => "marker_value"}]},
            {"a table that is a string", [%{"name" => "default", "tables" => ["marker_value"]}]},
            {"a table whose name is a number",
             [%{"name" => "default", "tables" => [%{"table" => 5, "a" => "marker_value"}]}]},
            {"a permission that is a string",
             [
               %{
                 "name" => "default",
                 "tables" => [%{"table" => "t", "select_permissions" => ["marker_value"]}]
               }
             ]},
            {"a permission whose role is a list",
             [
               %{
                 "name" => "default",
                 "tables" => [
                   %{"table" => "t", "select_permissions" => [%{"role" => ["marker_value"]}]}
                 ]
               }
             ]},
            {"a function permission without a role",
             [
               %{
                 "name" => "default",
                 "functions" => [%{"function" => "f", "permissions" => [%{"marker_value" => 1}]}]
               }
             ]}
          ] do
        test "#{inspect(module)} refuses #{name}, showing nothing stored" do
          HasuraFixture.put_metadata!(Repo, seeded(unquote(Macro.escape(sources))), 1)

          error = refused(:mismatch, unquote(module))
          assert error.message =~ "the stored metadata is not well formed"
          refute error.message =~ "source default"
          refute error.message =~ "marker_value"
        end
      end

      test "#{inspect(module)} refuses a document that is not an object" do
        HasuraFixture.put_metadata!(Repo, %{}, 1)
        Repo.query!(~s|UPDATE hdb_catalog.hdb_metadata SET metadata = '["marker_value"]'|)

        error = refused(:mismatch, unquote(module))
        assert error.message =~ "the stored metadata is not well formed"
        refute error.message =~ "marker_value"
      end
    end
  end

  describe "a stored document that names a source twice" do
    # The first source holds the tables, the second is Hasura's empty seed: the
    # engine keeps the last, but a reader that keeps the first sees tables.
    for module <- [M.Create, M.Confirm] do
      test "#{inspect(module)} refuses it and keeps the row" do
        [populated] = V.stored()["sources"]
        document = seeded([populated, hasura_seeded_source()])
        HasuraFixture.put_metadata!(Repo, document, 3)

        error = refused(:mismatch, unquote(module))
        assert error.message =~ "multiple declarations of the same source"
        assert {document, 3} == HasuraFixture.stored!(Repo)
      end
    end

    test "the order of the two makes no difference" do
      [populated] = V.stored()["sources"]
      HasuraFixture.put_metadata!(Repo, seeded([hasura_seeded_source(), populated]), 3)

      refused(:mismatch, M.Create)
    end
  end

  describe "options" do
    test "an unknown option raises" do
      assert_raise NimbleOptions.ValidationError, ~r/^unknown options \[:creates\]/, fn ->
        Migration.baseline([], creates: false)
      end
    end

    test "create: takes only a boolean" do
      assert_raise NimbleOptions.ValidationError, ~r/:create/, fn ->
        Migration.baseline([], create: nil)
      end
    end
  end

  describe "the baseline's read" do
    defp land(opts) do
      Repo.transaction(fn ->
        MigrationRunner.run_baseline(Repo, Baseline.steps(V.stored()), "default", opts)
      end)
    end

    # Runs the baseline in a task that reports a refusal as a value.
    defp land_task(opts) do
      Task.async(fn ->
        try do
          land(opts)
        rescue
          error in Migration.Error -> {:refused, error.kind}
        end
      end)
    end

    defp rewrite(document),
      do: Repo.query!("UPDATE hdb_catalog.hdb_metadata SET metadata = $1", [document])

    defp other_document,
      do: changed({:permission, "default", {"public", "articles"}, :select, "user"}, ["id"])

    test "a writer waits for a baseline in progress and lands after its commit" do
      HasuraFixture.reset_catalog!(Repo)
      HasuraFixture.put_metadata!(Repo, V.stored(), 7)
      other = other_document()

      {:ok, writer} =
        Repo.transaction(fn ->
          assert :ok =
                   MigrationRunner.run_baseline(Repo, Baseline.steps(V.stored()), "default",
                     create: false
                   )

          writer = Task.async(fn -> rewrite(other) end)
          assert CommittedCase.blocking?(Repo)
          writer
        end)

      Task.await(writer)
      assert {other, 7} == HasuraFixture.stored!(Repo)
    end

    test "a baseline waits for a writer in progress and reads its document" do
      HasuraFixture.reset_catalog!(Repo)
      HasuraFixture.put_metadata!(Repo, V.stored(), 7)
      other = other_document()

      {:ok, baseline} =
        Repo.transaction(fn ->
          rewrite(other)
          baseline = land_task(create: false)
          assert CommittedCase.blocking?(Repo)
          baseline
        end)

      assert {:refused, :mismatch} = Task.await(baseline)
      assert {other, 7} == HasuraFixture.stored!(Repo)
    end

    test "a row added while the baseline runs waits for its commit" do
      HasuraFixture.reset_catalog!(Repo)

      {:ok, writer} =
        Repo.transaction(fn ->
          assert :ok =
                   MigrationRunner.run_baseline(Repo, Baseline.steps(V.stored()), "default",
                     create: true
                   )

          writer =
            Task.async(fn ->
              Repo.query!(
                "INSERT INTO hdb_catalog.hdb_metadata (id, metadata, resource_version) VALUES (2, '{}', 1)"
              )
            end)

          assert CommittedCase.blocking?(Repo)
          writer
        end)

      Task.await(writer)

      assert [[1], [2]] ==
               HasuraFixture.rows!(Repo, "SELECT id FROM hdb_catalog.hdb_metadata ORDER BY id")
    end

    # The second creating baseline waits for the first one's lock, then reads
    # the row the first wrote and finds its own document equal: it gets
    # `:unchanged` at version 1 and neither raises `deadlock_detected`.
    test "two creating baselines at once do not deadlock; the second finds the first's row" do
      HasuraFixture.reset_catalog!(Repo)
      document = V.stored()

      {:ok, second} =
        Repo.transaction(fn ->
          {:ok, first} = Catalog.baseline(Repo, lock: true)

          second =
            Task.async(fn ->
              Repo.transaction(fn ->
                {:ok, read} = Catalog.baseline(Repo, lock: true)
                Catalog.write(Repo, document, read)
              end)
            end)

          assert CommittedCase.blocking?(Repo)
          assert {:ok, :applied, 1} = Catalog.write(Repo, document, first)

          second
        end)

      assert {:ok, {:ok, :unchanged, 1}} = Task.await(second)
      assert {document, 1} == HasuraFixture.stored!(Repo)
    end

    test "plain reads are not blocked while a baseline holds its lock" do
      HasuraFixture.reset_catalog!(Repo)
      HasuraFixture.put_metadata!(Repo, V.stored(), 7)

      Repo.transaction(fn ->
        assert {:ok, _baseline} = Catalog.baseline(Repo, lock: true)

        reader =
          Task.async(fn ->
            HasuraFixture.rows!(Repo, "SELECT count(*) FROM hdb_catalog.hdb_metadata")
          end)

        assert [[1]] = Task.await(reader, 2_000)
      end)
    end

    # The baseline waits for the writer's row lock, then reads what the writer
    # left and refuses it as a document that is not Hasura's empty seed; the
    # writer is never the victim of a deadlock.
    test "a creating baseline over a seeded row waits for a writer holding the row" do
      HasuraFixture.reset_catalog!(Repo)
      HasuraFixture.put_metadata!(Repo, seeded([hasura_seeded_source()]), 1)
      other = other_document()

      {:ok, baseline} =
        Repo.transaction(fn ->
          Repo.query!("SELECT id FROM hdb_catalog.hdb_metadata FOR UPDATE")

          baseline = land_task(create: true)

          assert CommittedCase.blocking?(Repo)
          rewrite(other)
          baseline
        end)

      assert {:refused, :mismatch} = Task.await(baseline)
      assert {other, 1} == HasuraFixture.stored!(Repo)
    end

    test "a database with no hdb_catalog still creates it" do
      HasuraFixture.drop_catalog!(Repo)
      assert {:ok, :ok} = land(create: true)
      assert {V.stored(), 1} == HasuraFixture.stored!(Repo)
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
