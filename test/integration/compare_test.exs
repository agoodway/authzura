defmodule Authzura.Integration.CompareTest do
  use Authzura.CommittedCase

  alias Authzura.{Compare, HasuraFixture, NativeFixture}
  alias Authzura.Compare.Difference
  alias Authzura.Parity.Fixture
  alias Authzura.Sources.Hasura.Catalog.Error, as: CatalogError

  @articles {"public", "articles"}
  @users {"public", "users"}

  # The test repo, running the hook the test process stored before the first
  # statement the stored pattern matches: a point between two reads of a
  # comparison. The hook's own failure is that statement's.
  defmodule HookRepo do
    alias Authzura.Test.Repo

    defdelegate config, to: Repo
    defdelegate in_transaction?, to: Repo
    defdelegate transaction(fun), to: Repo
    defdelegate rollback(reason), to: Repo
    defdelegate all(query, opts), to: Repo
    defdelegate query!(sql, params, opts), to: Repo

    def query(sql, params \\ [], opts \\ []) do
      with {pattern, hook} <- Process.get(:compare_hook),
           true <- sql =~ pattern,
           Process.delete(:compare_hook),
           {:error, _reason} = error <- hook.() do
        error
      else
        _run -> Repo.query(sql, params, opts)
      end
    end
  end

  # The first statement that reads the data tables, after the metadata.
  @introspection ~r/pg_class/
  @functions ~r/prokind/

  setup do
    HasuraFixture.put_metadata!(Repo, metadata())

    NativeFixture.system_role(Repo, "reader", [
      %{
        table: @articles,
        operation: :select,
        columns: ~w(title id),
        filter: %{"v" => 1, "where" => %{"author_id" => %{"eq" => %{"session" => "user-id"}}}}
      },
      %{table: @users, operation: :select, columns: ["id"]}
    ])

    system_sql("""
    INSERT INTO authzura.relationships VALUES
      ('public', 'articles', 'author', 'object', 'public', 'users', '{author_id}', '{id}')
    """)

    :ok
  end

  defp metadata(opts \\ []) do
    HasuraFixture.metadata(
      [
        %{
          table: @articles,
          object_relationships: [
            HasuraFixture.object_relationship("author", @users, %{"author_id" => "id"})
          ],
          select_permissions:
            HasuraFixture.select_permissions("reader", ["id", "title"], %{
              "author_id" => %{"_eq" => "X-Hasura-User-Id"}
            })
        },
        %{table: @users, select_permissions: HasuraFixture.select_permissions("reader", ["id"])}
      ],
      opts
    )
  end

  defp system_sql(sql) do
    {:ok, _} =
      Repo.transaction(fn ->
        Repo.query!("SET LOCAL authzura.system_write = 'on'")
        Repo.query!(sql)
      end)
  end

  test "run/2 reads both sources in one transaction and is clean for equal rules" do
    # A role committed by another session after the Hasura side was read is
    # outside the transaction's snapshot.
    late = fn ->
      fn -> NativeFixture.system_role(Repo, "late", []) end |> Task.async() |> Task.await()
    end

    Process.put(:compare_hook, {@introspection, late})

    assert {:ok, report} = Compare.run(HookRepo)
    refute Process.get(:compare_hook)
    assert report.differences == []
    assert report.accepted_warnings == []
    assert report.counts == %{roles: 1, tables: 2, functions: 0, permissions: 2}

    assert {:ok, %{differences: [%Difference{kind: :role, side: :native, role: "late"}]}} =
             Compare.run(Repo)
  end

  describe "literals read by both parsers" do
    @key_kinds {"public", "key_kinds"}

    # One table per column kind, with the literal as each store holds it.
    @literals [
      {"integer", @articles, "id", "eq", 7},
      {"integer list", @articles, "id", "in", [7, 8]},
      {"float", @key_kinds, "score", "eq", 1.5},
      {"integer on a float column", @key_kinds, "score", "eq", 1},
      {"large float", @key_kinds, "score", "eq", 1.0e23},
      {"numeric", @users, "salary", "eq", 10.25},
      {"numeric list", @users, "salary", "in", [1, 10.25, 1.0e3]},
      {"date", @key_kinds, "born_on", "eq", "2024-02-29"},
      {"timestamp", @key_kinds, "seen_at", "eq", "2024-02-29T10:00:00"},
      {"timestamptz", @articles, "published_at", "eq", "2024-02-29T10:00:00Z"},
      {"jsonb with a whole float", @articles, "assignees", "cs", %{"a" => [1.0, 2, 2.5]}}
    ]

    for {name, table, column, operator, literal} <- @literals do
      test "an equal #{name} literal in a filter, a check and a preset is clean" do
        {table, column} = {unquote(table), unquote(column)}
        {operator, literal} = {unquote(operator), unquote(Macro.escape(literal))}
        put_literal(table, column, operator, {literal, literal})

        assert {:ok, %{differences: [], counts: %{permissions: 4}}} = Compare.run(Repo, [])
      end
    end

    test "a whole float and an integer inside jsonb differ" do
      put_literal(@articles, "assignees", "cs", {%{"a" => 1.0}, %{"a" => 1}})
      assert {:ok, %{differences: differences}} = Compare.run(Repo, [])

      assert [:filter, :check, :presets] =
               for(%{kind: :permission, side: :both, field: field} <- differences, do: field)
    end
  end

  # Adds a role to both stores whose select filter, update check and update
  # preset hold a literal, as `{hasura, native}`. A list has no preset.
  defp put_literal(table, column, operator, {hasura, native}) do
    where = %{"v" => 1, "where" => %{column => %{operator => %{"literal" => native}}}}
    bool_exp = %{column => %{hasura_operator(operator) => hasura}}
    preset? = not is_list(hasura)

    entry = %{
      table: table,
      select_permissions: HasuraFixture.select_permissions("literal", [column], bool_exp),
      update_permissions: [
        %{
          role: "literal",
          permission: %{
            columns: [],
            filter: %{},
            check: bool_exp,
            set: if(preset?, do: %{column => hasura}, else: %{})
          }
        }
      ]
    }

    HasuraFixture.put_metadata!(
      Repo,
      update_in(metadata(), ["sources", Access.at(0), "tables"], fn tables ->
        entry = HasuraFixture.json(entry)
        {same, others} = Enum.split_with(tables, &(&1["table"] == entry["table"]))
        merged = Enum.reduce(same, entry, &merge_entry/2)
        [merged | others]
      end)
    )

    NativeFixture.system_role(Repo, "literal", [
      %{table: table, operation: :select, columns: [column], filter: where},
      %{
        table: table,
        operation: :update,
        check: where,
        presets: if(preset?, do: %{"v" => 1, "set" => %{column => %{"literal" => native}}})
      }
    ])
  end

  defp merge_entry(stored, added),
    do:
      Map.merge(stored, added, fn
        "table", table, _same -> table
        _section, left, right -> left ++ right
      end)

  defp hasura_operator("cs"), do: "_contains"
  defp hasura_operator(operator), do: "_" <> operator

  test "run/2 reports a changed rule" do
    system_sql("UPDATE authzura.permissions SET row_limit = 5 WHERE table_name = 'articles'")

    assert {:ok, %{differences: [%Difference{kind: :permission, side: :both, field: :limit}]}} =
             Compare.run(Repo, [])
  end

  test "run/2 reports objects both stores declare and the database lacks" do
    HasuraFixture.put_metadata!(
      Repo,
      update_in(
        metadata(functions: [HasuraFixture.function_grants("no_such_function", [])]),
        ["sources", Access.at(0), "tables"],
        fn tables ->
          [
            HasuraFixture.json(%{
              table: "no_such_table",
              object_relationships: [
                HasuraFixture.object_relationship("owner", @users, %{"id" => "id"})
              ]
            })
            | tables
          ]
        end
      )
    )

    system_sql("INSERT INTO authzura.tracked_tables VALUES ('public', 'no_such_table')")
    system_sql("INSERT INTO authzura.tracked_functions VALUES ('public', 'no_such_function')")

    system_sql("""
    INSERT INTO authzura.relationships VALUES
      ('public', 'no_such_table', 'owner', 'object', 'public', 'users', '{id}', '{id}')
    """)

    assert {:ok, %{differences: differences}} = Compare.run(Repo, [])
    missing = for %{side: :both, detail: :missing} = found <- differences, do: found.kind
    assert Enum.sort(missing) == [:function, :relationship, :table]
  end

  test "run/2 finds a declared function the database has" do
    HasuraFixture.put_metadata!(
      Repo,
      metadata(
        functions: [HasuraFixture.function_grants({"authzura_compare", "Found"}, ["reader"])]
      )
    )

    on_exit(fn -> Repo.query!("DROP SCHEMA IF EXISTS authzura_compare CASCADE") end)
    Repo.query!("CREATE SCHEMA authzura_compare")

    Repo.query!(
      ~s|CREATE FUNCTION authzura_compare."Found"() RETURNS integer LANGUAGE sql AS 'SELECT 1'|
    )

    system_sql("INSERT INTO authzura.tracked_functions VALUES ('authzura_compare', 'Found')")

    system_sql("""
    INSERT INTO authzura.function_permissions (function_schema, function_name, role_id)
    SELECT 'authzura_compare', 'Found', id FROM authzura.roles WHERE name = 'reader'
    """)

    assert {:ok, %{differences: [], counts: %{functions: 1}}} = Compare.run(Repo, [])
  end

  test "run/2 with transaction: :current sees rows the caller has not committed" do
    Repo.transaction(fn ->
      NativeFixture.system_role(Repo, "extra", [])

      assert {:ok, %{differences: [%Difference{kind: :role, side: :native, role: "extra"}]}} =
               Compare.run(Repo, transaction: :current)

      Repo.rollback(:done)
    end)
  end

  test "run/2 with transaction: :current raises ArgumentError outside a transaction" do
    assert_raise ArgumentError, ~r/to be in a transaction/, fn ->
      Compare.run(Repo, transaction: :current)
    end
  end

  test "run/2 refuses an unknown transaction or option" do
    assert_raise ArgumentError, fn -> Compare.run(Repo, transaction: :other) end
    assert_raise ArgumentError, fn -> Compare.run(Repo, accepted_warnings: []) end
  end

  test "run/2 returns {:error, :native_schema_not_installed} when the native tables are missing" do
    assert Compare.run(Repo, prefix: "no_native_schema") ==
             {:error, :native_schema_not_installed}
  end

  test "run/2 returns an error when there is no metadata or no such source" do
    assert Compare.run(Repo, source_name: "other") == {:error, :source_not_found}
    Repo.query!("DELETE FROM hdb_catalog.hdb_metadata")
    assert Compare.run(Repo, []) == {:error, :no_metadata}
  end

  describe "a failing read returns only the bounded kind of its error" do
    test "of the metadata" do
      HasuraFixture.isolate_catalog!(Repo)
      Repo.query!("ALTER TABLE hdb_catalog.hdb_metadata RENAME COLUMN metadata TO secret_marker")
      assert Compare.run(Repo, []) == {:error, :undefined_column}
    end

    test "of the document's source" do
      document = put_in(metadata(), ["sources", Access.at(0), "kind"], "secret-marker")
      HasuraFixture.put_metadata!(Repo, document)
      assert Compare.run(Repo, []) == {:error, :unsupported_source_kind}
    end

    test "of the tables, in either transaction" do
      fail = fn -> Repo.query("SELECT $1::text::integer", ["secret-marker"]) end
      Process.put(:compare_hook, {@introspection, fail})
      assert Compare.run(HookRepo) == {:error, :invalid_text_representation}

      Repo.transaction(fn ->
        Process.put(:compare_hook, {@introspection, fail})

        assert Compare.run(HookRepo, transaction: :current) ==
                 {:error, :invalid_text_representation}

        Repo.rollback(:done)
      end)
    end

    test "of the functions" do
      # The hook leaves the transaction aborted, so the next statement, the
      # read of the functions, fails.
      abort = fn ->
        Repo.query("SELECT $1::text::integer", ["secret-marker"])
        :ok
      end

      Process.put(:compare_hook, {@functions, abort})
      assert Compare.run(HookRepo) == {:error, :in_failed_sql_transaction}
    end

    test "of the native tables, by its PostgreSQL condition" do
      Repo.transaction(fn ->
        Repo.query!("CREATE ROLE authzura_compare_reader")
        Repo.query!("GRANT USAGE ON SCHEMA hdb_catalog, authzura TO authzura_compare_reader")
        Repo.query!("GRANT SELECT ON ALL TABLES IN SCHEMA hdb_catalog TO authzura_compare_reader")
        Repo.query!("SET LOCAL ROLE authzura_compare_reader")

        assert Compare.run(Repo, transaction: :current) == {:error, :insufficient_privilege}
        Repo.rollback(:done)
      end)
    end

    test "but a refused catalog row keeps its own error, which holds no metadata" do
      Repo.query!("UPDATE hdb_catalog.hdb_metadata SET id = 2")

      assert {:error, %CatalogError{kind: :unexpected_row_id, actual: 2}} = Compare.run(Repo, [])
    end
  end

  test "run/2 refuses a document with a number that reads back rounded" do
    Repo.query!(~S"""
    UPDATE hdb_catalog.hdb_metadata
    SET metadata = regexp_replace(metadata::text, '("version": *3)', '\1.00000000000000000001')::json
    """)

    assert {:error, %CatalogError{kind: :inexact_document}} = Compare.run(Repo)
  end

  test "run/2 reads the configured source unless one is named" do
    HasuraFixture.put_metadata!(Repo, metadata(source: "main"))
    previous = Application.fetch_env(:authzura, :metadata_source)

    on_exit(fn ->
      case previous do
        {:ok, name} -> Application.put_env(:authzura, :metadata_source, name)
        :error -> Application.delete_env(:authzura, :metadata_source)
      end
    end)

    Application.put_env(:authzura, :metadata_source, "main")
    assert {:ok, %{differences: []}} = Compare.run(Repo, [])
    assert Compare.run(Repo, source_name: "default") == {:error, :source_not_found}
  end

  test "the full fixture document against an empty native policy reports every object" do
    HasuraFixture.put_metadata!(Repo, Fixture.metadata())
    assert {:ok, report} = Compare.run(Repo, [])

    tables = for %{kind: :table, side: :hasura} = found <- report.differences, do: found.table
    assert length(tables) == report.counts.tables - 2
  end
end
