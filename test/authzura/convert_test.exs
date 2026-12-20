defmodule Authzura.ConvertTest do
  use Authzura.CommittedCase

  alias Authzura.{Compare, Convert, HasuraFixture}
  alias Authzura.Compare.Difference
  alias Authzura.Native.Migration.Runner
  alias Authzura.Native.Policy
  alias Authzura.Parity.Fixture
  alias Authzura.Sources.Hasura.Catalog.Error, as: CatalogError

  @articles {"public", "articles"}
  @users {"public", "users"}
  @kinds {"public", "key_kinds"}
  @search {"authzura_convert", "Search"}
  @computed {:unsupported, :computed_fields}

  defp put!(tables, opts \\ []),
    do: HasuraFixture.put_metadata!(Repo, HasuraFixture.metadata(tables, opts))

  # A table entry with one permission of `role` in `section`.
  defp entry(table, section, role, permission),
    do: %{:table => table, section => [%{role: role, permission: permission}]}

  defp readable(role, permission \\ %{}, table \\ @articles),
    do:
      entry(
        table,
        :select_permissions,
        role,
        Map.merge(%{columns: ["id"], filter: %{}}, permission)
      )

  defp refusals(opts \\ []) do
    assert {:error, {:refused, refusals}} = Convert.steps(Repo, opts)
    refusals
  end

  defp refusal(reason, role, table, operation),
    do: %{reason: reason, role: role, table: table, operation: operation}

  defp finding(kind, fields), do: struct!(%Difference{kind: kind, side: :hasura}, fields)

  defp target(steps, address) do
    assert {_address, from: :absent, to: value} = List.keyfind(steps, address, 0)
    value
  end

  defp run_native_transition!(steps) do
    assert {:ok, :ok} = Repo.transaction(fn -> Runner.run(Repo, steps, :up) end)
  end

  defp create_function! do
    drop = fn -> Repo.query!("DROP SCHEMA IF EXISTS authzura_convert CASCADE") end
    drop.()
    on_exit(drop)
    Repo.query!("CREATE SCHEMA authzura_convert")

    Repo.query!(
      ~s|CREATE FUNCTION authzura_convert."Search"() RETURNS integer LANGUAGE sql AS 'SELECT 1'|
    )
  end

  # The parity document with the `full` role, a numeric filter and a granted function.
  defp put_fixture! do
    create_function!()

    document =
      Fixture.metadata([
        {Fixture.table(:users),
         %{
           role: "numeric",
           permission: %{columns: ["id"], filter: %{"salary" => %{"_in" => [1.0e3, 10.25, 7]}}}
         }}
      ])
      |> Fixture.with_full_role()
      |> put_in(
        ["sources", Access.at(0), "functions"],
        HasuraFixture.json([HasuraFixture.function_grants(@search, ["full", "caller"])])
      )

    HasuraFixture.put_metadata!(Repo, document)
  end

  describe "role_id/1" do
    test "is stable and a valid version 5 UUID" do
      assert Convert.role_id("reader") == Convert.role_id("reader")
      assert Policy.role_id?(Convert.role_id("reader"))
      assert String.at(Convert.role_id("reader"), 14) == "5"
      assert String.at(Convert.role_id("reader"), 19) in ~w(8 9 a b)
      refute Convert.role_id("reader") == Convert.role_id("writer")
    end

    test "never changes for a name" do
      assert Convert.role_id("reader") == "8b5c97ce-462d-5956-9bb4-267dd22510a6"
    end
  end

  describe "steps/2 on a document that converts" do
    test "a converted fixture compares clean" do
      put_fixture!()
      assert {:ok, %{steps: steps, counts: counts}} = Convert.steps(Repo, [])
      run_native_transition!(steps)

      assert {:ok, report} = Compare.run(Repo, [])
      assert report.differences == []

      for kind <- [:roles, :tables, :functions, :permissions],
          do: assert(counts[kind] == report.counts[kind])

      assert counts.relationships > 0
      assert counts.function_grants == 2
      assert counts |> Map.values() |> Enum.sum() == length(steps)
    end

    test "every permission field reaches its step" do
      put_fixture!()
      {:ok, %{steps: steps}} = Convert.steps(Repo, [])
      owned = %{"v" => 1, "where" => %{"author_id" => %{"eq" => %{"session" => "user-id"}}}}

      assert target(steps, {:permission, "full", @articles, :select}) == %{
               "columns" => ["id", "title"],
               "filter" => owned,
               "check" => nil,
               "presets" => nil,
               "row_limit" => 7,
               "allow_aggregations" => true,
               "root_fields" => ["select", "select_aggregate"],
               "backend_only" => false
             }

      assert %{"filter" => nil, "check" => ^owned, "backend_only" => true, "presets" => presets} =
               target(steps, {:permission, "full", @articles, :insert})

      assert presets["set"]["author_id"] == %{"session" => "user-id"}

      assert %{"columns" => [], "filter" => ^owned} =
               target(steps, {:permission, "full", @articles, :delete})

      assert target(steps, {:permission, "rf_none", @articles, :select})["root_fields"] == []
      assert target(steps, {:permission, "author", @articles, :select})["root_fields"] == nil
    end

    test "steps are the same on a second call, and sorted within each group" do
      put_fixture!()
      assert {:ok, %{steps: steps} = converted} = Convert.steps(Repo, [])
      assert {:ok, ^converted} = Convert.steps(Repo, [])
      assert Enum.all?(steps, &match?({_address, from: :absent, to: %{}}, &1))

      groups = steps |> Enum.map(&elem(&1, 0)) |> Enum.chunk_by(&elem(&1, 0))

      assert Enum.map(groups, &elem(hd(&1), 0)) ==
               ~w(role tracked_table tracked_function relationship permission function_permission)a

      for group <- groups, do: assert(group == Enum.sort(group))
    end

    test "a '*' grant lists the table's columns at conversion" do
      put!([readable("reader", %{columns: "*"})])
      {:ok, %{steps: steps}} = Convert.steps(Repo, [])

      %{rows: rows} =
        Repo.query!(
          "SELECT column_name::text FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'articles'"
        )

      assert target(steps, {:permission, "reader", @articles, :select})["columns"] ==
               rows |> List.flatten() |> Enum.sort()
    end

    test "foreign key and manual relationships are written with their columns" do
      put!([
        %{
          table: @articles,
          object_relationships: [
            HasuraFixture.fk_relationship("author", "author_id"),
            HasuraFixture.object_relationship("writer", @users, %{"author_id" => "id"})
          ]
        },
        %{
          table: @users,
          array_relationships: [
            HasuraFixture.fk_relationship("articles", %{table: @articles, column: "author_id"})
          ]
        }
      ])

      {:ok, %{steps: steps}} = Convert.steps(Repo, [])

      for name <- ["author", "writer"] do
        assert target(steps, {:relationship, @articles, :object, name}) == %{
                 "target_schema" => "public",
                 "target_table" => "users",
                 "local_columns" => ["author_id"],
                 "remote_columns" => ["id"]
               }
      end

      assert %{"local_columns" => ["id"], "remote_columns" => ["author_id"]} =
               target(steps, {:relationship, @users, :array, "articles"})
    end

    test "reads the configured source unless one is named" do
      put!([readable("reader")], source: "main")
      assert {:ok, %{counts: %{roles: 1}}} = Convert.steps(Repo, source_name: "main")
      assert Convert.steps(Repo, []) == {:error, :source_not_found}
    end

    test "an empty source gives no steps" do
      put!([])
      assert {:ok, %{steps: [], ignored: []}} = Convert.steps(Repo, [])
    end
  end

  test "computed-field grants, subscription root fields and GraphQL names are listed as ignored, not converted" do
    create_function!()

    put!(
      [
        readable("reader", %{computed_fields: ["total"], subscription_root_fields: []}),
        Map.put(readable("reader", %{computed_fields: []}, @users), :configuration, %{
          custom_name: "People"
        }),
        Map.put(readable("reader", %{}, @kinds), :configuration, %{
          comment: "no name",
          custom_root_fields: %{},
          column_config: %{"code" => %{comment: "no name"}}
        }),
        %{
          table: {"public", "comments"},
          configuration: %{column_config: %{"body" => %{custom_name: "text"}}}
        }
      ],
      functions: [%{function: @search, configuration: %{custom_name: "find"}}]
    )

    assert {:ok, %{ignored: ignored, steps: steps}} =
             Convert.steps(Repo, accept_warnings: [@computed])

    assert ignored == [
             %{kind: :computed_fields, table: @articles, role: "reader"},
             %{kind: :graphql_names, table: @search, role: nil},
             %{kind: :graphql_names, table: {"public", "comments"}, role: nil},
             %{kind: :graphql_names, table: @users, role: nil},
             %{kind: :subscription_root_fields, table: @articles, role: "reader"}
           ]

    refute inspect(steps) =~ ~r/total|People|subscription/
  end

  describe "steps/2 lists what it does not read" do
    test "by name and path, sorted, without refusing" do
      create_function!()
      find = fn name -> %{function: name, configuration: %{session_argument: "s"}} end

      put!(
        [
          %{
            table: @articles,
            computed_fields: [%{name: "total", definition: %{function: "f"}}],
            remote_relationships: [%{name: "marker_value"}],
            event_triggers: []
          },
          %{table: @users, apollo_federation_config: %{enable: "v1"}}
        ],
        functions: [find.(@search)],
        sources: [%{name: "other", kind: "postgres", tables: []}]
      )

      {document, 1} = HasuraFixture.stored!(Repo)

      document =
        document
        |> Map.merge(%{
          "actions" => [%{"name" => "ping"}],
          "cron_triggers" => [],
          "network" => %{}
        })
        |> update_in(
          ["sources", Access.at(0)],
          &Map.merge(&1, %{
            "customization" => %{"naming_convention" => "graphql-default"},
            "logical_models" => [%{"name" => "m"}],
            "native_queries" => [],
            "query_tags" => %{"disabled" => true}
          })
        )

      HasuraFixture.put_metadata!(Repo, document)

      assert {:ok, %{unread: unread}} = Convert.steps(Repo, source_name: "default")

      assert unread == [
               "actions",
               "sources.default.customization",
               "sources.default.functions.configuration.session_argument (1 functions)",
               "sources.default.logical_models",
               "sources.default.query_tags",
               "sources.default.tables.public.articles.computed_fields",
               "sources.default.tables.public.articles.remote_relationships",
               "sources.default.tables.public.users.apollo_federation_config",
               "sources.other"
             ]
    end

    test "and nothing for a document it reads whole" do
      put_fixture!()
      assert {:ok, %{unread: []}} = Convert.steps(Repo, [])
    end
  end

  describe "steps/2 refuses" do
    test "an insert permission that lists no columns, which Hasura reads as all" do
      put!([entry(@articles, :insert_permissions, "writer", %{check: %{}})])
      assert refusals() == [refusal(:insert_columns, "writer", @articles, :insert)]

      put!([entry(@articles, :insert_permissions, "writer", %{check: %{}, columns: []})])
      assert {:ok, %{counts: %{permissions: 1}}} = Convert.steps(Repo, [])
    end

    test "a denied permission" do
      put!([readable("reader", %{filter: %{"no_such_column" => %{"_eq" => 1}}})])

      assert refusals() == [
               finding(:denied,
                 role: "reader",
                 table: @articles,
                 operation: :select,
                 field: :filter,
                 detail: :unknown_field
               )
             ]
    end

    test "a warning unless its reason is accepted, and a denied write even then" do
      put!([readable("reader", %{computed_fields: ["total"]})])

      assert refusals() == [
               finding(:warning,
                 role: "reader",
                 table: @articles,
                 operation: :select,
                 detail: :computed_fields
               )
             ]

      for accept <- [@computed, :computed_fields],
          do: assert({:ok, _converted} = Convert.steps(Repo, accept_warnings: [accept]))

      validated = %{columns: ["id"], check: %{}, validate_input: %{type: "http"}}
      put!([entry(@articles, :insert_permissions, "writer", validated)])

      assert refusals(accept_warnings: [{:unsupported, :validate_input}]) ==
               [
                 finding(:denied,
                   role: "writer",
                   table: @articles,
                   operation: :insert,
                   detail: :validate_input
                 )
               ]
    end

    test "a warning about a relationship unless its whole reason or its kind is accepted" do
      put!([
        %{
          table: @articles,
          object_relationships: [
            HasuraFixture.object_relationship("titled", @users, %{"title" => "email"})
          ]
        },
        %{table: @users}
      ])

      assert refusals() == [
               finding(:warning,
                 table: @articles,
                 relationship: "titled",
                 detail: :incompatible_key_kinds
               )
             ]

      assert refusals(accept_warnings: [:unsupported_key_kind]) == refusals()
      reason = {:incompatible_key_kinds, {"title", "text"}, {"email", "citext"}}
      assert {:ok, %{steps: steps}} = Convert.steps(Repo, accept_warnings: [reason])

      assert %{"local_columns" => ["title"]} =
               target(steps, {:relationship, @articles, :object, "titled"})
    end

    test "inherited roles, and a role name the native schema refuses" do
      put!([readable("Admin-1"), readable("reader\n", %{}, @users)],
        inherited_roles: [%{role_name: "both", role_set: ["Admin-1"]}]
      )

      assert refusals() == [
               refusal(:inherited_roles, "both", nil, nil),
               refusal(:role_name, "Admin-1", nil, nil),
               refusal(:role_name, "reader\n", nil, nil)
             ]
    end

    test "a role name only a function grant holds" do
      create_function!()
      put!([], functions: [HasuraFixture.function_grants(@search, ["Caller"])])
      assert refusals() == [refusal(:role_name, "Caller", nil, nil)]
    end

    test "a table, function or relationship the database does not have" do
      put!(
        [
          %{table: {"public", "no_such_table"}},
          %{
            table: @articles,
            object_relationships: [HasuraFixture.fk_relationship("gone", "title")]
          }
        ],
        functions: [HasuraFixture.function_grants("no_such_function", [])]
      )

      assert Enum.map(refusals(), &Compare.line/1) == [
               "table public.no_such_table: missing from the database",
               "function fn:public.no_such_function: missing from the database",
               "denied public.articles gone: hasura, :no_foreign_key"
             ]
    end

    test "a number jsonb stores as another value, in a filter, a check or a preset" do
      changed = %{"assignees" => %{"_contains" => %{"marker_value" => 1.0e3}}}

      put!([
        %{
          table: @articles,
          select_permissions: HasuraFixture.select_permissions("reader", ["id"], changed),
          insert_permissions: [%{role: "writer", permission: %{columns: [], check: changed}}],
          update_permissions: [
            %{
              role: "writer",
              permission: %{
                columns: [],
                filter: %{},
                set: %{"assignees" => %{"marker_value" => 1.0e3}}
              }
            }
          ]
        }
      ])

      # `jsonb` keeps 1000.0 as it is, and stores the 1.0e3 that Elixir writes for it as 1000.
      Repo.query!(
        "UPDATE hdb_catalog.hdb_metadata SET metadata = replace(metadata::text, '1.0e3', '1000.0')::json"
      )

      assert refusals() == [
               refusal(:unencodable, "reader", @articles, :select),
               refusal(:unencodable, "writer", @articles, :insert),
               refusal(:unencodable, "writer", @articles, :update)
             ]

      refute inspect(refusals()) =~ "marker_value"
    end

    test "a relationship whose name is native syntax" do
      put!([
        Map.put(
          readable("reader", %{filter: %{"not" => %{"id" => %{"_eq" => 1}}}}),
          :object_relationships,
          [HasuraFixture.object_relationship("not", @users, %{"author_id" => "id"})]
        ),
        %{table: @users}
      ])

      assert refusals() == [refusal(:unencodable, "reader", @articles, :select)]
    end

    test "a row limit the native column cannot hold" do
      put!([readable("reader", %{limit: 2_147_483_648})])
      assert refusals() == [refusal(:unencodable, "reader", @articles, :select)]
      put!([readable("reader", %{limit: 2_147_483_647})])
      assert {:ok, _converted} = Convert.steps(Repo, [])
    end

    test "with every refusal at once" do
      put!([
        readable("Bad", %{filter: %{"gone" => 1}}),
        readable("reader", %{computed_fields: ["total"]}, @users),
        readable("high", %{limit: 2_147_483_648}, @kinds)
      ])

      assert [%{kind: :denied}, %{kind: :warning}, %{reason: :role_name}, unencodable] =
               refusals()

      assert unencodable == refusal(:unencodable, "high", @kinds, :select)
    end
  end

  describe "steps/2 on a document with several sources" do
    setup do
      put!([readable("reader")], sources: [%{name: "other", kind: "postgres", tables: []}])
    end

    test "refuses without a name and lists them" do
      assert Convert.steps(Repo, []) == {:error, {:several_sources, ["default", "other"]}}
    end

    test "converts the one named and returns its name" do
      assert {:ok, %{source: "default", counts: %{roles: 1}}} =
               Convert.steps(Repo, source_name: "default")

      assert {:ok, %{source: "other", steps: []}} = Convert.steps(Repo, source_name: "other")
    end
  end

  test "a number jsonb rewrites is in the step as it reads back, so the steps run up and down" do
    put!([
      readable("reader", %{columns: ["id"], filter: %{"score" => %{"_eq" => 1.0e30}}}, @kinds)
    ])

    assert {:ok, %{steps: steps}} = Convert.steps(Repo, [])
    permission = {:permission, "reader", @kinds, :select}
    run_native_transition!(steps)
    assert Runner.fetch(Repo, permission)["filter"] == target(steps, permission)["filter"]
    assert {:ok, %{differences: []}} = Compare.run(Repo)

    assert {:ok, :ok} = Repo.transaction(fn -> Runner.run(Repo, steps, :down) end)
    assert Runner.fetch(Repo, permission) == :absent
  end

  describe "steps/2 returns a bounded error" do
    test "without metadata, and for a refused catalog row" do
      Repo.query!("DELETE FROM hdb_catalog.hdb_metadata")
      assert Convert.steps(Repo, []) == {:error, :no_metadata}

      put!([])
      Repo.query!("UPDATE hdb_catalog.hdb_metadata SET id = 2")
      assert {:error, %CatalogError{kind: :unexpected_row_id}} = Convert.steps(Repo, [])
    end

    test "for a failed statement" do
      HasuraFixture.isolate_catalog!(Repo)
      Repo.query!("ALTER TABLE hdb_catalog.hdb_metadata RENAME COLUMN metadata TO secret_marker")
      assert Convert.steps(Repo, []) == {:error, :undefined_column}
    end

    test "and raises for an unknown option" do
      assert_raise ArgumentError, fn -> Convert.steps(Repo, prefix: "authzura") end
    end
  end
end
