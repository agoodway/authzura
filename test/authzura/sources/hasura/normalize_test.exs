defmodule Authzura.Sources.Hasura.NormalizeTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  alias Authzura.HasuraFixture
  alias Authzura.Sources.Hasura.{Normalize, Project}
  alias Authzura.Sources.Hasura.Normalize.Error
  alias Authzura.Sources.Hasura.Normalize.Permission

  @supported Path.expand("../../../fixtures/metadata/supported", __DIR__)
  @cli_sources Path.expand("../../../fixtures/hasura_cli/sources/t1/metadata", __DIR__)

  @url %{"from_env" => "HASURA_GRAPHQL_DATABASE_URL"}
  @conn %{"database_url" => @url}
  @stored_conn %{
    "database_url" => @url,
    "use_prepared_statements" => false,
    "isolation_level" => "read-committed"
  }

  defp doc(extra \\ %{}), do: Map.merge(%{"version" => 3, "sources" => []}, extra)

  defp source(extra \\ %{}) do
    Map.merge(
      %{
        "name" => "default",
        "kind" => "postgres",
        "tables" => [],
        "configuration" => %{"connection_info" => @conn}
      },
      extra
    )
  end

  defp stored_source(extra \\ %{}) do
    Map.merge(
      %{
        "name" => "default",
        "kind" => "postgres",
        "tables" => [],
        "configuration" => %{"connection_info" => @stored_conn}
      },
      extra
    )
  end

  defp with_tables(tables), do: doc(%{"sources" => [source(%{"tables" => tables})]})

  defp normalize!(doc, baseline \\ nil) do
    assert {:ok, normalized} = Normalize.document(doc, baseline)
    normalized
  end

  defp tables!(tables) do
    %{"sources" => [%{"tables" => out}]} = normalize!(with_tables(tables))
    out
  end

  defp table!(table), do: table |> List.wrap() |> tables!() |> hd()

  defp permission!(kind, permission) do
    %{^kind => [%{"permission" => out}]} =
      table!(%{"table" => "t", kind => [%{"role" => "user", "permission" => permission}]})

    out
  end

  defp error!(doc, baseline \\ nil) do
    assert {:error, %Error{} = error} = Normalize.document(doc, baseline)
    error
  end

  describe "parse-side rules" do
    test "bare-string table expands to public" do
      assert [%{"table" => %{"schema" => "public", "name" => "users"}}] =
               tables!([%{"table" => "users"}])

      %{"sources" => [%{"functions" => functions}]} =
        normalize!(doc(%{"sources" => [source(%{"functions" => [%{"function" => "search"}]})]}))

      assert functions == [%{"function" => %{"schema" => "public", "name" => "search"}}]
    end

    test "object identity with null schema expands to public" do
      assert [%{"table" => %{"schema" => "public", "name" => "t"}}] =
               tables!([%{"table" => %{"name" => "t", "schema" => nil}}])
    end

    test "connection_info defaults filled" do
      %{"sources" => [%{"configuration" => config}]} = normalize!(doc(%{"sources" => [source()]}))
      assert config == %{"connection_info" => @stored_conn}
    end

    test "explicit settings are kept, pool connection_lifetime defaults to 600" do
      info =
        Map.merge(@conn, %{
          "use_prepared_statements" => true,
          "isolation_level" => "serializable",
          "pool_settings" => %{"max_connections" => 50, "idle_timeout" => 180, "retries" => nil}
        })

      config = %{"connection_info" => info, "extensions_schema" => "extensions"}

      %{"sources" => [%{"configuration" => out}]} =
        normalize!(doc(%{"sources" => [source(%{"configuration" => config})]}))

      assert out == %{
               "connection_info" => %{
                 "database_url" => @url,
                 "use_prepared_statements" => true,
                 "isolation_level" => "serializable",
                 "pool_settings" => %{
                   "max_connections" => 50,
                   "idle_timeout" => 180,
                   "connection_lifetime" => 600
                 }
               },
               "extensions_schema" => "extensions"
             }
    end

    test "explicit extensions_schema public is omitted" do
      config = %{"connection_info" => @conn, "extensions_schema" => "public"}

      %{"sources" => [%{"configuration" => out}]} =
        normalize!(doc(%{"sources" => [source(%{"configuration" => config})]}))

      assert out == %{"connection_info" => @stored_conn}
    end

    test "kind pg and an absent kind are stored as postgres" do
      %{"sources" => [%{"kind" => "postgres"}]} =
        normalize!(doc(%{"sources" => [source(%{"kind" => "pg"})]}))

      %{"sources" => [%{"kind" => "postgres"}]} =
        normalize!(doc(%{"sources" => [Map.delete(source(), "kind")]}))
    end

    test "update permission keeps check: null, prunes empty set" do
      assert permission!("update_permissions", %{
               "columns" => ["a"],
               "filter" => %{},
               "set" => %{}
             }) ==
               %{"columns" => ["a"], "filter" => %{}, "check" => nil}

      assert permission!("update_permissions", %{
               "columns" => "*",
               "filter" => %{},
               "check" => %{"a" => %{"_eq" => 1}},
               "set" => %{"b" => "x-hasura-user-id"}
             }) == %{
               "columns" => "*",
               "filter" => %{},
               "check" => %{"a" => %{"_eq" => 1}},
               "set" => %{"b" => "x-hasura-user-id"}
             }
    end
  end

  describe "structure check" do
    test "source without database_url is :invalid with its path" do
      config = %{"connection_info" => %{"isolation_level" => "read-committed"}}
      error = error!(doc(%{"sources" => [source(%{"configuration" => config})]}))

      assert %Error{kind: :invalid, side: :candidate} = error

      assert error.path == [
               "sources",
               "default",
               "configuration",
               "connection_info",
               "database_url"
             ]

      assert Exception.message(error) =~
               "sources.default.configuration.connection_info.database_url"
    end

    test "a permission missing filter is :invalid with its path" do
      tables = [
        %{
          "table" => "t",
          "select_permissions" => [%{"role" => "user", "permission" => %{"columns" => []}}]
        }
      ]

      error = error!(with_tables(tables))

      assert error.kind == :invalid

      assert error.path == [
               "sources",
               "default",
               "tables",
               "public.t",
               "select_permissions",
               "user",
               "permission",
               "filter"
             ]
    end

    test "insert check is required and null is not accepted" do
      tables = [
        %{
          "table" => "t",
          "insert_permissions" => [%{"role" => "user", "permission" => %{"check" => nil}}]
        }
      ]

      assert %Error{kind: :invalid} = error!(with_tables(tables))
    end

    test "duplicate roles in one permission list are :invalid" do
      perm = %{"role" => "user", "permission" => %{"columns" => [], "filter" => %{}}}
      error = error!(with_tables([%{"table" => "t", "select_permissions" => [perm, perm]}]))
      assert error.path == ["sources", "default", "tables", "public.t", "select_permissions"]
    end

    test "unexpected table keys are :invalid" do
      assert %Error{kind: :invalid, path: ["sources", "default", "tables", "public.t"]} =
               error!(with_tables([%{"table" => "t", "select_permission" => []}]))
    end

    test "array-form function identifier is :invalid" do
      sources = [source(%{"functions" => [%{"function" => ["test1", "test2"]}]})]
      assert %Error{kind: :invalid} = error!(doc(%{"sources" => sources}))
    end

    test "version other than 3 is :invalid" do
      assert %Error{kind: :invalid, path: ["version"]} = error!(doc(%{"version" => 2}))
      assert %Error{kind: :invalid, path: ["version"]} = error!(Map.delete(doc(), "version"))
    end

    test "duplicate inherited role names are :invalid" do
      role = %{"role_name" => "a", "role_set" => ["b"]}

      assert %Error{kind: :invalid, path: ["inherited_roles"]} =
               error!(doc(%{"inherited_roles" => [role, role]}))
    end

    test "message never contains values" do
      config = %{"connection_info" => %{"database_url" => 42}}
      error = error!(doc(%{"sources" => [source(%{"configuration" => config})]}))
      refute Exception.message(error) =~ "42"
    end
  end

  describe "top level" do
    test "sources: [] is kept" do
      assert normalize!(doc()) == %{"version" => 3, "sources" => []}
    end

    test "absent sources is stored as []" do
      assert normalize!(%{"version" => 3}) == %{"version" => 3, "sources" => []}
    end

    test "empty sections are dropped" do
      empties = %{
        "backend_configs" => %{},
        "allowlist" => [],
        "cron_triggers" => [],
        "graphql_schema_introspection" => %{"disabled_for_roles" => []},
        "remote_schemas" => [],
        "query_collections" => [],
        "rest_endpoints" => [],
        "network" => %{},
        "opentelemetry" => %{},
        "api_limits" => %{},
        "metrics_config" => %{
          "analyze_query_variables" => false,
          "analyze_response_body" => false
        },
        "inherited_roles" => [],
        "actions" => [],
        "custom_types" => %{"objects" => [], "scalars" => nil}
      }

      assert normalize!(doc(empties)) == doc()

      assert normalize!(
               doc(%{
                 "api_limits" => %{"disabled" => false},
                 "network" => %{"tls_allowlist" => []}
               })
             ) == doc()
    end

    test "actions and custom_types pass through" do
      actions = [
        %{"name" => "act", "definition" => %{"handler" => "http://h", "kind" => "synchronous"}}
      ]

      custom_types = %{
        "objects" => [%{"name" => "Out", "fields" => [%{"name" => "id", "type" => "Int"}]}]
      }

      input =
        doc(%{"actions" => actions, "custom_types" => custom_types, "__skipped_actions" => true})

      assert normalize!(input) == input
    end

    test "inherited_roles sorted by role_name" do
      roles = [
        %{"role_name" => "b", "role_set" => ["x", "y", "x"]},
        %{"role_name" => "a", "role_set" => ["z"]}
      ]

      assert normalize!(doc(%{"inherited_roles" => roles}))["inherited_roles"] == [
               %{"role_name" => "a", "role_set" => ["z"]},
               %{"role_name" => "b", "role_set" => ["x", "y"]}
             ]
    end
  end

  describe "unsupported sections" do
    test "non-empty unsupported section refuses" do
      table = fn key -> with_tables([%{"table" => "orders", key => [%{"name" => "x"}]}]) end

      cases = [
        {doc(%{"cron_triggers" => [%{"name" => "c"}]}), ["cron_triggers"]},
        {doc(%{"remote_schemas" => [%{"name" => "r"}]}), ["remote_schemas"]},
        {doc(%{"rest_endpoints" => [%{"name" => "e"}]}), ["rest_endpoints"]},
        {doc(%{"api_limits" => %{"disabled" => true}}), ["api_limits"]},
        {doc(%{"graphql_schema_introspection" => %{"disabled_for_roles" => ["a"]}}),
         ["graphql_schema_introspection"]},
        {table.("event_triggers"),
         ["sources", "default", "tables", "public.orders", "event_triggers"]},
        {table.("remote_relationships"),
         ["sources", "default", "tables", "public.orders", "remote_relationships"]},
        {doc(%{"sources" => [source(%{"native_queries" => [%{"root_field_name" => "q"}]})]}),
         ["sources", "default", "native_queries"]},
        {doc(%{"sources" => [source(%{"query_tags" => %{"disabled" => false}})]}),
         ["sources", "default", "query_tags"]},
        {doc(%{"sources" => [source(%{"kind" => "mssql"})]}), ["sources", "default", "kind"]}
      ]

      for {input, path} <- cases do
        error = error!(input)
        assert %Error{kind: :unsupported_section, side: :candidate} = error
        assert error.path == path
        assert Exception.message(error) =~ Enum.join(path, ".")
      end
    end

    test "stored-side unsupported section refuses with side: :stored" do
      baseline = doc(%{"cron_triggers" => [%{"name" => "nightly"}]})

      assert %Error{kind: :unsupported_section, side: :stored, path: ["cron_triggers"]} =
               error!(doc(), baseline)

      assert Exception.message(error!(doc(), baseline)) =~ "stored"
    end

    test "a supported baseline does not affect the result" do
      baseline = doc(%{"sources" => [stored_source()]})
      assert normalize!(doc(), baseline) == doc()
    end
  end

  # The engine stores its `HashSet`s in hash order; the metadata apply parity
  # suite checks these orders against Hasura v2.51.6.
  describe "hash-ordered sets" do
    test "root fields keep the stored order of the same members" do
      select = fn fields ->
        [
          %{
            "role" => "user",
            "permission" => %{"columns" => "*", "filter" => %{}, "query_root_fields" => fields}
          }
        ]
      end

      table = fn fields -> %{"table" => "t", "select_permissions" => select.(fields)} end
      candidate = with_tables([table.(["select", "select_by_pk"])])

      stored =
        doc(%{
          "sources" => [
            stored_source(%{
              "tables" => [
                %{
                  "table" => %{"schema" => "public", "name" => "t"},
                  "select_permissions" => select.(["select_by_pk", "select"])
                }
              ]
            })
          ]
        })

      fields = fn normalized ->
        %{"sources" => [%{"tables" => [%{"select_permissions" => [%{"permission" => p}]}]}]} =
          normalized

        p["query_root_fields"]
      end

      assert fields.(normalize!(candidate, stored)) == ["select_by_pk", "select"]

      changed = with_tables([table.(["select_aggregate", "select_by_pk", "select"])])

      assert fields.(normalize!(changed, stored)) == [
               "select",
               "select_aggregate",
               "select_by_pk"
             ]
    end

    test "root fields are stored in the engine's hash order" do
      permission = %{
        "columns" => "*",
        "filter" => %{},
        "query_root_fields" => ["select_by_pk", "select_aggregate", "select"],
        "subscription_root_fields" => [
          "select_by_pk",
          "select_aggregate",
          "select_stream",
          "select"
        ]
      }

      assert %{
               "query_root_fields" => ["select", "select_aggregate", "select_by_pk"],
               "subscription_root_fields" => [
                 "select",
                 "select_stream",
                 "select_aggregate",
                 "select_by_pk"
               ]
             } = permission!("select_permissions", permission)
    end

    test "a role_set keeps the stored order of the same set" do
      candidate =
        doc(%{"inherited_roles" => [%{"role_name" => "staff", "role_set" => ["user", "editor"]}]})

      baseline =
        doc(%{"inherited_roles" => [%{"role_name" => "staff", "role_set" => ["editor", "user"]}]})

      assert [%{"role_set" => ["editor", "user"]}] =
               normalize!(candidate, baseline)["inherited_roles"]
    end

    test "a role_set that differs from the stored one keeps input order" do
      candidate =
        doc(%{
          "inherited_roles" => [
            %{"role_name" => "staff", "role_set" => ["user", "editor", "user"]}
          ]
        })

      baseline =
        doc(%{"inherited_roles" => [%{"role_name" => "staff", "role_set" => ["admin", "user"]}]})

      assert [%{"role_set" => ["user", "editor"]}] =
               normalize!(candidate, baseline)["inherited_roles"]
    end

    test "a connection_set keeps the stored order of the same members" do
      member = fn name -> %{"name" => name, "connection_info" => @conn} end

      configuration = %{
        "connection_info" => @conn,
        "connection_set" => [member.("a"), member.("b")]
      }

      candidate = doc(%{"sources" => [source(%{"configuration" => configuration})]})

      stored =
        update_in(
          normalize!(candidate),
          ["sources", Access.at(0), "configuration", "connection_set"],
          &Enum.reverse/1
        )

      assert %{
               "sources" => [
                 %{"configuration" => %{"connection_set" => [%{"name" => "b"}, %{"name" => "a"}]}}
               ]
             } =
               normalize!(candidate, stored)
    end
  end

  describe "sorting" do
    test "tables sorted by {schema, name}" do
      tables =
        tables!([
          %{"table" => "b"},
          %{"table" => %{"schema" => "a", "name" => "z"}},
          %{"table" => "a"}
        ])

      assert Enum.map(tables, & &1["table"]) == [
               %{"schema" => "a", "name" => "z"},
               %{"schema" => "public", "name" => "a"},
               %{"schema" => "public", "name" => "b"}
             ]
    end

    test "a later duplicate table replaces an earlier one" do
      assert [%{"is_enum" => true}] =
               tables!([%{"table" => "t"}, %{"table" => "t", "is_enum" => true}])
    end

    test "sources sorted with default first" do
      sources = [
        source(%{"name" => "b"}),
        source(%{"name" => "default"}),
        source(%{"name" => "a"})
      ]

      assert Enum.map(normalize!(doc(%{"sources" => sources}))["sources"], & &1["name"]) == [
               "default",
               "a",
               "b"
             ]
    end

    test "permissions, relationships and computed fields sorted by role or name" do
      perm = fn role -> %{"role" => role, "permission" => %{"filter" => %{}}} end
      rel = fn name -> %{"name" => name, "using" => %{"foreign_key_constraint_on" => "c"}} end
      cf = fn name -> %{"name" => name, "definition" => %{"function" => "f"}} end

      out =
        table!(%{
          "table" => "t",
          "delete_permissions" => [perm.("z"), perm.("a")],
          "object_relationships" => [rel.("y"), rel.("b")],
          "computed_fields" => [cf.("q"), cf.("c")]
        })

      assert Enum.map(out["delete_permissions"], & &1["role"]) == ["a", "z"]
      assert Enum.map(out["object_relationships"], & &1["name"]) == ["b", "y"]
      assert Enum.map(out["computed_fields"], & &1["name"]) == ["c", "q"]
    end
  end

  describe "sources" do
    test "functions and customization only when non-empty" do
      %{"sources" => [out]} =
        normalize!(
          doc(%{
            "sources" => [
              source(%{"functions" => [], "customization" => %{"root_fields" => nil}})
            ]
          })
        )

      assert Map.keys(out) |> Enum.sort() == ["configuration", "kind", "name", "tables"]
    end

    test "customization drops null names and keeps the rest" do
      customization = %{
        "type_names" => nil,
        "root_fields" => %{"suffix" => nil, "prefix" => nil, "namespace" => "mynamespace"}
      }

      %{"sources" => [out]} =
        normalize!(doc(%{"sources" => [source(%{"customization" => customization})]}))

      assert out["customization"] == %{"root_fields" => %{"namespace" => "mynamespace"}}
    end
  end

  describe "tables" do
    test "is_enum kept only when true, empty configuration dropped" do
      assert table!(%{"table" => "t", "is_enum" => false, "configuration" => %{}}) == %{
               "table" => %{"schema" => "public", "name" => "t"}
             }

      config = %{
        "custom_root_fields" => %{},
        "column_config" => %{},
        "custom_column_names" => %{}
      }

      assert table!(%{"table" => "t", "is_enum" => true, "configuration" => config})["is_enum"] ==
               true

      refute Map.has_key?(table!(%{"table" => "t", "configuration" => config}), "configuration")
    end

    test "configuration merges custom_column_names into column_config" do
      config = %{
        "custom_name" => "things",
        "custom_column_names" => %{"A B" => "A_B"},
        "column_config" => %{"c" => %{"comment" => "note"}},
        "custom_root_fields" => %{"select" => "list_things", "insert" => nil}
      }

      assert table!(%{"table" => "t", "configuration" => config})["configuration"] == %{
               "custom_name" => "things",
               "custom_root_fields" => %{"select" => "list_things"},
               "custom_column_names" => %{"A B" => "A_B"},
               "column_config" => %{
                 "A B" => %{"custom_name" => "A_B"},
                 "c" => %{"comment" => "note"}
               }
             }
    end

    test "empty relationship and permission lists are dropped" do
      assert table!(%{
               "table" => "t",
               "object_relationships" => [],
               "array_relationships" => nil,
               "computed_fields" => [],
               "select_permissions" => [],
               "event_triggers" => [],
               "remote_relationships" => []
             }) == %{"table" => %{"schema" => "public", "name" => "t"}}
    end

    test "foreign key columns collapse to column when single" do
      rels = [
        %{"name" => "a", "using" => %{"foreign_key_constraint_on" => ["x"]}},
        %{
          "name" => "b",
          "using" => %{"foreign_key_constraint_on" => %{"table" => "o", "columns" => ["y"]}}
        },
        %{"name" => "c", "using" => %{"foreign_key_constraint_on" => ["x", "y"]}}
      ]

      arrays = [
        %{
          "name" => "d",
          "using" => %{"foreign_key_constraint_on" => %{"table" => "o", "column" => "z"}}
        }
      ]

      out =
        table!(%{"table" => "t", "object_relationships" => rels, "array_relationships" => arrays})

      assert Enum.map(out["object_relationships"], & &1["using"]["foreign_key_constraint_on"]) ==
               [
                 "x",
                 %{"table" => %{"schema" => "public", "name" => "o"}, "column" => "y"},
                 ["x", "y"]
               ]

      assert [%{"using" => %{"foreign_key_constraint_on" => %{"column" => "z"}}}] =
               out["array_relationships"]
    end

    test "manual configuration stores insertion_order null" do
      using = %{
        "manual_configuration" => %{"remote_table" => "o", "column_mapping" => %{"a" => "b"}}
      }

      out =
        table!(%{
          "table" => "t",
          "array_relationships" => [%{"name" => "r", "using" => using, "comment" => nil}]
        })

      assert out["array_relationships"] == [
               %{
                 "name" => "r",
                 "using" => %{
                   "manual_configuration" => %{
                     "remote_table" => %{"schema" => "public", "name" => "o"},
                     "column_mapping" => %{"a" => "b"},
                     "insertion_order" => nil
                   }
                 }
               }
             ]
    end

    test "computed field comment kept only when set" do
      fields = [
        %{
          "name" => "f",
          "definition" => %{"function" => "fn", "table_argument" => nil},
          "comment" => nil
        }
      ]

      assert table!(%{"table" => "t", "computed_fields" => fields})["computed_fields"] == [
               %{
                 "name" => "f",
                 "definition" => %{"function" => %{"schema" => "public", "name" => "fn"}}
               }
             ]
    end
  end

  describe "permissions" do
    test "empty select_permissions is dropped" do
      refute Map.has_key?(
               table!(%{"table" => "t", "select_permissions" => []}),
               "select_permissions"
             )
    end

    test "allow_aggregations false is dropped, true kept" do
      base = %{"columns" => ["a"], "filter" => %{}}
      assert permission!("select_permissions", Map.put(base, "allow_aggregations", false)) == base

      assert permission!("select_permissions", Map.put(base, "allow_aggregations", true)) ==
               Map.put(base, "allow_aggregations", true)
    end

    test "select keeps limit and root fields when present, computed_fields when non-empty" do
      input = %{
        "columns" => "*",
        "filter" => %{},
        "computed_fields" => [],
        "limit" => 10,
        "query_root_fields" => [],
        "subscription_root_fields" => ["select", "select_stream", "select"]
      }

      assert permission!("select_permissions", input) == %{
               "columns" => "*",
               "filter" => %{},
               "limit" => 10,
               "query_root_fields" => [],
               "subscription_root_fields" => ["select", "select_stream"]
             }

      assert %{"computed_fields" => ["c"]} =
               permission!("select_permissions", %{
                 "columns" => [],
                 "filter" => %{},
                 "computed_fields" => ["c"]
               })
    end

    test "backend_only false is dropped, insert set and columns kept" do
      input = %{"check" => %{}, "backend_only" => false, "set" => %{"a" => 1}, "columns" => ["a"]}

      assert permission!("insert_permissions", input) == %{
               "check" => %{},
               "set" => %{"a" => 1},
               "columns" => ["a"]
             }

      assert permission!("delete_permissions", %{"filter" => %{}, "backend_only" => true}) ==
               %{"filter" => %{}, "backend_only" => true}
    end

    test "comment dropped when absent" do
      perm = %{"role" => "user", "permission" => %{"filter" => %{}}, "comment" => nil}

      assert [%{"role" => "user"} = out] =
               table!(%{"table" => "t", "delete_permissions" => [perm]})["delete_permissions"]

      refute Map.has_key?(out, "comment")
    end

    test "validate_input defaults are stored" do
      input = %{
        "filter" => %{},
        "validate_input" => %{"type" => "http", "definition" => %{"url" => "http://v"}}
      }

      assert permission!("delete_permissions", input)["validate_input"] == %{
               "type" => "http",
               "definition" => %{
                 "url" => "http://v",
                 "headers" => [],
                 "timeout" => 10,
                 "forward_client_headers" => false
               }
             }
    end

    test "boolean expressions are re-serialized the engine's way" do
      filter = %{
        "$or" => [%{"a" => %{"_eq" => 1}}, %{"$not" => %{"b" => %{"_is_null" => true}}}],
        "rel" => %{"$and" => [%{"c" => %{"_eq" => "X-Hasura-User-Id"}}]},
        "_exists" => %{"_table" => "other", "_where" => %{"$and" => []}}
      }

      assert permission!("delete_permissions", %{"filter" => filter})["filter"] == %{
               "_or" => [%{"a" => %{"_eq" => 1}}, %{"_not" => %{"b" => %{"_is_null" => true}}}],
               "rel" => %{"$and" => [%{"c" => %{"_eq" => "X-Hasura-User-Id"}}]},
               "_exists" => %{
                 "_table" => %{"schema" => "public", "name" => "other"},
                 "_where" => %{"_and" => []}
               }
             }
    end

    test "terms sharing a key are stored under _and" do
      filter = %{"$and" => [%{"a" => %{"_eq" => 1}}], "_and" => [%{"b" => %{"_eq" => 2}}]}

      assert permission!("delete_permissions", %{"filter" => filter})["filter"] == %{
               "_and" => [
                 %{"_and" => [%{"a" => %{"_eq" => 1}}]},
                 %{"_and" => [%{"b" => %{"_eq" => 2}}]}
               ]
             }
    end
  end

  describe "functions" do
    test "configuration, permissions and comment dropped when empty" do
      functions = [
        %{
          "function" => "f",
          "configuration" => %{"custom_root_fields" => %{}},
          "permissions" => [],
          "comment" => nil
        },
        %{
          "function" => %{"schema" => "s", "name" => "g"},
          "configuration" => %{"exposed_as" => "mutation", "session_argument" => "hasura_session"},
          "permissions" => [%{"role" => "user"}],
          "comment" => "doc"
        }
      ]

      %{"sources" => [%{"functions" => out}]} =
        normalize!(doc(%{"sources" => [source(%{"functions" => functions})]}))

      assert out == [
               %{"function" => %{"schema" => "public", "name" => "f"}},
               %{
                 "function" => %{"schema" => "s", "name" => "g"},
                 "configuration" => %{
                   "exposed_as" => "mutation",
                   "session_argument" => "hasura_session",
                   "custom_root_fields" => %{}
                 },
                 "permissions" => [%{"role" => "user"}],
                 "comment" => "doc"
               }
             ]
    end
  end

  describe "fixtures" do
    test "supported fixture normalizes to want.json" do
      assert {:ok, read} = Project.read(Path.join(@supported, "metadata"))
      want = @supported |> Path.join("want.json") |> HasuraFixture.read_json!()
      assert normalize!(read) == want
    end

    test "upstream sources/t1 refuses" do
      assert {:ok, read} = Project.read(@cli_sources)
      assert %Error{kind: :unsupported_section, path: ["sources", "s1", section]} = error!(read)

      assert section in [
               "native_queries",
               "stored_procedures",
               "logical_models",
               "query_tags",
               "health_check"
             ]

      without_s1 = read |> Map.update!("sources", &tl/1) |> Map.put("version", 3)

      assert %Error{kind: :invalid, path: ["sources", "s 3", "functions" | _]} =
               error!(without_s1)
    end
  end

  describe "idempotent" do
    setup do
      {:ok, read} = Project.read(Path.join(@supported, "metadata"))
      %{read: read}
    end

    # The engine's parse and serialize is not a fixed point for a pool
    # `connection_lifetime: 0` or a `column_config` of only empty entries
    # (see the two regression tests below), so the generated documents
    # exclude both: the fixture holds neither and shuffling adds neither.
    property "normalizing a normalized document returns it unchanged", %{read: read} do
      refute engine_non_fixed_point?(read)

      check all(seed <- integer()) do
        shuffled = shuffle(read, seed)
        refute engine_non_fixed_point?(shuffled)
        assert {:ok, normalized} = Normalize.document(shuffled, nil)
        assert {:ok, ^normalized} = Normalize.document(normalized, nil)
        assert normalized == normalize!(read)
      end
    end

    test "connection_lifetime 0 is not a fixed point, as in the engine" do
      info = Map.put(@conn, "pool_settings", %{"connection_lifetime" => 0})
      input = doc(%{"sources" => [source(%{"configuration" => %{"connection_info" => info}})]})

      first = normalize!(input)
      assert pool_settings(first) == %{}
      assert pool_settings(normalize!(first)) == %{"connection_lifetime" => 600}
    end

    test "column_config of only empty entries is not a fixed point, as in the engine" do
      input =
        with_tables([%{"table" => "t", "configuration" => %{"column_config" => %{"id" => %{}}}}])

      %{"sources" => [%{"tables" => [first_table]}]} = first = normalize!(input)

      assert first_table["configuration"] == %{
               "custom_root_fields" => %{},
               "custom_column_names" => %{},
               "column_config" => %{}
             }

      %{"sources" => [%{"tables" => [second_table]}]} = normalize!(first)
      refute Map.has_key?(second_table, "configuration")
    end
  end

  defp pool_settings(%{"sources" => [%{"configuration" => config}]}),
    do: config["connection_info"]["pool_settings"]

  # True when a document holds one of the engine's non-fixed-point inputs.
  defp engine_non_fixed_point?(doc) do
    Enum.any?(doc["sources"], fn source ->
      lifetime_zero? =
        get_in(source, [
          "configuration",
          "connection_info",
          "pool_settings",
          "connection_lifetime"
        ]) ==
          0

      lifetime_zero? or Enum.any?(source["tables"], &empty_column_config?/1)
    end)
  end

  defp empty_column_config?(table) do
    case get_in(table, ["configuration", "column_config"]) do
      %{} = config -> Enum.any?(config, fn {_column, entry} -> entry in [%{}, nil] end)
      _ -> false
    end
  end

  describe "keys no parser reads" do
    @select %{"columns" => ["id"], "filter" => %{}}

    defp with_select(permission),
      do:
        with_tables([
          %{
            "table" => "t",
            "select_permissions" => [%{"role" => "user", "permission" => permission}]
          }
        ])

    for {place, key} <- [
          {"a select permission", "chekc"},
          {"a select permission", "limt"},
          {"a select permission", "backend_onyl"}
        ] do
      test "#{key} in #{place} refuses, naming the place and not the key" do
        error = error!(with_select(Map.put(@select, unquote(key), "marker_value")))

        assert error.kind == :invalid

        assert error.path == [
                 "sources",
                 "default",
                 "tables",
                 "public.t",
                 "select_permissions",
                 "user",
                 "permission"
               ]

        refute Exception.message(error) =~ unquote(key)
        refute Exception.message(error) =~ "marker_value"
      end
    end

    test "an atom key refuses, in a permission and in a filter" do
      error = error!(with_select(Map.put(@select, :query_root_fields, [])))

      assert error.path == [
               "sources",
               "default",
               "tables",
               "public.t",
               "select_permissions",
               "user",
               "permission"
             ]

      error = error!(with_select(%{@select | "filter" => %{"id" => %{_eq: 1}}}))

      assert error.path == [
               "sources",
               "default",
               "tables",
               "public.t",
               "select_permissions",
               "user",
               "permission",
               "filter",
               "id"
             ]

      assert Exception.message(error) =~ "keys must be strings"
    end

    test "refuses an unknown key in a relationship, a computed field, a configuration and a function" do
      relationship = %{
        "name" => "r",
        "using" => %{"foreign_key_constraint_on" => "r_id"},
        "usng" => 1
      }

      for {entry, label} <- [
            {%{"table" => "t", "object_relationships" => [relationship]},
             "object_relationships.r"},
            {%{"table" => "t", "configuration" => %{"custom_nam" => "x"}}, "configuration"},
            {%{
               "table" => "t",
               "computed_fields" => [
                 %{"name" => "c", "definition" => %{"function" => "f", "tabel" => "t"}}
               ]
             }, "computed_fields.c"}
          ] do
        error = error!(with_tables([entry]))
        assert Enum.join(error.path, ".") =~ "tables.public.t.#{label}"
      end

      function = %{"function" => "f", "permissions" => [%{"role" => "user", "rol" => 1}]}
      error = error!(doc(%{"sources" => [source(%{"functions" => [function]})]}))
      assert error.path == ["sources", "default", "functions", "public.f", "permissions", "0"]
    end

    test "refuses an unknown key in a source, its customization, its connection and the document" do
      for {changed, path} <- [
            {source(%{"tabels" => []}), ["sources", "default"]},
            {source(%{"customization" => %{"root_field" => %{}}}),
             ["sources", "default", "customization"]},
            {source(%{"configuration" => %{"connection_info" => @conn, "pool" => 1}}),
             ["sources", "default", "configuration"]},
            {source(%{
               "configuration" => %{"connection_info" => Map.put(@conn, "pool_setings", %{})}
             }), ["sources", "default", "configuration", "connection_info"]}
          ] do
        assert error!(doc(%{"sources" => [changed]})).path == path
      end

      assert error!(doc(%{"inherited_role" => []})).path == []

      assert error!(
               doc(%{
                 "inherited_roles" => [%{"role_name" => "a", "role_set" => ["b"], "roles" => []}]
               })
             ).path == ["inherited_roles"]
    end

    test "refuses an unknown key in a credential object and a certificate variable" do
      info = fn extra -> %{"connection_info" => Map.merge(@conn, extra)} end

      for {extra, label} <- [
            {%{"database_url" => %{"from_env" => "URL", "from_envv" => "x"}}, "database_url"},
            {%{
               "database_url" => %{
                 "connection_parameters" => %{
                   "host" => "h",
                   "username" => "u",
                   "port" => 1,
                   "database" => "d",
                   "passwrd" => "x"
                 }
               }
             }, "connection_parameters"},
            {%{
               "ssl_configuration" => %{
                 "sslmode" => "require",
                 "sslcert" => %{"from_env" => "C", "from_envv" => "x"}
               }
             }, "a certificate"}
          ] do
        error = error!(doc(%{"sources" => [source(%{"configuration" => info.(extra)})]}))
        assert error.path == ["sources", "default", "configuration", "connection_info"], label
        refute Exception.message(error) =~ "passwrd"
      end
    end

    test "refuses an unknown key in a custom root field object" do
      entry = %{
        "table" => "t",
        "configuration" => %{
          "custom_root_fields" => %{"select" => %{"name" => "t_all", "commnt" => "x"}}
        }
      }

      error = error!(with_tables([entry]))
      assert Enum.join(error.path, ".") =~ "tables.public.t.configuration"
      refute Exception.message(error) =~ "commnt"
    end

    test "every key the permission key table lists is read by a parser" do
      http = %{
        "type" => "http",
        "definition" => %{"url" => "http://v", "headers" => [], "timeout" => 5}
      }

      values = %{
        "columns" => ["id"],
        "filter" => %{"id" => %{"_eq" => 1}},
        "check" => %{"id" => %{"_eq" => 1}},
        "set" => %{"id" => 1},
        "limit" => 5,
        "allow_aggregations" => true,
        "computed_fields" => ["c"],
        "query_root_fields" => ["select"],
        "subscription_root_fields" => ["select"],
        "backend_only" => true,
        "validate_input" => http
      }

      for {operation, keys} <- Permission.keys() do
        permission = Map.new(keys, &{&1, Map.fetch!(values, &1)})
        kind = Atom.to_string(operation) <> "_permissions"
        entry = %{"table" => "t", kind => [%{"role" => "user", "permission" => permission}]}

        assert %{^kind => [%{"permission" => read}]} = table!(entry)
        assert Map.keys(read) |> Enum.sort() == Enum.sort(keys), kind
      end
    end

    test "accepts every key Hasura defines for these objects" do
      table = %{
        "table" => %{"schema" => "public", "name" => "t"},
        "is_enum" => false,
        "configuration" => %{
          "custom_root_fields" => %{"select" => "t_all"},
          "custom_column_names" => %{"id" => "ident"},
          "column_config" => %{"id" => %{"custom_name" => "ident", "comment" => "c"}},
          "custom_name" => "T",
          "comment" => "c"
        },
        "object_relationships" => [
          %{"name" => "o", "comment" => "c", "using" => %{"foreign_key_constraint_on" => "o_id"}},
          %{
            "name" => "m",
            "using" => %{
              "manual_configuration" => %{
                "remote_table" => "u",
                "column_mapping" => %{"id" => "id"},
                "insertion_order" => "before_parent"
              }
            }
          }
        ],
        "array_relationships" => [
          %{
            "name" => "a",
            "using" => %{
              "foreign_key_constraint_on" => %{"table" => "u", "columns" => ["t_id"]}
            }
          }
        ],
        "computed_fields" => [
          %{
            "name" => "c",
            "comment" => "c",
            "definition" => %{
              "function" => "f",
              "table_argument" => "t",
              "session_argument" => "s"
            }
          }
        ],
        "insert_permissions" => [
          %{
            "role" => "r",
            "comment" => "c",
            "permission" => %{
              "check" => %{
                "_exists" => %{
                  "_table" => %{"schema" => "public", "name" => "u"},
                  "_where" => %{}
                }
              },
              "set" => %{"a" => "b"},
              "columns" => "*",
              "backend_only" => true,
              "validate_input" => %{
                "type" => "http",
                "definition" => %{
                  "url" => "u",
                  "headers" => [
                    %{"name" => "n", "value" => "v"},
                    %{"name" => "n", "value_from_env" => "E"}
                  ],
                  "timeout" => 1,
                  "forward_client_headers" => true
                }
              }
            }
          }
        ],
        "select_permissions" => [
          %{
            "role" => "r",
            "permission" => %{
              "columns" => ["id"],
              "filter" => %{},
              "limit" => 1,
              "allow_aggregations" => true,
              "computed_fields" => ["c"],
              "query_root_fields" => ["select"],
              "subscription_root_fields" => ["select"]
            }
          }
        ],
        "update_permissions" => [
          %{
            "role" => "r",
            "permission" => %{
              "columns" => ["id"],
              "filter" => %{},
              "check" => %{},
              "set" => %{},
              "backend_only" => false
            }
          }
        ],
        "delete_permissions" => [
          %{"role" => "r", "permission" => %{"filter" => %{}, "backend_only" => false}}
        ]
      }

      function = %{
        "function" => "f",
        "comment" => "c",
        "configuration" => %{
          "session_argument" => "s",
          "exposed_as" => "query",
          "custom_name" => "F",
          "custom_root_fields" => %{"function" => "F", "function_aggregate" => "FA"}
        },
        "permissions" => [%{"role" => "r"}]
      }

      source =
        source(%{
          "tables" => [table],
          "functions" => [function],
          "customization" => %{
            "root_fields" => %{"namespace" => "n", "prefix" => "p", "suffix" => "s"},
            "type_names" => %{"prefix" => "p", "suffix" => "s"},
            "naming_convention" => "hasura-default"
          },
          "configuration" => %{
            "connection_info" => %{
              "database_url" => @url,
              "use_prepared_statements" => true,
              "isolation_level" => "read-committed",
              "pool_settings" => %{
                "max_connections" => 1,
                "total_max_connections" => 1,
                "idle_timeout" => 1,
                "retries" => 1,
                "pool_timeout" => 1,
                "connection_lifetime" => 1
              },
              "ssl_configuration" => %{"sslmode" => "require", "sslcert" => %{"from_env" => "E"}}
            },
            "extensions_schema" => "ext",
            "connection_template" => %{"version" => 1, "template" => "t"}
          }
        })

      document =
        doc(%{
          "sources" => [source],
          "inherited_roles" => [%{"role_name" => "x", "role_set" => ["r"]}]
        })

      assert :ok = Normalize.known_keys(document, :candidate)
    end
  end

  # Shuffles every list whose order the engine does not keep.
  defp shuffle(doc, seed) do
    :rand.seed(:exsss, {seed, seed, seed})

    Map.update!(doc, "sources", fn sources ->
      sources |> Enum.map(&shuffle_source/1) |> Enum.shuffle()
    end)
  end

  defp shuffle_source(source) do
    source
    |> Map.update("tables", [], fn tables ->
      tables |> Enum.map(&shuffle_table/1) |> Enum.shuffle()
    end)
    |> Map.update("functions", [], &Enum.shuffle/1)
  end

  defp shuffle_table(table) do
    ~w(object_relationships array_relationships computed_fields insert_permissions select_permissions
       update_permissions delete_permissions)
    |> Enum.reduce(table, fn key, acc -> Map.update(acc, key, [], &Enum.shuffle/1) end)
  end

  describe "an object name with a key it does not read" do
    defp typo, do: %{"name" => "users", "shcema" => "audit"}

    defp typo_tables do
      [
        {"a table", [%{"table" => typo()}]},
        {"a manual relationship's remote_table",
         [
           %{
             "table" => "t",
             "object_relationships" => [
               %{
                 "name" => "r",
                 "using" => %{
                   "manual_configuration" => %{
                     "remote_table" => typo(),
                     "column_mapping" => %{"a" => "b"}
                   }
                 }
               }
             ]
           }
         ]},
        {"a foreign key's table",
         [
           %{
             "table" => "t",
             "array_relationships" => [
               %{
                 "name" => "r",
                 "using" => %{
                   "foreign_key_constraint_on" => %{"table" => typo(), "column" => "c"}
                 }
               }
             ]
           }
         ]},
        {"a computed field's function",
         [
           %{
             "table" => "t",
             "computed_fields" => [%{"name" => "c", "definition" => %{"function" => typo()}}]
           }
         ]},
        {"an _exists table",
         [
           %{
             "table" => "t",
             "select_permissions" => [
               %{
                 "role" => "user",
                 "permission" => %{
                   "columns" => ["id"],
                   "filter" => %{"_exists" => %{"_table" => typo(), "_where" => %{}}}
                 }
               }
             ]
           }
         ]}
      ]
    end

    test "every place refuses, naming the place and not the key" do
      for {place, tables} <- typo_tables() do
        error = error!(with_tables(tables))
        assert error.kind == :invalid, place
        assert error.path != [], place
        refute Exception.message(error) =~ "shcema", place
        refute Exception.message(error) =~ "audit", place
      end
    end

    test "a function refuses" do
      function = %{"function" => typo()}
      error = error!(doc(%{"sources" => [source(%{"functions" => [function]})]}))
      assert error.kind == :invalid
      refute Exception.message(error) =~ "shcema"
    end

    test "schema and name alone still read" do
      assert [%{"table" => %{"schema" => "audit", "name" => "users"}}] =
               tables!([%{"table" => %{"schema" => "audit", "name" => "users"}}])
    end
  end
end
