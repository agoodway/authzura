defmodule Authzura.Sources.Hasura.DumpTest do
  use Authzura.CommittedCase

  import Authzura.HasuraFixture, only: [put_file!: 3]

  alias Authzura.HasuraFixture
  alias Authzura.Sources.Hasura.{Catalog, Dump, Normalize}

  @moduletag :tmp_dir

  @secret "hunter2"
  @inline_url "postgres://app:#{@secret}@db/app"
  @by_env %{"from_env" => "DATABASE_URL"}
  @parameters %{"host" => "db", "port" => 5432, "username" => "app", "database" => "app"}

  setup do
    HasuraFixture.isolate_catalog!(Repo)
  end

  defp document do
    HasuraFixture.metadata(
      [
        %{
          table: {"public", "users"},
          select_permissions: HasuraFixture.select_permissions("viewer", ["name", "id"])
        },
        %{table: {"audit", "entries"}}
      ],
      functions: [HasuraFixture.function_grants({"public", "search"}, ["viewer", "editor"])]
    )
  end

  # `document/0` with its source passed through `fun`.
  defp with_source(fun), do: Map.update!(document(), "sources", &Enum.map(&1, fun))

  defp with_configuration(configuration),
    do: with_source(&Map.put(&1, "configuration", configuration))

  defp connection(url), do: %{"connection_info" => %{"database_url" => url}}

  defp store!(document), do: HasuraFixture.put_metadata!(Repo, document)

  # The lines a run reports arrive as `{:line, line}` messages.
  defp write(dir, opts \\ []), do: Dump.write(Repo, dir, [output: &note/1] ++ opts)
  defp check(dir, opts \\ []), do: Dump.check(Repo, dir, [output: &note/1] ++ opts)
  defp note(line), do: send(self(), {:line, line})

  # Marks `dir` as a dump of the default source, with one stale file.
  defp earlier_dump!(dir) do
    put_file!(dir, "source.json", ~s({"name": "default"}))
    put_file!(dir, "tables/public.gone.json", "{}")
  end

  # Every path under `dir` with its content, or its type when it is no regular file.
  defp tree(dir) do
    for path <- dir |> Path.join("**") |> Path.wildcard(match_dot: true), into: %{} do
      %File.Stat{type: type} = File.lstat!(path)
      {Path.relative_to(path, dir), if(type == :regular, do: File.read!(path), else: type)}
    end
  end

  defp paths(files), do: Enum.map(files, &elem(&1, 0))

  defp content(files, path),
    do: files |> List.keyfind!(path, 0) |> elem(1) |> IO.iodata_to_binary()

  describe "options" do
    test "write/3 and check/3 default to none", %{tmp_dir: dir} do
      store!(document())

      ExUnit.CaptureIO.capture_io(fn ->
        assert {:ok, 4} = Dump.write(Repo, dir)
        assert :ok = Dump.check(Repo, dir)
      end)
    end
  end

  describe "files/2" do
    test "one sorted file per table and function, and the source without them" do
      assert {:ok, files} = Dump.files(document(), "default")

      assert paths(files) == [
               "functions/public.search.json",
               "source.json",
               "tables/audit.entries.json",
               "tables/public.users.json"
             ]

      assert content(files, "source.json") == """
             {
               "configuration": {
                 "connection_info": {
                   "database_url": {
                     "from_env": "PG_URL"
                   }
                 }
               },
               "kind": "postgres",
               "name": "default"
             }
             """
    end

    test "keys are sorted at every depth and lists keep their stored order" do
      # More than 32 keys, so the map has no key order of its own.
      filter = Map.new(1..40, &{"c#{&1}", %{"_lt" => 2, "_gt" => 1}})

      document =
        HasuraFixture.metadata([
          %{
            table: {"public", "users"},
            select_permissions: HasuraFixture.select_permissions("viewer", ["name", "id"], filter)
          }
        ])

      assert {:ok, files} = Dump.files(document, "default")
      json = content(files, "tables/public.users.json")

      assert %{"select_permissions" => [%{"permission" => %{"columns" => ["name", "id"]}}]} =
               Jason.decode!(json)

      keys = ~r/"(c\d+)"/ |> Regex.scan(json, capture: :all_but_first) |> List.flatten()
      assert Enum.count(keys) == 40
      assert keys == Enum.sort(keys)
      assert json =~ ~r/"_gt": 1,\n\s+"_lt": 2/
      assert String.ends_with?(json, "\n}\n")
    end

    test "reads every form of a table and function name" do
      document =
        HasuraFixture.metadata([%{table: "users"}, %{table: %{name: "posts", schema: nil}}],
          functions: [%{function: "search"}]
        )

      assert {:ok, files} = Dump.files(document, "default")

      assert paths(files) == [
               "functions/public.search.json",
               "source.json",
               "tables/public.posts.json",
               "tables/public.users.json"
             ]
    end

    test "holds only the named source" do
      other = %{
        "name" => "other",
        "kind" => "postgres",
        "tables" => [],
        "configuration" => connection(@by_env)
      }

      document = HasuraFixture.metadata([%{table: "users"}], sources: [other])

      assert {:ok, [{"source.json", json}]} = Dump.files(document, "other")
      assert %{"name" => "other"} = json |> IO.iodata_to_binary() |> Jason.decode!()
    end

    test "a missing source is refused" do
      assert Dump.files(document(), "other") == {:error, :source_not_found}
      assert Dump.files(%{"version" => 3}, "default") == {:error, :source_not_found}
    end

    test "a source named twice is refused" do
      %{"sources" => [source]} = document()

      assert {:error, %Normalize.Error{path: ["sources"]}} =
               Dump.files(%{"sources" => [source, source]}, "default")
    end

    for {name, document} <- [
          {"no object", []},
          {"sources that are no list", %{"sources" => %{}}},
          {"a source that is no object", %{"sources" => ["default"]}}
        ] do
      test "a malformed document is refused: #{name}" do
        assert {:error, %Normalize.Error{kind: :invalid, side: :stored}} =
                 Dump.files(unquote(Macro.escape(document)), "default")
      end
    end
  end

  describe "connections files/2 accepts" do
    for {name, url} <- [
          {"from_env", @by_env},
          {"dynamic_from_file", %{"dynamic_from_file" => "/run/secrets/database_url"}},
          {"connection_parameters with no password", %{"connection_parameters" => @parameters}},
          {"connection_parameters with a null password",
           %{"connection_parameters" => Map.put(@parameters, "password", nil)}}
        ] do
      test name do
        configuration = connection(unquote(Macro.escape(url)))

        assert {:ok, files} = configuration |> with_configuration() |> Dump.files("default")

        assert %{"configuration" => ^configuration} =
                 files |> content("source.json") |> Jason.decode!()
      end
    end

    test "every setting the engine reads, with defaults it does not store written out" do
      info = %{
        "database_url" => @by_env,
        "use_prepared_statements" => true,
        "isolation_level" => "serializable",
        "pool_settings" => %{"max_connections" => 5, "connection_lifetime" => 0, "retries" => nil},
        "ssl_configuration" => %{
          "sslmode" => "verify-full",
          "sslkey" => %{"from_env" => "KEY"},
          "sslpassword" => %{"from_env" => "KEY_PASSWORD"}
        }
      }

      configuration = %{
        "connection_info" => info,
        "read_replicas" => [info],
        "extensions_schema" => "public",
        "connection_template" => %{"version" => 1, "template" => "{{ $.default }}"},
        "connection_set" => [%{"name" => "one", "connection_info" => info}]
      }

      document =
        with_source(
          &Map.merge(&1, %{
            "configuration" => configuration,
            "customization" => %{"root_fields" => nil, "type_names" => %{}},
            "query_tags" => nil,
            "native_queries" => [],
            "kind" => "pg"
          })
        )

      assert {:ok, files} = Dump.files(document, "default")

      assert %{"configuration" => ^configuration, "query_tags" => nil} =
               files |> content("source.json") |> Jason.decode!()
    end
  end

  describe "settings with no value" do
    test "every one the reader knows is accepted" do
      url = Map.merge(%{"connection_parameters" => nil, "dynamic_from_file" => nil}, @by_env)
      ssl = Map.new(~w(sslcert sslkey sslrootcert sslpassword), &{&1, nil})

      pool =
        Map.new(
          ~w(max_connections total_max_connections idle_timeout retries pool_timeout
             connection_lifetime),
          &{&1, nil}
        )

      info = %{
        "database_url" => url,
        "use_prepared_statements" => nil,
        "isolation_level" => nil,
        "pool_settings" => pool,
        "ssl_configuration" => Map.put(ssl, "sslmode", "require")
      }

      bare = %{"database_url" => url, "pool_settings" => nil, "ssl_configuration" => nil}
      by_file = %{"dynamic_from_file" => "/run/url", "from_env" => nil}

      for configuration <- [
            %{"connection_info" => info, "read_replicas" => [bare]},
            by_file
            |> connection()
            |> Map.merge(%{
              "read_replicas" => nil,
              "extensions_schema" => nil,
              "connection_template" => nil,
              "connection_set" => nil
            })
          ] do
        assert {:ok, _files} = configuration |> with_configuration() |> Dump.files("default")
      end
    end
  end

  # A connection holding a credential, put in each place a source holds one.
  @places [
    {"the main connection", ["connection_info"], :main},
    {"a read replica", ["read_replicas", "1"], :replica},
    {"a connection-set member", ["connection_set", "1", "connection_info"], :member}
  ]

  @inline [
    {"a URL string", %{"database_url" => @inline_url}},
    {"a URL string without a password", %{"database_url" => "postgres://db/app"}},
    {"a password",
     %{
       "database_url" => %{
         "connection_parameters" => Map.put(@parameters, "password", @secret)
       }
     }},
    {"an empty password",
     %{"database_url" => %{"connection_parameters" => Map.put(@parameters, "password", "")}}},
    {"a URL as a connection parameter",
     %{"database_url" => %{"connection_parameters" => %{@parameters | "database" => @inline_url}}}},
    {"a connection string as a connection parameter",
     %{
       "database_url" => %{
         "connection_parameters" => %{
           @parameters
           | "database" => "dbname=app password=#{@secret}"
         }
       }
     }},
    {"a spaced password pair as a connection parameter",
     %{
       "database_url" => %{
         "connection_parameters" => %{@parameters | "database" => "app password = #{@secret}"}
       }
     }},
    {"an upper case password pair as a connection parameter",
     %{
       "database_url" => %{
         "connection_parameters" => %{@parameters | "database" => "app PASSWORD=#{@secret}"}
       }
     }},
    {"a URL as the variable name", %{"database_url" => %{"from_env" => @inline_url}}},
    {"a variable name with a dash", %{"database_url" => %{"from_env" => "#{@secret}-x"}}},
    {"a variable name that starts with a digit",
     %{"database_url" => %{"from_env" => "1#{@secret}"}}},
    {"a variable name with a trailing newline",
     %{"database_url" => %{"from_env" => "#{@secret}\n"}}},
    {"a client key's variable name that is no name",
     %{
       "database_url" => @by_env,
       "ssl_configuration" => %{
         "sslmode" => "require",
         "sslkey" => %{"from_env" => "BEGIN #{@secret}"}
       }
     }},
    {"an unknown name with no value", %{"database_url" => @by_env, @secret => nil}},
    {"an unknown name with an empty value", %{"database_url" => @by_env, @secret => %{}}},
    {"an unknown name inside an empty setting",
     %{"database_url" => @by_env, "pool_settings" => %{@secret => nil}}},
    {"a setting beside from_env",
     %{"database_url" => Map.put(@by_env, "connection_string", @secret)}},
    {"a setting the engine does not read",
     %{"database_url" => @by_env, "connection_string" => @secret}},
    {"a setting whose name is the secret", %{"database_url" => @by_env, @secret => true}},
    {"a literal client key",
     %{
       "database_url" => @by_env,
       "ssl_configuration" => %{"sslmode" => "require", "sslkey" => @secret}
     }},
    {"a literal client key beside from_env",
     %{
       "database_url" => @by_env,
       "ssl_configuration" => %{
         "sslmode" => "require",
         "sslkey" => %{"from_env" => "KEY", "value" => @secret}
       }
     }}
  ]

  defp placed(info, :main), do: %{"connection_info" => info}

  defp placed(info, :replica),
    do: Map.put(connection(@by_env), "read_replicas", [%{"database_url" => @by_env}, info])

  defp placed(info, :member) do
    members = [
      %{"name" => "one", "connection_info" => %{"database_url" => @by_env}},
      %{"name" => "two", "connection_info" => info}
    ]

    Map.put(connection(@by_env), "connection_set", members)
  end

  describe "inline credentials" do
    for {place, place_path, where} <- @places do
      test "in #{place} are refused, unnamed, with the directory untouched", %{tmp_dir: dir} do
        earlier_dump!(dir)
        before = tree(dir)
        place_path = ["sources", "default", "configuration"] ++ unquote(place_path)

        for {what, info} <- @inline do
          info |> placed(unquote(where)) |> with_configuration() |> store!()

          assert {:error, %Normalize.Error{side: :stored, path: path} = error} =
                   write(dir),
                 what

          assert List.starts_with?(path, place_path), what
          refute Exception.message(error) =~ @secret, what
          refute inspect(error) =~ @secret, what
          assert {:error, ^error} = check(dir)
          assert tree(dir) == before, what
        end
      end
    end

    for {what, change} <- [
          {"beside the connections", %{"configuration" => %{"password" => @secret}}},
          {"beside the configuration", %{"connection_string" => @secret}},
          {"beside the configuration, with no value", %{@secret => nil}},
          {"inside an empty customization", %{"customization" => %{@secret => nil}}}
        ] do
      test "a setting the engine does not read #{what} is refused" do
        change = unquote(Macro.escape(change))

        document =
          with_source(
            &Map.merge(&1, change, fn _key, stored, added -> Map.merge(stored, added) end)
          )

        assert {:error, %Normalize.Error{} = error} = Dump.files(document, "default")
        refute inspect(error) =~ @secret
      end
    end

    for {what, tables, functions} <- [
          {"a table", [%{:table => "users", @secret => @secret}], []},
          {"a function", [], [%{:function => "search", @secret => @secret}]}
        ] do
      test "an unknown key in #{what} entry is refused, unnamed" do
        document =
          HasuraFixture.metadata(unquote(Macro.escape(tables)),
            functions: unquote(Macro.escape(functions))
          )

        assert {:error, %Normalize.Error{kind: :invalid, side: :stored} = error} =
                 Dump.files(document, "default")

        refute inspect(error) =~ @secret
      end
    end

    for {what, tables} <- [
          {"a table's configuration",
           [%{:table => "users", :configuration => %{@secret => @secret}}]},
          {"a relationship",
           [
             %{
               :table => "users",
               :object_relationships => [
                 %{:name => "r", :using => %{"foreign_key_constraint_on" => "id", @secret => 1}}
               ]
             }
           ]},
          {"a computed field's definition",
           [
             %{
               :table => "users",
               :computed_fields => [
                 %{:name => "c", :definition => %{"function" => "f", @secret => 1}}
               ]
             }
           ]}
        ] do
      test "an unknown key in #{what} is refused, unnamed" do
        document = HasuraFixture.metadata(unquote(Macro.escape(tables)))

        assert {:error, %Normalize.Error{kind: :invalid, side: :stored} = error} =
                 Dump.files(document, "default")

        refute inspect(error) =~ @secret
      end
    end

    test "a source whose tables are missing or null is refused, not read as empty" do
      for tables <- [:missing, nil] do
        document =
          with_source(fn source ->
            if tables == :missing,
              do: Map.delete(source, "tables"),
              else: Map.put(source, "tables", nil)
          end)

        assert {:error, %Normalize.Error{kind: :invalid, side: :stored, path: path}} =
                 Dump.files(document, "default")

        assert path == ["sources", "default", "tables"]
      end
    end

    test "a section Authzura does not write, whose headers may hold a secret, is refused" do
      trigger = %{
        "name" => "t",
        "webhook" => @inline_url,
        "headers" => [%{"name" => "x-key", "value" => @secret}]
      }

      document = HasuraFixture.metadata([%{table: "users", event_triggers: [trigger]}])

      assert {:error, %Normalize.Error{kind: :unsupported_section, side: :stored} = error} =
               Dump.files(document, "default")

      refute inspect(error) =~ @secret
    end

    test "a source of another kind is refused" do
      document =
        with_source(
          &Map.merge(&1, %{
            "kind" => "mssql",
            "configuration" => %{"connection_info" => %{"connection_string" => @secret}}
          })
        )

      assert {:error, %Normalize.Error{kind: :unsupported_section} = error} =
               Dump.files(document, "default")

      refute inspect(error) =~ @secret
    end
  end

  # Every key Hasura documents for a permission, by section.
  @exists %{"_table" => %{"schema" => "public", "name" => "users"}, "_where" => %{}}
  @filter %{
    "_and" => [%{"_not" => %{"_exists" => @exists}}, %{"$or" => [%{"$exists" => @exists}]}],
    "author" => %{"_exists" => %{@exists | "_table" => "users"}},
    # A literal a `jsonb` column is compared with, not an expression.
    "data" => %{"_contains" => %{"_exists" => %{"any" => 1}}},
    "id" => %{"_eq" => "X-Hasura-User-Id"}
  }
  @validate_input %{
    "type" => "http",
    "definition" => %{
      "url" => "{{VALIDATE_URL}}",
      "headers" => [
        %{"name" => "a", "value_from_env" => "OTHER"},
        %{"name" => "c", "value_from_env" => "HEADER"}
      ],
      "timeout" => 5,
      "forward_client_headers" => true
    }
  }
  @write %{"backend_only" => true, "validate_input" => @validate_input}
  @permissions %{
    "select_permissions" => %{
      "columns" => ["id"],
      "computed_fields" => ["full_name"],
      "filter" => @filter,
      "limit" => 10,
      "allow_aggregations" => true,
      "query_root_fields" => ["select"],
      "subscription_root_fields" => ["select_stream"]
    },
    "insert_permissions" =>
      Map.merge(@write, %{"check" => @filter, "set" => %{"id" => 1}, "columns" => "*"}),
    "update_permissions" =>
      Map.merge(@write, %{
        "columns" => ["id"],
        "filter" => @filter,
        "check" => @filter,
        "set" => %{"id" => "x-hasura-User-Id"}
      }),
    "delete_permissions" => Map.put(@write, "filter", @filter)
  }

  # Every operation whose permission holds a `validate_input`.
  @input_sections ~w(insert_permissions update_permissions delete_permissions)

  defp permission(section, spec, entry \\ %{}) do
    entry = Map.merge(%{"role" => "viewer", "permission" => spec, "comment" => "why"}, entry)
    HasuraFixture.metadata([%{"table" => "posts", section => [entry]}])
  end

  describe "permission keys" do
    for {section, spec} <- @permissions do
      test "every documented key of #{section} passes, with a value or with none" do
        spec = unquote(Macro.escape(spec))
        document = permission(unquote(section), spec)
        assert {:ok, files} = Dump.files(document, "default")

        assert %{unquote(section) => [%{"permission" => ^spec, "comment" => "why"}]} =
                 files |> content("tables/public.posts.json") |> Jason.decode!()

        required = Map.take(spec, ~w(columns filter))

        required =
          if unquote(section) == "insert_permissions",
            do: Map.put(required, "check", %{}),
            else: required

        empty = spec |> Map.new(fn {key, _value} -> {key, nil} end) |> Map.merge(required)
        document = permission(unquote(section), empty, %{"comment" => nil})
        assert {:ok, _files} = Dump.files(document, "default")
      end

      test "an unknown key of #{section} is refused by path, unnamed" do
        section = unquote(section)
        spec = unquote(Macro.escape(spec))
        at = ["sources", "default", "tables", "public.posts", section, "viewer"]
        refused = fn document, path -> assert_unknown_key(document, at ++ path) end

        for value <- ["hunter2", nil, false] do
          refused.(permission(section, spec, %{"hunter2" => value}), [])
          refused.(permission(section, Map.put(spec, "hunter2", value)), ["permission"])
        end

        # The shape of a known key is no excuse.
        refused.(permission(section, Map.put(spec, "backend-only", true)), ["permission"])
        refused.(permission(section, Map.put(spec, "check ", %{})), ["permission"])
      end
    end

    test "a key of another operation is refused" do
      for {section, key} <- [
            {"select_permissions", "check"},
            {"select_permissions", "backend_only"},
            {"insert_permissions", "filter"},
            {"delete_permissions", "check"},
            {"update_permissions", "limit"}
          ] do
        document = permission(section, Map.put(@permissions[section], key, nil))

        assert {:error, %Normalize.Error{kind: :invalid}} = Dump.files(document, "default"),
               "#{section} #{key}"
      end
    end

    test "an unknown key in validate_input is refused" do
      for {path, at} <- [
            {[], []},
            {["definition"], ["definition"]},
            {["definition", "headers", Access.at(1)], ["definition", "headers", "1"]}
          ] do
        input = update_in(%{"v" => @validate_input}, ["v" | path], &Map.put(&1, "hunter2", 1))

        for section <- @input_sections do
          spec = Map.put(@permissions[section], "validate_input", input["v"])

          assert_unknown_key(
            permission(section, spec),
            ~w(sources default tables public.posts) ++
              [section, "viewer", "permission", "validate_input"] ++ at
          )
        end
      end
    end

    test "an unknown key in _exists is refused, wherever the filter holds it" do
      exists = Map.put(@exists, "hunter2", 1)
      table = put_in(@exists, ["_table", "hunter2"], "audit")

      for {filter, at} <- [
            {%{"_exists" => exists}, ["_exists"]},
            {%{"$exists" => exists}, ["$exists"]},
            {%{"_exists" => table}, ["_exists", "_table"]},
            {%{"_and" => [%{}, %{"_exists" => exists}]}, ["_and", "1", "_exists"]},
            {%{"$not" => %{"$or" => [%{"_exists" => exists}]}}, ["$not", "$or", "0", "_exists"]},
            {%{"author" => %{"_exists" => exists}}, ["author", "_exists"]},
            {%{"_author" => %{"_exists" => exists}}, ["_author", "_exists"]},
            {%{"_exists" => %{@exists | "_where" => %{"_exists" => exists}}},
             ["_exists", "_where", "_exists"]}
          ],
          {section, key} <- [
            {"select_permissions", "filter"},
            {"insert_permissions", "check"},
            {"update_permissions", "check"}
          ] do
        assert_unknown_key(
          permission(section, Map.put(@permissions[section], key, filter)),
          ["sources", "default", "tables", "public.posts", section, "viewer", "permission", key] ++
            at
        )
      end
    end

    test "an unknown key in a function permission is refused" do
      function = %{
        "function" => "search",
        "permissions" => [%{"role" => "a"}, %{"role" => "b", "hunter2" => nil}]
      }

      assert_unknown_key(
        HasuraFixture.metadata([], functions: [function]),
        ~w(sources default functions public.search permissions 1)
      )
    end

    test "write/3 and check/3 refuse a rule that reads tighter than it is", %{tmp_dir: dir} do
      earlier_dump!(dir)
      before = tree(dir)
      spec = %{"columns" => "*", "filter" => %{}, "check " => @filter, "backend-only" => true}
      store!(permission("update_permissions", spec))

      assert {:error, %Normalize.Error{kind: :invalid} = error} = write(dir)
      assert {:error, ^error} = check(dir)
      assert tree(dir) == before
    end

    defp assert_unknown_key(document, path) do
      assert {:error, %Normalize.Error{kind: :invalid, side: :stored, path: ^path} = error} =
               Dump.files(document, "default")

      refute inspect(error) =~ "hunter2"
    end
  end

  describe "credentials in validate_input" do
    defp validated(section, definition) do
      spec =
        Map.put(@permissions[section], "validate_input", %{
          "type" => "http",
          "definition" => definition
        })

      permission(section, spec)
    end

    defp input_at(section),
      do:
        ~w(sources default tables public.posts) ++
          [section, "viewer", "permission", "validate_input", "definition"]

    test "a header with a literal value is refused by path, unnamed" do
      headers = [
        %{"name" => "ok", "value_from_env" => "KEY"},
        %{"name" => "x", "value" => @secret}
      ]

      for section <- @input_sections do
        document = validated(section, %{"url" => "{{URL}}", "headers" => headers})

        assert {:error, %Normalize.Error{kind: :invalid, side: :stored} = error} =
                 Dump.files(document, "default")

        assert error.path == input_at(section) ++ ["headers", "1"]
        refute inspect(error) =~ @secret
      end
    end

    for {what, url} <- [
          {"userinfo", "https://app:#{@secret}@host/validate"},
          {"a user without a password", "https://#{@secret}@host/validate"},
          {"a query string", "https://host/validate?token=#{@secret}"},
          {"a query string on a template", "{{BASE}}/validate?token=#{@secret}"},
          {"userinfo behind a templated scheme", "{{SCHEME}}://u:#{@secret}@h/v"},
          {"userinfo behind a space", " https://u:#{@secret}@h/v"},
          {"userinfo behind a bare //", "//u:#{@secret}@h"},
          {"userinfo behind a template and no scheme", "{{P}}u:#{@secret}@h"}
        ] do
      test "a url with #{what} is refused by path, unnamed" do
        for section <- @input_sections do
          document = validated(section, %{"url" => unquote(url)})

          assert {:error, %Normalize.Error{kind: :invalid, side: :stored} = error} =
                   Dump.files(document, "default")

          assert error.path == input_at(section) ++ ["url"]
          refute inspect(error) =~ @secret
        end
      end
    end

    for url <- [
          "https://host/validate",
          "{{BASE}}/validate",
          "http://host:8080/a/b#frag",
          "https://h/a@b",
          "{{BASE}}/a@b"
        ] do
      test "the url #{url} passes" do
        for section <- @input_sections do
          assert {:ok, _files} =
                   Dump.files(validated(section, %{"url" => unquote(url)}), "default")
        end
      end
    end
  end

  describe "refused names" do
    for {what, tables, functions, named} <- [
          {"a table name that leaves the folder", [{"public", "../../x"}], [],
           ~S("public.../../x")},
          {"a schema with a dot", [{"a.b", "c"}], [], ~S("a.b.c")},
          {"a name with a trailing newline", [{"public", "users\n"}], [], ~S("public.users\n")},
          {"an empty name", [{"public", ""}], [], ~S("public.")},
          {"a function name with a slash", [], [{"public", "a/b"}], ~S("public.a/b")},
          {"a table named twice in two forms", ["users", {"public", "users"}], [],
           ~S("public.users")},
          {"table names that differ only by case", [{"public", "Users"}, {"public", "users"}], [],
           ~S("public.users")},
          {"a function named twice", [], ["search", {"public", "search"}], ~S("public.search")}
        ] do
      test "#{what} is refused with the directory untouched", %{tmp_dir: dir} do
        earlier_dump!(dir)
        before = tree(dir)

        tables = Enum.map(unquote(Macro.escape(tables)), &%{table: &1})
        functions = Enum.map(unquote(Macro.escape(functions)), &%{function: &1})
        tables |> HasuraFixture.metadata(functions: functions) |> store!()

        assert {:error, %Normalize.Error{kind: :invalid, side: :stored} = error} = write(dir)
        assert Exception.message(error) =~ unquote(named)
        assert tree(dir) == before
      end
    end
  end

  describe "write/3" do
    test "creates the directory, writes the files and is stable across runs", %{tmp_dir: tmp_dir} do
      dir = Path.join(tmp_dir, "nested/metadata")
      store!(document())

      assert {:ok, 4} = write(dir)
      written = tree(dir)
      {:ok, files} = Dump.files(document(), "default")
      for path <- paths(files), do: assert(written[path] == content(files, path))

      assert {:ok, 4} = write(dir)
      assert tree(dir) == written
      assert :ok = check(dir)
    end

    test "deletes a stale .json file in an owned folder and nothing else", %{tmp_dir: dir} do
      store!(document())
      earlier_dump!(dir)
      put_file!(dir, "functions/public.gone.json", "{}")

      kept = [
        "other.json",
        "tables/notes.txt",
        "tables/nested/deep.json",
        "tables/folder.json/inner.json",
        "elsewhere/kept.json"
      ]

      for path <- kept, do: put_file!(dir, path, "kept")

      assert {:ok, 4} = write(dir)
      written = tree(dir)
      refute Map.has_key?(written, "tables/public.gone.json")
      refute Map.has_key?(written, "functions/public.gone.json")
      assert_received {:line, "deleted: tables/public.gone.json"}
      assert_received {:line, "deleted: functions/public.gone.json"}
      refute_received {:line, _line}
      for path <- kept, do: assert(written[path] == "kept")
      assert :ok = check(dir)
    end

    test "a file whose name differs only by case is replaced", %{tmp_dir: dir} do
      store!(document())
      earlier_dump!(dir)
      put_file!(dir, "tables/Public.Users.json", "{}")

      assert {:ok, 4} = write(dir)

      assert dir |> Path.join("tables") |> File.ls!() |> Enum.sort() ==
               ["audit.entries.json", "public.users.json"]
    end

    for folder <- ["tables", "functions"] do
      test "refuses #{folder}/ as a symbolic link and leaves its target alone", %{tmp_dir: tmp} do
        dir = Path.join(tmp, "metadata")
        outside = Path.join(tmp, "outside")
        put_file!(outside, "kept.json", "kept")
        File.mkdir_p!(dir)
        link = Path.join(dir, unquote(folder))
        File.ln_s!(outside, link)
        store!(document())

        assert write(dir) == {:error, {:unsafe_path, link}}
        assert check(dir) == {:error, {:unsafe_path, link}}
        assert tree(outside) == %{"kept.json" => "kept"}
        assert File.ls!(dir) == [unquote(folder)]
      end
    end

    for path <- ["source.json", "tables/public.users.json"] do
      test "refuses #{path} as a symbolic link and leaves its target alone", %{tmp_dir: tmp} do
        dir = Path.join(tmp, "metadata")
        target = put_file!(tmp, "outside.json", "kept")
        link = Path.join(dir, unquote(path))
        File.mkdir_p!(Path.dirname(link))
        File.ln_s!(target, link)
        put_file!(dir, "tables/public.gone.json", "{}")
        before = tree(dir)
        store!(document())

        assert write(dir) == {:error, {:unsafe_path, link}}
        assert File.read!(target) == "kept"
        assert tree(dir) == before
      end
    end

    test "refuses a directory that is a symbolic link or holds a native dump", %{tmp_dir: tmp} do
      target = Path.join(tmp, "metadata")
      link = Path.join(tmp, "link")
      put_file!(target, "roles.json", "{}")
      File.ln_s!(target, link)
      store!(document())

      assert write(link) == {:error, {:unsafe_path, link}}
      assert write(target) == {:error, {:not_a_dump, target}}
      assert File.ls!(target) == ["roles.json"]
    end

    test "deletes a stale symbolic link, never its target", %{tmp_dir: tmp} do
      dir = Path.join(tmp, "metadata")
      target = put_file!(tmp, "outside/kept.json", "kept")
      File.mkdir_p!(Path.join(dir, "tables"))
      File.ln_s!(target, Path.join(dir, "tables/file.json"))
      File.ln_s!(Path.dirname(target), Path.join(dir, "tables/folder.json"))
      put_file!(dir, "source.json", ~s({"name": "default"}))
      store!(document())

      assert check(dir) |> elem(1) |> Enum.filter(&(&1 =~ ~r/file|folder/)) ==
               ["tables/file.json", "tables/folder.json"]

      assert {:ok, 4} = write(dir)
      assert File.read!(target) == "kept"
      assert :ok = check(dir)
    end

    for {what, content} <- [
          {"another source", ~s({"name": "other"})},
          {"no source", ~s({"version": 3})},
          {"a list", ~s(["default"])},
          {"no JSON", "name: default"}
        ] do
      test "a source.json that holds #{what} is refused, with nothing written or deleted",
           %{tmp_dir: dir} do
        put_file!(dir, "source.json", unquote(content))
        before = tree(dir)
        store!(document())

        assert write(dir) == {:error, {:not_a_dump, dir}}
        put_file!(dir, "tables/public.gone.json", "{}")
        assert write(dir) == {:error, {:not_a_dump, dir}}
        assert tree(dir) |> Map.drop(["tables", "tables/public.gone.json"]) == before
        assert File.exists?(Path.join(dir, "tables/public.gone.json"))
      end
    end

    for {what, path} <- [
          {"to delete", "tables/mine.json"},
          {"to overwrite", "functions/public.search.json"}
        ] do
      test "with no source.json, a file #{what} is refused and kept", %{tmp_dir: dir} do
        put_file!(dir, unquote(path), "kept")
        before = tree(dir)
        store!(document())

        assert write(dir) == {:error, {:not_a_dump, dir}}
        assert tree(dir) == before
        assert {:stale, stale} = check(dir)
        assert unquote(path) in stale
      end
    end

    test "with no source.json, files it does not own do not stop a first run", %{tmp_dir: dir} do
      put_file!(dir, "tables/notes.txt", "kept")
      put_file!(dir, "other.json", "kept")
      store!(document())

      assert {:ok, 4} = write(dir)
    end

    test "an empty directory name is refused", %{tmp_dir: tmp} do
      store!(document())

      # It would name the current directory.
      File.cd!(tmp, fn ->
        assert write("") == {:error, :no_directory}
        assert check("") == {:error, :no_directory}
      end)

      assert tree(tmp) == %{}
    end

    test "a failed write leaves a partial dump that a rerun completes", %{tmp_dir: dir} do
      store!(document())
      assert {:ok, 4} = write(dir)

      for path <- ["functions/public.search.json", "tables/public.users.json"],
          do: put_file!(dir, path, "{}")

      tables = Path.join(dir, "tables")
      on_exit(fn -> File.chmod!(tables, 0o755) end)
      File.chmod!(tables, 0o555)

      assert {:error, %File.Error{reason: :eacces}} = write(dir)
      assert check(dir) == {:stale, ["tables/public.users.json"]}

      File.chmod!(tables, 0o755)
      assert {:ok, 4} = write(dir)
      assert :ok = check(dir)
    end

    test "a file is replaced, never rewritten in place", %{tmp_dir: dir} do
      store!(document())
      put_file!(dir, "source.json", ~s({"name": "default"}))
      # A second name for the file shows whether its own bytes change.
      linked = Path.join(dir, "linked")
      File.ln!(Path.join(dir, "source.json"), linked)

      assert {:ok, 4} = write(dir)
      assert File.read!(linked) == ~s({"name": "default"})

      assert tree(dir) |> Map.keys() |> Enum.reject(&(&1 =~ ~r/\.json$/)) |> Enum.sort() ==
               ["functions", "linked", "tables"]
    end

    test "a path that becomes a folder while writing is an error", %{tmp_dir: dir} do
      store!(document())
      put_file!(dir, "source.json", ~s({"name": "default"}))
      put_file!(dir, "tables/public.gone.json", "{}")

      # The first deletion makes a folder where a file is about to go.
      output = fn "deleted: " <> _ -> put_file!(dir, "tables/public.users.json/x", "") end

      assert {:error, %File.RenameError{}} = Dump.write(Repo, dir, output: output)
      assert File.exists?(Path.join(dir, "tables/public.users.json/x"))
    end

    @leftovers [
      ".source.json.authzura-tmp",
      "tables/.public.users.json.authzura-tmp",
      "tables/.public.gone.json.authzura-tmp",
      "functions/.public.search.json.authzura-tmp"
    ]

    test "what an interrupted first run leaves neither blocks nor survives the next",
         %{tmp_dir: tmp} do
      store!(document())
      dir = Path.join(tmp, "metadata")
      for path <- @leftovers, do: put_file!(dir, path, "")

      assert {:stale, stale} = check(dir)
      assert @leftovers -- stale == []
      assert {:ok, 4} = write(dir)
      assert :ok = check(dir)
      for path <- @leftovers, do: refute(File.exists?(Path.join(dir, path)))
    end

    test "a leftover that is a symbolic link is deleted, never written through",
         %{tmp_dir: tmp} do
      store!(document())
      dir = Path.join(tmp, "metadata")
      target = put_file!(tmp, "outside.json", "kept")
      File.mkdir_p!(dir)
      File.ln_s!(target, Path.join(dir, ".source.json.authzura-tmp"))

      assert {:ok, 4} = write(dir)
      assert File.read!(target) == "kept"
      assert File.lstat!(Path.join(dir, "source.json")).type == :regular
    end

    test "a .JSON file counts as one of the files, whatever its letter case", %{tmp_dir: dir} do
      store!(document())
      put_file!(dir, "tables/public.users.JSON", "kept")
      put_file!(dir, "tables/mine.Json", "kept")
      before = tree(dir)

      assert write(dir) == {:error, {:not_a_dump, dir}}
      assert tree(dir) == before

      put_file!(dir, "source.json", ~s({"name": "default"}))
      assert {:ok, 4} = write(dir)
      assert_received {:line, "deleted: tables/public.users.JSON"}
      assert_received {:line, "deleted: tables/mine.Json"}

      assert dir |> Path.join("tables") |> File.ls!() |> Enum.sort() ==
               ["audit.entries.json", "public.users.json"]
    end

    test "a first run that fails can be run again", %{tmp_dir: dir} do
      store!(document())
      tables = Path.join(dir, "tables")
      File.mkdir!(tables)
      on_exit(fn -> File.chmod!(tables, 0o755) end)
      File.chmod!(tables, 0o555)

      assert {:error, %File.Error{reason: :eacces}} = write(dir)
      assert {:stale, ["tables/audit.entries.json", "tables/public.users.json"]} = check(dir)

      File.chmod!(tables, 0o755)
      assert {:ok, 4} = write(dir)
    end

    test "a first run that cannot write source.json writes nothing else", %{tmp_dir: dir} do
      store!(document())
      for folder <- ["functions", "tables"], do: File.mkdir!(Path.join(dir, folder))
      on_exit(fn -> File.chmod!(dir, 0o755) end)
      File.chmod!(dir, 0o555)

      assert {:error, %File.Error{reason: :eacces}} = write(dir)
      assert tree(dir) == %{"functions" => :directory, "tables" => :directory}

      File.chmod!(dir, 0o755)
      assert {:ok, 4} = write(dir)
    end

    test "a directory that is a file is an error", %{tmp_dir: tmp} do
      store!(document())
      path = put_file!(tmp, "file", "kept")

      assert {:error, %File.Error{}} = write(path)
      assert {:error, %File.Error{}} = check(path)
      assert File.read!(path) == "kept"
    end

    test "a database that stores no metadata is refused with the directory untouched",
         %{tmp_dir: dir} do
      put_file!(dir, "tables/public.gone.json", "{}")
      before = tree(dir)

      assert write(dir) == {:error, :no_metadata}
      HasuraFixture.drop_catalog!(Repo)
      assert write(dir) == {:error, :no_metadata}
      assert tree(dir) == before
    end

    test "a catalog the reader refuses is its error", %{tmp_dir: dir} do
      Repo.query!("ALTER TABLE hdb_catalog.hdb_metadata RENAME TO hdb_action_log")
      assert {:error, %Catalog.Error{kind: :partial_catalog}} = write(dir)
    end

    test "a database error is bounded", %{tmp_dir: dir} do
      Repo.query!("ALTER TABLE hdb_catalog.hdb_metadata RENAME COLUMN resource_version TO rv")

      assert {:error, {:database, _kind, "failed: database error undefined_column"}} =
               write(dir)
    end

    test "the source defaults to the configured metadata_source", %{tmp_dir: dir} do
      store!(HasuraFixture.metadata([%{table: "users"}], source: "main"))
      Application.put_env(:authzura, :metadata_source, "main")
      on_exit(fn -> Application.delete_env(:authzura, :metadata_source) end)

      assert {:ok, 2} = write(dir)
      assert :ok = check(dir)
    end

    test "source_name: names the source, and an unknown option raises", %{tmp_dir: dir} do
      store!(HasuraFixture.metadata([%{table: "users"}], source: "main"))

      assert {:ok, 2} = write(dir, source_name: "main")
      assert :ok = check(dir, source_name: "main")
      assert {:error, :source_not_found} = check(dir)
      assert_raise ArgumentError, fn -> write(dir, nope: true) end
    end
  end

  describe "what the files do not cover" do
    test "inherited roles are refused, and an empty list is not" do
      role = %{"role_name" => "both", "role_set" => ["viewer", "editor"]}

      assert {:error,
              %Normalize.Error{
                kind: :unsupported_section,
                side: :stored,
                path: ["inherited_roles"]
              }} = document() |> Map.put("inherited_roles", [role]) |> Dump.files("default")

      assert {:ok, _files} = document() |> Map.put("inherited_roles", []) |> Dump.files("default")
    end

    test "every other section and source that is not empty is named", %{tmp_dir: dir} do
      other = %{"name" => "other", "kind" => "postgres", "tables" => []}

      document()
      |> Map.update!("sources", &[other, %{"kind" => "postgres"} | &1])
      |> Map.merge(%{
        "actions" => [%{"name" => "a"}],
        "custom_types" => %{"objects" => [%{"name" => "o"}], "enums" => []},
        "remote_schemas" => [%{"name" => "r"}],
        "unheard_of" => true
      })
      |> store!()

      assert {:ok, 4} = write(dir)
      named = ~w(actions custom_types remote_schemas unheard_of other 1)
      assert lines() == named
      assert :ok = check(dir)
      assert lines() == named
    end

    test "empty sections are not named", %{tmp_dir: dir} do
      document()
      |> Map.merge(%{
        "actions" => [],
        "custom_types" => %{
          "enums" => [],
          "input_objects" => [],
          "objects" => [],
          "scalars" => []
        },
        "remote_schemas" => nil,
        "network" => %{"tls_allowlist" => []},
        "metrics_config" => %{"analyze_query_variables" => false}
      })
      |> store!()

      assert {:ok, 4} = write(dir)
      assert :ok = check(dir)
      assert lines() == []
    end

    # The names reported so far, in order.
    defp lines do
      receive do
        {:line, "not covered: " <> name} -> [name | lines()]
      after
        0 -> []
      end
    end
  end

  describe "check/3" do
    test "reports changed, missing and extra files and writes nothing", %{tmp_dir: dir} do
      store!(document())
      {:ok, 4} = write(dir)
      put_file!(dir, "source.json", "{}\n")
      File.rm!(Path.join(dir, "tables/audit.entries.json"))
      put_file!(dir, "functions/public.gone.json", "{}")
      put_file!(dir, "tables/notes.txt", "kept")
      before = tree(dir)

      assert check(dir) ==
               {:stale,
                ["functions/public.gone.json", "source.json", "tables/audit.entries.json"]}

      assert tree(dir) == before
    end

    test "a directory that does not exist is all missing and is not created", %{tmp_dir: tmp} do
      store!(document())
      dir = Path.join(tmp, "absent")

      assert {:stale, [_, _, _, _]} = check(dir)
      refute File.exists?(dir)
    end
  end
end
