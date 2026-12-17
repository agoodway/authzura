defmodule Mix.Tasks.Authzura.Gen.MetadataMigrationTest do
  use Authzura.CommittedCase

  import Igniter.Test

  alias Authzura.{HasuraFixture, MigrationHelpers}
  alias Authzura.MigrationValues, as: V
  alias Authzura.Sources.Hasura.Transition
  alias Mix.Tasks.Authzura.Gen.MetadataMigration, as: Gen

  @moduletag :tmp_dir

  @repo "Authzura.Test.Repo"

  setup %{tmp_dir: tmp_dir} do
    MigrationHelpers.put_stored!(Repo)
    {:ok, out: Path.join(tmp_dir, "migrations")}
  end

  # Runs the generator in an Igniter test project, or in `project`.
  defp generate(name, flags, project \\ test_project()),
    do: run_task(project, [name, "--repo", @repo] ++ flags)

  defp run_task(project \\ test_project(), argv), do: Igniter.compose_task(project, Gen, argv)

  defp created(igniter), do: MigrationHelpers.created_migrations(igniter)

  defp source(igniter) do
    assert [{_path, content}] = created(igniter)
    content
  end

  defp compile(igniter), do: MigrationHelpers.compile_created!(igniter, Repo)
  defp up(migration), do: MigrationHelpers.up(Repo, migration)
  defp down(migration), do: MigrationHelpers.down(Repo, migration)

  defp document, do: elem(HasuraFixture.stored!(Repo), 0)

  describe "arguments" do
    test "the name and --repo are required" do
      assert_raise Mix.Error, ~r/NAME is required/, fn -> run_task(["--repo", @repo]) end
      assert_raise Mix.Error, ~r/--repo is required/, fn -> run_task(["grant_things"]) end
    end

    test "an unknown option and a malformed address are rejected" do
      assert_raise Mix.Error, ~r/invalid arguments/, fn ->
        run_task(["grant_things", "--repo", @repo, "--bogus", "x"])
      end

      assert_raise Mix.Error, ~r/invalid arguments/, fn ->
        run_task(["grant_things", "--repo", @repo, "--migrations-path", "priv"])
      end

      assert_raise Mix.Error, ~r/--table .* schema.name/, fn ->
        generate("grant_things", ["--table", "users"])
      end

      assert_raise Mix.Error, ~r/--table .* schema.name/, fn ->
        generate("grant_things", ["--table", "public."])
      end

      assert_raise Mix.Error, ~r/--permission/, fn ->
        generate("g", ["--permission", "public.users"])
      end

      assert_raise Mix.Error, ~r/--permission/, fn ->
        generate("g", ["--permission", "public.users:merge:user"])
      end
    end

    test "a CamelCase name is underscored for the file and camelized for the module" do
      igniter = generate("GrantThings", [])
      assert [{path, text}] = created(igniter)
      assert path =~ ~r"^priv/repo/migrations/[0-9]{14}_grant_things[.]exs$"
      assert text =~ "defmodule Authzura.Test.Repo.Migrations.GrantThings do"
    end
  end

  describe "a value that holds a secret" do
    defp url_path,
      do: ["sources", Access.at(0), "configuration", "connection_info", "database_url"]

    defp users_path, do: ["sources", Access.at(0), "tables", Access.at(2), "delete_permissions"]

    defp with_secrets do
      document = put_in(V.stored(), url_path(), "postgres://app:marker_value@db/app")

      guarded = [
        %{
          "role" => "guard",
          "permission" => %{
            "filter" => %{},
            "validate_input" => %{
              "type" => "http",
              "definition" => %{
                "url" => "https://host/validate",
                "headers" => [%{"name" => "x-key", "value" => "marker_value"}],
                "timeout" => 10,
                "forward_client_headers" => false
              }
            }
          }
        }
      ]

      document = put_in(document, users_path(), guarded)
      HasuraFixture.put_metadata!(Repo, document, 9)
      document
    end

    test "the source is refused, with the way out and without the value" do
      with_secrets()
      igniter = generate("copy_source", ["--source", "default"])

      igniter = MigrationHelpers.refused(igniter, ~r/^refused: .*credential inline/)
      assert Enum.any?(igniter.issues, &(&1 =~ ~s|System.fetch_env!("NAME")|))
      refute Enum.any?(igniter.issues, &(&1 =~ "marker_value"))
    end

    test "a permission with an inline header is refused, with and without --drop" do
      with_secrets()

      for flags <- [[], ["--drop"]] do
        igniter =
          generate("copy_guard", ["--permission", "public.users:delete:guard"] ++ flags)

        igniter = MigrationHelpers.refused(igniter, ~r/^refused: .*credential inline/)
        refute Enum.any?(igniter.issues, &(&1 =~ "marker_value"))
      end
    end

    test "an address whose value holds none is generated, whatever else is stored" do
      with_secrets()
      igniter = generate("touch_select", ["--permission", "public.articles:select:user"])
      refute source(igniter) =~ "marker_value"
    end
  end

  describe "no address" do
    test "writes an empty transition that runs" do
      igniter = generate("fill_me_in", [])
      assert_has_notice(igniter, "edit the to: values, then run `mix ecto.migrate`")

      text = source(igniter)
      assert text =~ "defmodule Authzura.Test.Repo.Migrations.FillMeIn do"
      assert text =~ "use Ecto.Migration"
      assert text =~ "import Authzura.Migration"
      assert text =~ "transition([])"

      before = document()
      migration = compile(igniter)
      assert :ok = up(migration)
      assert before == document()
      assert :ok = down(migration)
      assert before == document()
    end
  end

  describe "an address flag" do
    test "an existing permission runs up as a no-op change" do
      igniter = generate("touch_select", ["--permission", "public.articles:select:user"])

      text = source(igniter)
      assert text =~ ~s("columns" => ["id", "title"])
      refute text =~ "from: :absent"

      before = document()
      migration = compile(igniter)
      assert :ok = up(migration)
      assert :ok = down(migration)
      assert before == document()
    end

    test "a function permission copy carries its stored index" do
      igniter = generate("touch_fp", ["--function-permission", "public.search:a"])

      assert source(igniter) =~ "at: 1"

      before = document()
      migration = compile(igniter)
      assert :ok = up(migration)
      assert :ok = down(migration)
      assert before == document()
    end

    test "new function permissions take the next indexes, so the migration runs down" do
      igniter =
        generate("grant_search", [
          "--function-permission",
          "public.search:c",
          "--function-permission",
          "public.search:d"
        ])

      assert [{path, content}] = created(igniter)
      assert content =~ "at: 2"
      assert content =~ "at: 3"
      assert content =~ ~r/# .*to: .*fill/i

      filled = String.replace(content, "to: :absent", "to: %{}")
      migration = MigrationHelpers.compile!(Repo, path, filled)

      before = document()
      assert :ok = up(migration)
      refute before == document()
      assert :ok = down(migration)
      assert before == document()
    end

    test "an absent permission is written with from: :absent" do
      igniter = generate("grant_comments", ["--permission", "public.comments:select:user"])

      assert source(igniter) =~ "from: :absent"
      assert source(igniter) =~ ~r/# .*to: .*fill/i
    end

    test "each address flag becomes one step, in the order given" do
      flags = [
        "--table",
        "public.comments",
        "--permission",
        "public.users:select:editor",
        "--relationship",
        "public.articles:object:author",
        "--function",
        "public.search",
        "--function-permission",
        "public.search:b",
        "--source",
        "default"
      ]

      igniter = generate("many_steps", flags)
      text = source(igniter)

      positions =
        for marker <- [
              "{:table, \"default\", {\"public\", \"comments\"}}",
              "{:permission, \"default\", {\"public\", \"users\"}, :select, \"editor\"}",
              "{:relationship, \"default\", {\"public\", \"articles\"}, :object, \"author\"}",
              "{:function, \"default\", {\"public\", \"search\"}}",
              "{:function_permission, \"default\", {\"public\", \"search\"}, \"b\"}",
              "{:source, \"default\"}"
            ] do
          {index, _length} = :binary.match(text, marker)
          index
        end

      assert positions == Enum.sort(positions)

      before = document()
      migration = compile(igniter)
      assert :ok = up(migration)
      assert before == document()
      assert :ok = down(migration)
      assert before == document()
    end

    test "an address on a second source refuses and writes nothing" do
      "other"
      |> generate(["--source", "second"])
      |> MigrationHelpers.refused(~r/^refused: .*second/)
    end
  end

  describe "--drop" do
    test "a table with outgoing, array and incoming relationships runs up and down" do
      with_extras = put_extras()
      HasuraFixture.put_metadata!(Repo, with_extras, 2)

      igniter = generate("drop_users", ["--table", "public.users", "--drop"])

      text = source(igniter)
      {perm, _} = :binary.match(text, ":select, \"auditor\"")
      {rel, _} = :binary.match(text, ":object, \"author\"")
      {table, _} = :binary.match(text, "{:table, \"default\", {\"public\", \"users\"}}")
      assert perm < rel and rel < table

      for name <- ["\"first_article\"", "\"posts\"", "\"user\""] do
        {index, _} = :binary.match(text, name)
        assert index < table
      end

      migration = compile(igniter)
      assert :ok = up(migration)

      document = document()
      refute Enum.any?(V.tables(document), &(&1["table"]["name"] == "users"))

      for table <- V.tables(document) do
        for key <- ["object_relationships", "array_relationships"] do
          refute Enum.any?(table[key] || [], &(&1["name"] in ["author", "user"]))
        end
      end

      assert :ok = down(migration)
      assert document() == with_extras
    end

    test "function permissions dropped together go highest stored index first" do
      before = document()

      for {name, roles} <- [{"drop_fp_ba", ["b", "a"]}, {"drop_fp_ab", ["a", "b"]}] do
        flags = Enum.flat_map(roles, &["--function-permission", "public.search:#{&1}"])
        migration = name |> generate(["--drop" | flags]) |> compile()
        assert :ok = up(migration)
        assert :ok = down(migration)
        assert before == document()
      end
    end

    test "a function permission and its function drop in an order Transition accepts" do
      before = document()

      igniter =
        generate("drop_fp_fn", [
          "--drop",
          "--function-permission",
          "public.search:b",
          "--function",
          "public.search"
        ])

      migration = compile(igniter)
      assert :ok = up(migration)
      refute Map.has_key?(hd(document()["sources"]), "functions")
      assert :ok = down(migration)
      assert before == document()
    end

    test "permissions on other tables that use a dropped relationship are listed" do
      {:ok, filtered} =
        Transition.apply_steps(
          V.stored(),
          [
            {{:permission, "default", {"public", "articles"}, :select, "user"},
             from: V.select(["id", "title"]),
             to: V.select(["id", "title"], %{"author" => %{"id" => %{"_eq" => 1}}})}
          ],
          :up
        )

      HasuraFixture.put_metadata!(Repo, filtered, 2)

      igniter =
        generate("drop_author", ["--relationship", "public.articles:object:author", "--drop"])

      assert_has_warning(
        igniter,
        "permission source default, table public.articles, select permission for role user " <>
          "uses a dropped relationship or table; edit or drop it in this migration"
      )

      assert [_file] = created(igniter)
    end

    test "a function with permissions drops them highest index first" do
      igniter = generate("drop_search", ["--function", "public.search", "--drop"])

      text = source(igniter)
      {b, _} = :binary.match(text, "\"b\"")
      {a, _} = :binary.match(text, "\"a\"")
      assert a < b and text =~ "at: 1" and text =~ "at: 0"

      before = document()
      migration = compile(igniter)
      assert :ok = up(migration)
      document = document()
      refute Map.has_key?(hd(document["sources"]), "functions")

      assert :ok = down(migration)
      restored = document()
      assert restored == before
    end

    test "an incoming foreign-key relationship on the table's own column is found" do
      Repo.query!("DROP TABLE IF EXISTS public.fk_a, public.fk_b")
      Repo.query!("CREATE TABLE public.fk_b (id integer PRIMARY KEY)")

      Repo.query!(
        "CREATE TABLE public.fk_a (id integer PRIMARY KEY, b_id integer REFERENCES public.fk_b (id))"
      )

      on_exit(fn -> Repo.query!("DROP TABLE IF EXISTS public.fk_a, public.fk_b") end)

      {:ok, with_fk} =
        Transition.apply_steps(
          V.stored(),
          [
            {{:table, "default", {"public", "fk_a"}}, from: :absent, to: %{}},
            {{:table, "default", {"public", "fk_b"}}, from: :absent, to: %{}},
            {{:relationship, "default", {"public", "fk_a"}, :object, "b"},
             from: :absent, to: %{"using" => %{"foreign_key_constraint_on" => "b_id"}}}
          ],
          :up
        )

      HasuraFixture.put_metadata!(Repo, with_fk, 2)

      igniter = generate("drop_fk_b", ["--table", "public.fk_b", "--drop"])

      text = source(igniter)
      {rel, _} = :binary.match(text, ":object, \"b\"")
      {table, _} = :binary.match(text, "{\"public\", \"fk_b\"}}")
      assert rel < table

      migration = compile(igniter)
      assert :ok = up(migration)
      refute Enum.any?(V.tables(document()), &(&1["table"]["name"] == "fk_b"))
      assert :ok = down(migration)
      assert document() == with_fk
    end

    test "a single permission drops by itself" do
      igniter = generate("drop_select", ["--permission", "public.users:select:auditor", "--drop"])

      assert source(igniter) =~ "to: :absent"
      migration = compile(igniter)
      before = document()
      assert :ok = up(migration)
      assert :ok = down(migration)
      assert before == document()
    end

    test "a malformed stored document refuses, with and without --drop" do
      source = ["sources", Access.at(0)]

      for malformed <- [
            ["marker_value"],
            "marker_value",
            %{"version" => 3, "sources" => "marker_value"},
            put_in(V.stored(), source ++ ["tables"], "marker_value"),
            V.stored_with_unknown_key(),
            update_in(V.stored(), source ++ ["tables"], &(&1 ++ ["marker_value"])),
            Map.update!(V.stored(), "sources", fn [source] ->
              [source, %{source | "tables" => []}]
            end)
          ],
          flags <- [[], ["--drop"]] do
        Repo.query!("UPDATE hdb_catalog.hdb_metadata SET metadata = $1", [malformed])

        igniter =
          "drop_users"
          |> generate(["--permission", "public.users:select:auditor"] ++ flags)
          |> MigrationHelpers.refused(~r/^refused: the stored metadata is not well formed/)

        refute Enum.any?(igniter.issues, &(&1 =~ "marker_value"))
      end
    end

    test "a stored table with an event trigger refuses without showing its credentials" do
      secret = "fake-header-secret"

      trigger = %{
        "name" => "notify",
        "definition" => %{"enable_manual" => false, "insert" => %{"columns" => "*"}},
        "retry_conf" => %{"num_retries" => 0, "interval_sec" => 10, "timeout_sec" => 60},
        "webhook" => "https://hooks.example.test/notify",
        "headers" => [%{"name" => "X-Token", "value" => secret}]
      }

      stored =
        update_in(V.stored(), ["sources", Access.at(0), "tables", Access.at(0)], fn table ->
          Map.put(table, "event_triggers", [trigger])
        end)

      Repo.query!("UPDATE hdb_catalog.hdb_metadata SET metadata = $1", [stored])

      for flags <- [["--table", "public.articles"], ["--table", "public.articles", "--drop"]] do
        igniter =
          "touch_articles"
          |> generate(flags)
          |> MigrationHelpers.refused(~r/^refused: the stored metadata is not well formed/)

        refute Enum.any?(igniter.issues, &(&1 =~ secret))
        assert created(igniter) == []
      end
    end

    test "an object stored more than once, or under a parent stored more than once, refuses" do
      source = ["sources", Access.at(0)]
      article_role = fn entries -> entries ++ [hd(entries)] end

      for {stored, flag, value} <-
            [
              {update_in(
                 V.stored(),
                 source ++ ["tables", Access.at(0), "select_permissions"],
                 article_role
               ), "--permission", "public.articles:select:user"},
              {update_in(V.stored(), source ++ ["tables"], &(&1 ++ [hd(&1)])), "--permission",
               "public.articles:select:editor"},
              {update_in(V.stored(), source ++ ["tables"], &(&1 ++ [hd(&1)])), "--table",
               "public.articles"},
              {update_in(
                 V.stored(),
                 source ++ ["functions", Access.at(0), "permissions"],
                 article_role
               ), "--function-permission", "public.search:b"}
            ] do
        Repo.query!("UPDATE hdb_catalog.hdb_metadata SET metadata = $1", [stored])

        "twice"
        |> generate([flag, value])
        |> MigrationHelpers.refused(~r/^refused: .*stored more than once/)
      end
    end

    test "an absent object, a source and no address refuse" do
      "drop_missing"
      |> generate(["--table", "public.nothing", "--drop"])
      |> MigrationHelpers.refused(~r/^refused: .*public.nothing.*absent/)

      "drop_source"
      |> generate(["--source", "default", "--drop"])
      |> MigrationHelpers.refused(~r/^refused: .*source/)

      "drop_nothing" |> generate(["--drop"]) |> MigrationHelpers.refused(~r/^refused: .*--drop/)
    end
  end

  describe "files" do
    test "a second migration with the same name takes the next free name" do
      igniter = generate("same_name", [])
      igniter = generate("same_name", [], igniter)

      assert [{first, _}, {second, second_text}] = created(igniter)
      assert first =~ ~r/_same_name\.exs$/
      assert second =~ ~r/_same_name_1\.exs$/
      assert second_text =~ "defmodule Authzura.Test.Repo.Migrations.SameName1 do"
    end

    test "the file is formatter clean", %{out: out} do
      igniter = generate("formatted", ["--permission", "public.articles:select:user"])
      [{path, text}] = created(igniter)

      assert text == (text |> Code.format_string!() |> IO.iodata_to_binary()) <> "\n"

      file = Path.join(out, Path.basename(path))
      File.mkdir_p!(out)
      File.write!(file, text)
      assert {_output, 0} = System.cmd("mix", ["format", "--check-formatted", file], env: [])
    end
  end

  # The stored document plus, on `users`, an outgoing object and array
  # relationship, and an incoming object relationship whose foreign key is on
  # the other table's own column.
  defp put_extras do
    Repo.query!("DROP TABLE IF EXISTS public.fk_c")

    Repo.query!(
      "CREATE TABLE public.fk_c (id integer PRIMARY KEY, user_id integer REFERENCES public.users (id))"
    )

    on_exit(fn -> Repo.query!("DROP TABLE IF EXISTS public.fk_c") end)

    articles = {"public", "articles"}
    users = {"public", "users"}

    {:ok, document} =
      Transition.apply_steps(
        V.stored(),
        [
          {{:table, "default", {"public", "fk_c"}}, from: :absent, to: %{}},
          {{:relationship, "default", {"public", "fk_c"}, :object, "user"},
           from: :absent, to: %{"using" => %{"foreign_key_constraint_on" => "user_id"}}},
          {{:relationship, "default", users, :array, "posts"},
           from: :absent, to: V.users_relationship()},
          {{:relationship, "default", users, :object, "first_article"},
           from: :absent,
           to: %{
             "using" => %{
               "manual_configuration" => %{
                 "remote_table" => %{"schema" => elem(articles, 0), "name" => elem(articles, 1)},
                 "column_mapping" => %{"id" => "author_id"}
               }
             }
           }}
        ],
        :up
      )

    document
  end
end
