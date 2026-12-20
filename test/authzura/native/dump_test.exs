defmodule Authzura.Native.DumpTest do
  use Authzura.CommittedCase

  alias Authzura.Native.Dump
  alias Authzura.NativeFixture

  @moduletag :tmp_dir

  @articles {"public", "articles"}

  setup do
    grant = %{
      table: @articles,
      operation: :select,
      columns: ["title", "id"],
      filter: %{"v" => 1, "where" => %{"id" => %{"gt" => 1}}},
      row_limit: 5
    }

    id = NativeFixture.system_role(Repo, "reader", [grant])
    sql("INSERT INTO authzura.tracked_tables VALUES ('public','users')")

    sql("""
    INSERT INTO authzura.relationships
    VALUES ('public','articles','author','object','public','users','{author_id}','{id}')
    """)

    sql("INSERT INTO authzura.tracked_functions VALUES ('public','search')")

    sql(
      "INSERT INTO authzura.function_permissions VALUES ('public','search','#{id}'::text::uuid)"
    )

    %{id: id}
  end

  defp sql(statement) do
    {:ok, _} =
      Repo.transaction(fn ->
        Repo.query!("SET LOCAL authzura.system_write = 'on'", [], log: false)
        Repo.query!(statement, [], log: false)
      end)
  end

  defp read!(dir, path), do: dir |> Path.join(path) |> File.read!()
  defp quiet, do: [output: fn _line -> :ok end]

  # The role names in `roles.json`, in file order.
  defp role_names(dir),
    do:
      dir
      |> read!("roles.json")
      |> Jason.decode!()
      |> Map.fetch!("roles")
      |> Enum.map(& &1["name"])

  test "writes roles, one file per table and one per function", %{tmp_dir: dir, id: id} do
    assert {:ok, 4} = Dump.write(Repo, dir)

    assert dir
           |> Path.join("**/*.json")
           |> Path.wildcard()
           |> Enum.map(&Path.relative_to(&1, dir))
           |> Enum.sort() ==
             [
               "functions/public.search.json",
               "roles.json",
               "tables/public.articles.json",
               "tables/public.users.json"
             ]

    assert dir |> read!("roles.json") |> Jason.decode!() == %{
             "format" => "authzura.native",
             "version" => 1,
             "roles" => [%{"description" => nil, "id" => id, "name" => "reader"}]
           }

    table = dir |> read!("tables/public.articles.json") |> Jason.decode!()
    assert table["table"] == %{"schema" => "public", "name" => "articles"}

    assert [
             %{
               "name" => "author",
               "kind" => "object",
               "target" => %{"schema" => "public", "name" => "users"},
               "local_columns" => ["author_id"],
               "remote_columns" => ["id"]
             }
           ] = table["relationships"]

    assert %{"reader" => select} = table["permissions"]["select"]
    assert select["columns"] == ["id", "title"]
    assert select["filter"] == %{"v" => 1, "where" => %{"id" => %{"gt" => 1}}}
    assert select["row_limit"] == 5
    assert select["check"] == nil
    assert table["permissions"]["insert"] == %{}
    assert table["permissions"]["update"] == %{}
    assert table["permissions"]["delete"] == %{}

    assert dir |> read!("functions/public.search.json") |> Jason.decode!() ==
             %{"function" => %{"schema" => "public", "name" => "search"}, "roles" => ["reader"]}

    refute read!(dir, "tables/public.articles.json") =~ id
    assert String.ends_with?(read!(dir, "roles.json"), "}\n")
    assert read!(dir, "roles.json") =~ ~s(\n      "description": null,\n)
  end

  test "two writes of the same rules are byte equal", %{tmp_dir: dir} do
    assert {:ok, 4} = Dump.write(Repo, Path.join(dir, "one"))
    assert {:ok, 4} = Dump.write(Repo, Path.join(dir, "two"))
    assert {:ok, 4} = Dump.write(Repo, Path.join(dir, "one"))

    for path <-
          ["roles.json", "tables/public.articles.json", "functions/public.search.json"] do
      assert read!(Path.join(dir, "one"), path) == read!(Path.join(dir, "two"), path)
    end
  end

  test "check is ok after a write and names a changed table", %{tmp_dir: dir} do
    assert {:ok, 4} = Dump.write(Repo, dir)
    assert :ok = Dump.check(Repo, dir)

    sql("UPDATE authzura.permissions SET row_limit = 9")
    assert {:stale, ["tables/public.articles.json"]} = Dump.check(Repo, dir)
    assert File.read!(Path.join(dir, "tables/public.articles.json")) =~ ~s("row_limit": 5)
  end

  test "check lists a file a dropped table left behind and write deletes it", %{tmp_dir: dir} do
    assert {:ok, 4} = Dump.write(Repo, dir)
    sql("DELETE FROM authzura.relationships")
    sql("DELETE FROM authzura.tracked_tables WHERE table_name = 'users'")

    assert {:stale, ["tables/public.articles.json", "tables/public.users.json"]} =
             Dump.check(Repo, dir)

    assert {:ok, 3} = Dump.write(Repo, dir, output: &send(self(), {:out, &1}))
    assert_received {:out, "deleted: tables/public.users.json"}
    refute File.exists?(Path.join(dir, "tables/public.users.json"))
    assert :ok = Dump.check(Repo, dir)
  end

  test "a missing file is stale", %{tmp_dir: dir} do
    assert {:ok, 4} = Dump.write(Repo, dir)
    File.rm!(Path.join(dir, "roles.json"))
    assert {:stale, ["roles.json"]} = Dump.check(Repo, dir)
  end

  test "write refuses a directory with other json files and no roles.json", %{tmp_dir: dir} do
    File.mkdir_p!(Path.join(dir, "tables"))
    File.write!(Path.join(dir, "tables/other.json"), "{}")

    assert {:error, {:not_a_dump, ^dir}} = Dump.write(Repo, dir, quiet())
    assert File.exists?(Path.join(dir, "tables/other.json"))
    refute File.exists?(Path.join(dir, "roles.json"))
  end

  test "refuses an empty directory name and a symbolic link", %{tmp_dir: dir} do
    assert {:error, :no_directory} = Dump.write(Repo, "")
    target = Path.join(dir, "elsewhere")
    File.mkdir_p!(target)
    File.ln_s!(target, Path.join(dir, "tables"))
    link = Path.join(dir, "tables")
    assert {:error, {:unsafe_path, ^link}} = Dump.check(Repo, dir)
  end

  test "refuses a table name that is not a safe file name", %{tmp_dir: dir} do
    sql("INSERT INTO authzura.tracked_tables VALUES ('public','../up')")
    assert {:error, {:unsafe_name, :table}} = Dump.write(Repo, dir)
    refute File.exists?(Path.join(dir, "roles.json"))
  end

  test "a missing schema is reported", %{tmp_dir: dir} do
    assert {:error, :native_schema_not_installed} = Dump.write(Repo, dir, prefix: "not_installed")
  end

  defp filter!(json), do: sql("UPDATE authzura.permissions SET filter = '#{json}'::jsonb")
  defp operand(json), do: ~s({"v":1,"where":{"id":{"gt":#{json}}}})

  describe "numbers" do
    test "a change in a digit beyond float precision is stale", %{tmp_dir: dir} do
      filter!(operand("1.5"))
      assert {:ok, 4} = Dump.write(Repo, dir)
      assert :ok = Dump.check(Repo, dir)

      filter!(operand("1.50000000000000000001"))
      assert {:stale, ["tables/public.articles.json"]} = Dump.check(Repo, dir)
    end

    test "a number below the float range is written exactly", %{tmp_dir: dir} do
      filter!(operand("1e-310"))
      assert {:ok, 4} = Dump.write(Repo, dir)
      assert :ok = Dump.check(Repo, dir)
      assert read!(dir, "tables/public.articles.json") =~ ~r/"gt": 0\.0{309}1\n/

      filter!(operand("1e-311"))
      assert {:stale, ["tables/public.articles.json"]} = Dump.check(Repo, dir)
    end

    test "a number too long to read is refused without the stored value", %{tmp_dir: dir} do
      digits = String.duplicate("7", 400)
      filter!(operand("0." <> digits))

      error = {:error, {:invalid_json, %{role: "reader", table: @articles, operation: "select"}}}
      assert error == Dump.write(Repo, dir)
      assert error == Dump.check(Repo, dir)
      refute inspect(error) =~ digits
      assert File.ls!(dir) == []
    end

    test "two writes stay byte equal with an inexact number in the rules", %{tmp_dir: dir} do
      filter!(operand("0.1"))
      assert {:ok, 4} = Dump.write(Repo, Path.join(dir, "one"))
      assert {:ok, 4} = Dump.write(Repo, Path.join(dir, "two"))
      assert read!(dir, "one/tables/public.articles.json") =~ ~s("gt": 0.1)

      assert read!(dir, "one/tables/public.articles.json") ==
               read!(dir, "two/tables/public.articles.json")
    end

    test "digits inside strings and other number forms are untouched", %{tmp_dir: dir} do
      filter!(~s({"v":1,"where":{"title":{"in":["a1","b\\"2",-3,4.25e2]}}}))
      assert {:ok, 4} = Dump.write(Repo, dir)
      assert :ok = Dump.check(Repo, dir)

      assert %{"where" => %{"title" => %{"in" => ["a1", "b\"2", -3, _]}}} =
               dir
               |> read!("tables/public.articles.json")
               |> Jason.decode!()
               |> get_in(["permissions", "select", "reader", "filter"])
    end

    test "a number and a string of the same digits give different files", %{tmp_dir: dir} do
      filter!(operand("1.5"))
      assert {:ok, 4} = Dump.write(Repo, dir)
      number = read!(dir, "tables/public.articles.json")

      filter!(operand(~s("1.5")))
      assert {:stale, ["tables/public.articles.json"]} = Dump.check(Repo, dir)
      assert {:ok, 4} = Dump.write(Repo, dir)
      string = read!(dir, "tables/public.articles.json")

      assert number =~ ~s("gt": 1.5)
      assert string =~ ~s("gt": "1.5")
    end
  end

  describe "changes to the policy" do
    test "a role rename is stale in the roles, the table and the function", %{tmp_dir: dir} do
      assert {:ok, 4} = Dump.write(Repo, dir)
      sql("UPDATE authzura.roles SET name = 'viewer'")

      assert {:stale,
              ["functions/public.search.json", "roles.json", "tables/public.articles.json"]} =
               Dump.check(Repo, dir)
    end

    test "a changed relationship is stale", %{tmp_dir: dir} do
      assert {:ok, 4} = Dump.write(Repo, dir)
      sql("UPDATE authzura.relationships SET local_columns = '{editor_id}'")
      assert {:stale, ["tables/public.articles.json"]} = Dump.check(Repo, dir)
    end

    test "a changed function grant is stale", %{tmp_dir: dir} do
      assert {:ok, 4} = Dump.write(Repo, dir)
      sql("DELETE FROM authzura.function_permissions")
      assert {:stale, ["functions/public.search.json"]} = Dump.check(Repo, dir)
    end

    test "a change to any field of a grant or a role is stale", %{tmp_dir: dir} do
      table = ["tables/public.articles.json"]
      assert {:ok, 4} = Dump.write(Repo, dir)

      for {statement, stale} <- [
            {"UPDATE authzura.roles SET description = 'Reads articles'", ["roles.json"]},
            {"UPDATE authzura.permissions SET allow_aggregations = true", table},
            {"UPDATE authzura.permissions SET root_fields = '{select}'", table},
            {"UPDATE authzura.permissions SET root_fields = '{}'", table},
            {"UPDATE authzura.permissions SET backend_only = true", table},
            {"UPDATE authzura.permissions SET row_limit = NULL", table},
            {"UPDATE authzura.permissions SET filter = NULL", table}
          ] do
        sql(statement)
        assert {:stale, ^stale} = Dump.check(Repo, dir), statement
        assert {:ok, 4} = Dump.write(Repo, dir, quiet())
      end
    end

    test "a change to the check or the presets of a write grant is stale", %{tmp_dir: dir} do
      sql("UPDATE authzura.permissions SET operation = 'update', row_limit = NULL")
      table = ["tables/public.articles.json"]
      assert {:ok, 4} = Dump.write(Repo, dir)

      for column <- ["\"check\"", "presets"] do
        document = ~s({"v":1,"where":{"id":{"gt":2}},"set":{"title":{"literal":"x"}}})
        sql("UPDATE authzura.permissions SET #{column} = '#{document}'::jsonb")
        assert {:stale, ^table} = Dump.check(Repo, dir), column
        assert {:ok, 4} = Dump.write(Repo, dir, quiet())
      end
    end

    test "roles, grants and function roles are sorted by name, not by id", %{tmp_dir: dir} do
      first = "00000000-0000-4000-8000-000000000001"
      last = "ffffffff-ffff-4fff-8fff-ffffffffffff"

      # `beta` has the lower id and is inserted first; `alpha` sorts first by name.
      for {id, name} <- [{first, "beta"}, {last, "alpha"}] do
        sql("INSERT INTO authzura.roles (id, name, is_system) VALUES ('#{id}', '#{name}', true)")

        sql("""
        INSERT INTO authzura.permissions (role_id, table_schema, table_name, operation, columns)
        VALUES ('#{id}', 'public', 'articles', 'select', '{id}')
        """)

        sql("INSERT INTO authzura.function_permissions VALUES ('public','search','#{id}')")
      end

      assert {:ok, 4} = Dump.write(Repo, dir)
      names = ["alpha", "beta", "reader"]

      assert names == role_names(dir)

      assert names ==
               dir
               |> read!("functions/public.search.json")
               |> Jason.decode!()
               |> Map.fetch!("roles")

      file = read!(dir, "tables/public.articles.json")

      assert names ==
               for(
                 [name] <-
                   Regex.scan(~r/^      "(alpha|beta|reader)": \{$/m, file,
                     capture: :all_but_first
                   ),
                 do: name
               )
    end

    test "two table names that differ only in letter case are refused", %{tmp_dir: dir} do
      sql("INSERT INTO authzura.tracked_tables VALUES ('public','Articles')")
      assert {:error, {:name_clash, :table}} = Dump.write(Repo, dir)
      assert File.ls!(dir) == []
    end
  end

  describe "the directory" do
    test "a leftover partial file is stale, and a write removes it", %{tmp_dir: dir} do
      assert {:ok, 4} = Dump.write(Repo, dir)
      File.write!(Path.join(dir, ".roles.json.authzura-tmp"), "{")
      File.write!(Path.join(dir, "tables/.public.articles.json.authzura-tmp"), "{")

      assert {:stale, [".roles.json.authzura-tmp", "tables/.public.articles.json.authzura-tmp"]} =
               Dump.check(Repo, dir)

      assert {:ok, 4} = Dump.write(Repo, dir, output: &send(self(), {:out, &1}))
      assert_received {:out, "deleted: .roles.json.authzura-tmp"}
      assert_received {:out, "deleted: tables/.public.articles.json.authzura-tmp"}
      assert :ok = Dump.check(Repo, dir)
    end

    test "an interrupted first write is completed", %{tmp_dir: dir} do
      File.mkdir_p!(Path.join(dir, "tables"))
      File.write!(Path.join(dir, "tables/.public.articles.json.authzura-tmp"), "{")
      assert {:ok, 4} = Dump.write(Repo, dir, quiet())
      assert :ok = Dump.check(Repo, dir)
    end

    test "a foreign roles.json is refused and nothing changes", %{tmp_dir: dir} do
      File.mkdir_p!(Path.join(dir, "tables"))
      File.write!(Path.join(dir, "tables/mine.json"), "mine")

      for foreign <- [
            ~s({"a": 1}),
            ~s([1]),
            ~s([{"id": "x", "name": "y"}]),
            "not json",
            "[]\n",
            ~s([{"id":1,"name":2,"description":3}]),
            ~s({"format": "authzura.native", "version": 2, "roles": []})
          ] do
        File.write!(Path.join(dir, "roles.json"), foreign)
        assert {:error, {:not_a_dump, ^dir}} = Dump.write(Repo, dir, quiet())
        assert read!(dir, "roles.json") == foreign
        assert read!(dir, "tables/mine.json") == "mine"
        assert Path.wildcard(Path.join(dir, "**/*")) |> length() == 3
      end
    end

    test "a dump with no roles is refreshed", %{tmp_dir: dir} do
      File.mkdir_p!(Path.join(dir, "tables"))

      File.write!(
        Path.join(dir, "roles.json"),
        ~s({"format": "authzura.native", "version": 1, "roles": []})
      )

      File.write!(Path.join(dir, "tables/old.json"), "{}")
      assert {:ok, 4} = Dump.write(Repo, dir, quiet())
      refute File.exists?(Path.join(dir, "tables/old.json"))
    end

    test "a directory that holds a metadata dump is refused", %{tmp_dir: dir} do
      File.write!(Path.join(dir, "source.json"), ~s({"name": "default"}))
      assert {:error, {:not_a_dump, ^dir}} = Dump.write(Repo, dir, quiet())
      assert File.ls!(dir) == ["source.json"]
    end

    test "a destination that is a symbolic link is refused", %{tmp_dir: tmp} do
      target = Path.join(tmp, "target")
      link = Path.join(tmp, "link")
      File.mkdir_p!(target)
      File.ln_s!(target, link)

      for dir <- [link, link <> "/"] do
        assert {:error, {:unsafe_path, ^link}} = Dump.write(Repo, dir, quiet())
        assert {:error, {:unsafe_path, ^link}} = Dump.check(Repo, dir)
      end

      assert File.ls!(target) == []
      assert {:ok, 4} = Dump.write(Repo, Path.join(link, "below"), quiet())
    end
  end
end
