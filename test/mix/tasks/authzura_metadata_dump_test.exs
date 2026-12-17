defmodule Mix.Tasks.Authzura.Metadata.DumpTest do
  use Authzura.CommittedCase

  alias Authzura.{HasuraFixture, MixTaskHelpers}
  alias Mix.Tasks.Authzura.Metadata.Dump

  @moduletag :tmp_dir

  @repo ["--repo", "Authzura.Test.Repo"]

  setup do
    HasuraFixture.isolate_catalog!(Repo)
    store!("title")
  end

  # Metadata whose one permission filters `column` by the value `sensitive`.
  defp store!(column) do
    filter = %{column => %{"_eq" => "sensitive"}}

    HasuraFixture.put_metadata!(
      Repo,
      HasuraFixture.metadata([
        %{
          table: {"public", "articles"},
          select_permissions: HasuraFixture.select_permissions("user", ["id"], filter)
        }
      ])
    )
  end

  defp run(dir, args \\ []),
    do: MixTaskHelpers.run_split(Dump, @repo ++ ["--dir", dir] ++ args)

  test "--dir and --repo are required and an unknown option is rejected", %{tmp_dir: dir} do
    assert_raise Mix.Error, ~r/--dir is required/, fn -> Dump.run(@repo) end
    assert_raise Mix.Error, ~r/--repo is required/, fn -> Dump.run(["--dir", dir]) end

    assert_raise Mix.Error, ~r/invalid arguments/, fn ->
      Dump.run(@repo ++ ["--dir", dir, "--nope"])
    end
  end

  test "dumps, then --check is unchanged", %{tmp_dir: dir} do
    assert run(dir) == {:ok, "dumped 2 files\n", ""}
    assert File.exists?(Path.join(dir, "tables/public.articles.json"))
    assert run(dir, ["--check"]) == {:ok, "unchanged\n", ""}
  end

  test "--check exits 1 on a stale directory, printing paths and no value", %{tmp_dir: dir} do
    assert {:ok, _output, ""} = run(dir)
    store!("status")
    File.write!(Path.join(dir, "tables/public.gone.json"), "{}")
    before = File.read!(Path.join(dir, "tables/public.articles.json"))

    assert run(dir, ["--check"]) ==
             {{:shutdown, 1},
              "stale: tables/public.articles.json\nstale: tables/public.gone.json\n", ""}

    assert File.read!(Path.join(dir, "tables/public.articles.json")) == before
  end

  test "a run prints each path it deletes", %{tmp_dir: dir} do
    assert {:ok, _output, ""} = run(dir)
    HasuraFixture.put_file!(dir, "functions/public.gone.json", "{}")
    HasuraFixture.put_file!(dir, "tables/public.gone.json", "{}")

    assert run(dir) ==
             {:ok,
              "deleted: functions/public.gone.json\ndeleted: tables/public.gone.json\ndumped 2 files\n",
              ""}
  end

  test "both modes name what the files do not cover before the last line", %{tmp_dir: dir} do
    {document, _version} = HasuraFixture.stored!(Repo)
    other = %{"name" => "other\nunchanged", "kind" => "mssql", "configuration" => "sensitive"}

    document
    |> Map.update!("sources", &(&1 ++ [other]))
    |> Map.merge(%{"actions" => [%{"name" => "sensitive"}], "custom_types" => %{"enums" => []}})
    |> then(&HasuraFixture.put_metadata!(Repo, &1))

    notes = "not covered: actions\nnot covered: other\\nunchanged\n"
    assert run(dir) == {:ok, notes <> "dumped 2 files\n", ""}
    assert run(dir, ["--check"]) == {:ok, notes <> "unchanged\n", ""}
  end

  test "an empty --dir and a directory no dump wrote exit 1", %{tmp_dir: dir} do
    File.cd!(dir, fn ->
      assert run("") == {{:shutdown, 1}, "", "refused: --dir is empty\n"}
    end)

    HasuraFixture.put_file!(dir, "tables/mine.json", "{}")
    assert {{:shutdown, 1}, "", "refused: " <> rest} = run(dir)
    assert rest =~ dir
    assert rest =~ "has no source.json"
    assert File.exists?(Path.join(dir, "tables/mine.json"))

    HasuraFixture.put_file!(dir, "source.json", ~s({"name": "other"}))
    assert {{:shutdown, 1}, "", "refused: " <> named} = run(dir)
    assert named =~ "source.json names another source"
  end

  test "an inline credential exits 1 and is never printed", %{tmp_dir: dir} do
    {document, _version} = HasuraFixture.stored!(Repo)

    inline =
      put_in(
        document,
        ["sources", Access.at(0), "configuration", "connection_info", "database_url"],
        "postgres://app:hunter2@db/app"
      )

    HasuraFixture.put_metadata!(Repo, inline)

    for args <- [[], ["--check"]] do
      assert {{:shutdown, 1}, "", "refused: " <> _ = errors} = run(dir, args)
      assert errors =~ "sources.default.configuration.connection_info.database_url"
      refute errors =~ "hunter2"
    end

    assert File.ls!(dir) == []
  end

  test "--source names the source, by default the configured one", %{tmp_dir: dir} do
    refusal = ~s(refused: no source named "other" in the stored metadata\n)
    assert run(dir, ["--source", "other"]) == {{:shutdown, 1}, "", refusal}

    Application.put_env(:authzura, :metadata_source, "other")
    on_exit(fn -> Application.delete_env(:authzura, :metadata_source) end)

    assert run(dir) == {{:shutdown, 1}, "", refusal}
    assert {:ok, "dumped 2 files\n", ""} = run(dir, ["--source", "default"])
  end

  test "a database that stores no metadata says so", %{tmp_dir: dir} do
    HasuraFixture.drop_catalog!(Repo)
    assert run(dir) == {{:shutdown, 1}, "", "refused: the database stores no metadata\n"}
  end

  test "a symbolic link exits 1 with the refusal on stderr", %{tmp_dir: tmp} do
    dir = Path.join(tmp, "metadata")
    File.mkdir_p!(dir)
    File.ln_s!(tmp, Path.join(dir, "tables"))

    assert {{:shutdown, 1}, "", "refused: " <> rest} = run(dir)
    assert rest =~ Path.join(dir, "tables")
  end

  test "database and file errors exit 1 with the failure on stderr", %{tmp_dir: tmp} do
    file = Path.join(tmp, "file")
    File.write!(file, "")
    assert {{:shutdown, 1}, "", "failed: could not " <> _} = run(file)

    Repo.query!("ALTER TABLE hdb_catalog.hdb_metadata RENAME COLUMN resource_version TO rv")
    assert run(tmp) == {{:shutdown, 1}, "", "failed: database error undefined_column\n"}

    Repo.query!("ALTER TABLE hdb_catalog.hdb_metadata RENAME TO hdb_action_log")
    assert {{:shutdown, 1}, "", "refused: hdb_catalog has no" <> _} = run(tmp)
  end
end
