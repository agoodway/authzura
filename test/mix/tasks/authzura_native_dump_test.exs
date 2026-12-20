defmodule Mix.Tasks.Authzura.Native.DumpTest do
  use Authzura.CommittedCase

  alias Authzura.{MixTaskHelpers, NativeFixture}
  alias Mix.Tasks.Authzura.Native.Dump

  @moduletag :tmp_dir

  @repo ["--repo", "Authzura.Test.Repo"]

  setup do
    grant = %{table: {"public", "articles"}, operation: :select, columns: ["id"], row_limit: 5}
    NativeFixture.system_role(Repo, "reader", [grant])
    :ok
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
    File.write!(Path.join(dir, "tables/public.gone.json"), "{}")

    assert run(dir, ["--check"]) == {{:shutdown, 1}, "stale: tables/public.gone.json\n", ""}
    assert File.exists?(Path.join(dir, "tables/public.gone.json"))
  end

  test "a run prints each path it deletes", %{tmp_dir: dir} do
    assert {:ok, _output, ""} = run(dir)
    File.mkdir_p!(Path.join(dir, "functions"))
    File.write!(Path.join(dir, "functions/public.gone.json"), "{}")

    assert run(dir) ==
             {:ok, "deleted: functions/public.gone.json\ndumped 2 files\n", ""}
  end

  test "a directory with other files and no roles.json is refused on stderr", %{tmp_dir: dir} do
    File.mkdir_p!(Path.join(dir, "tables"))
    File.write!(Path.join(dir, "tables/other.json"), "{}")

    assert {{:shutdown, 1}, "", error} = run(dir)
    assert error =~ "refused: #{dir} is not a native policy dump"
  end

  test "a missing schema fails with a bounded kind", %{tmp_dir: dir} do
    assert {{:shutdown, 1}, "", error} = run(dir, ["--prefix", "not_installed"])
    assert error =~ "failed: :native_schema_not_installed"
    assert error =~ "native migration"
    refute error =~ "hdb_catalog"
  end

  test "a number too long to read fails with one line and no value", %{tmp_dir: dir} do
    digits = String.duplicate("7", 400)

    Repo.transaction(fn ->
      Repo.query!("SET LOCAL authzura.system_write = 'on'", [], log: false)

      Repo.query!(
        ~s(UPDATE authzura.permissions SET filter = '{"v":1,"where":{"id":{"gt":0.#{digits}}}}'::jsonb),
        [],
        log: false
      )
    end)

    assert {{:shutdown, 1}, "", error} = run(dir)

    assert error ==
             "failed: a number in the select permission of role reader on public.articles " <>
               "has too many digits to read exactly (at most 34 with a decimal point or an exponent, " <>
               "1,024 in a whole number)\n"
  end
end
