defmodule Authzura.Sources.Hasura.Apply.SummaryTest do
  use ExUnit.Case, async: true

  alias Authzura.HasuraFixture
  alias Authzura.Sources.Hasura.Apply.Summary

  @articles {"public", "articles"}

  defp select(role, permission),
    do: %{table: @articles, select_permissions: [%{role: role, permission: permission}]}

  defp grant(operation, role, permission) do
    %{table: @articles}
    |> Map.put(:"#{operation}_permissions", [%{role: role, permission: permission}])
  end

  defp doc(tables, opts \\ []), do: HasuraFixture.metadata(tables, opts)

  defp widened_lines(new, old) do
    summary = Summary.build(new, old)
    for "widened " <> _rest = line <- Summary.lines(summary), do: line
  end

  describe "build/2" do
    test "nothing stored: every table and section changed, every grant new" do
      new = doc([select("user", %{columns: ["id"], filter: %{}})])

      assert %{
               changed: %{sections: ["sources", "version"], tables: ["public.articles"]},
               removed: [],
               widened: [{"user", "public.articles", :select, :new_grant}]
             } = Summary.build(new, nil)
    end

    test "the same document changes nothing" do
      same = doc([select("user", %{columns: ["id"], filter: %{}})])

      assert %{changed: %{sections: [], tables: []}, removed: [], widened: []} =
               Summary.build(same, same)

      assert Summary.lines(Summary.build(same, same)) == []
    end

    test "a dropped grant is removed, not widened" do
      old = doc([select("user", %{columns: ["id"], filter: %{}})])
      new = doc([%{table: @articles}])

      assert %{removed: [{"user", "public.articles", :select}], widened: []} =
               Summary.build(new, old)

      assert "removed user public.articles select" in Summary.lines(Summary.build(new, old))
    end
  end

  describe "widened lines" do
    test "a new grant" do
      old = doc([%{table: @articles}])
      new = doc([grant(:insert, "user", %{check: %{}, columns: ["id"]})])

      assert widened_lines(new, old) == ["widened user public.articles insert new grant"]
    end

    test "a filter removed" do
      old = doc([select("user", %{columns: ["id"], filter: %{"id" => %{"_eq" => 1}}})])
      new = doc([select("user", %{columns: ["id"], filter: %{}})])

      assert widened_lines(new, old) == ["widened user public.articles select filter removed"]
    end

    test "a check removed by dropping the key" do
      old = doc([grant(:insert, "user", %{check: %{"id" => %{"_eq" => 1}}, columns: ["id"]})])
      new = doc([grant(:insert, "user", %{columns: ["id"]})])

      assert widened_lines(new, old) == ["widened user public.articles insert filter removed"]
    end

    test "a filter changed names the change, never the values" do
      old = doc([select("user", %{columns: ["id"], filter: %{"id" => %{"_eq" => 1}}})])
      new = doc([select("user", %{columns: ["id"], filter: %{"id" => %{"_eq" => 42}}})])

      assert widened_lines(new, old) == ["widened user public.articles select filter changed"]
      refute Enum.join(Summary.lines(Summary.build(new, old)), "\n") =~ "42"
    end

    test "a filter added to an empty one is a filter change" do
      old = doc([grant(:update, "user", %{columns: ["id"], filter: %{}})])
      new = doc([grant(:update, "user", %{columns: ["id"], filter: %{"id" => %{"_eq" => 1}}})])

      assert widened_lines(new, old) == ["widened user public.articles update filter changed"]
    end

    test "select columns added, including to *" do
      old = doc([select("user", %{columns: ["id"], filter: %{}})])

      for columns <- [["id", "title"], "*"] do
        new = doc([select("user", %{columns: columns, filter: %{}})])

        assert widened_lines(new, old) == [
                 "widened user public.articles select columns added"
               ]
      end
    end

    test "fewer columns, or from *, is not a widening" do
      old = doc([select("user", %{columns: "*", filter: %{}})])
      new = doc([select("user", %{columns: ["id"], filter: %{}})])

      assert widened_lines(new, old) == []
    end

    test "select aggregations allowed" do
      old = doc([select("user", %{columns: ["id"], filter: %{}})])
      new = doc([select("user", %{columns: ["id"], filter: %{}, allow_aggregations: true})])

      assert widened_lines(new, old) == [
               "widened user public.articles select aggregations allowed"
             ]
    end

    test "inherited_roles changed" do
      old = doc([])
      new = doc([], inherited_roles: [%{role_name: "staff", role_set: ["user", "editor"]}])

      assert widened_lines(new, old) == ["widened inherited_roles"]
    end

    test "a grant in another source is compared per source" do
      table = %{"table" => %{"schema" => "public", "name" => "articles"}}

      other =
        Map.put(table, "select_permissions", [
          %{"role" => "user", "permission" => %{"columns" => ["id"], "filter" => %{}}}
        ])

      old = doc([select("user", %{columns: ["id"], filter: %{}})], sources: [source(table)])
      new = doc([select("user", %{columns: ["id"], filter: %{}})], sources: [source(other)])

      assert widened_lines(new, old) == ["widened user public.articles select new grant"]
    end
  end

  describe "table_index/1" do
    test "keys every table by source, schema and name" do
      document = doc([%{table: @articles}])

      assert %{{"default", "public", "articles"} => %{"table" => _}} =
               Summary.table_index(document)
    end
  end

  defp source(table), do: %{"name" => "other", "kind" => "postgres", "tables" => [table]}
end
