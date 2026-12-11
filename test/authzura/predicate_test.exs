defmodule Authzura.PredicateTest do
  use Authzura.DataCase, async: true

  alias Authzura.Adapters.Postgres
  alias Authzura.{Compiler, FilterFixture, Predicate, SqlHelper}
  alias Authzura.Model.Permission

  @ref {"public", "articles"}
  @grant %Permission{role: "reader", table: @ref, operation: :select}
  @predicate {:compare, "id", :eq, {:literal, 3}}
  @guard {:compare, "author_id", :eq, {:literal, 1}}

  setup do
    tables = FilterFixture.tables(Repo)

    ctx =
      Compiler.root_ctx(tables[@ref], tables, FilterFixture.session(%{}), Postgres, :permission)

    {:ok, base} = Compiler.compile({:compare, "id", :gt, {:literal, 1}}, ctx)
    %{ctx: ctx, base: base}
  end

  defp sql(dynamic), do: @ref |> FilterFixture.scoped(dynamic) |> SqlHelper.sql()

  test "unfenced grants preserve SQL for all kinds", %{ctx: ctx, base: base} do
    for kind <- [:filter, :write_filter, :check] do
      assert {:ok, result} = Predicate.compose(@grant, kind, base, ctx)
      assert sql(result) == sql(base)
      assert {:ok, nil} = Predicate.compose(@grant, kind, nil, ctx)
    end
  end

  test "one CASE for each fenced predicate, guarded writes even without a base check", %{
    ctx: ctx,
    base: base
  } do
    grant = %{@grant | fenced_filter: @predicate, fenced_check: @predicate, fence_guard: @guard}

    for kind <- [:filter, :write_filter, :check], condition <- [base, nil] do
      assert {:ok, result} = Predicate.compose(grant, kind, condition, ctx)
      assert SqlHelper.occurrences(sql(result), "CASE WHEN") == 1
      if kind != :filter, do: assert(sql(result) =~ "author_id")
    end
  end

  test "a fenced write cannot omit its select guard", %{ctx: ctx, base: base} do
    grant = %{@grant | fenced_filter: @predicate, fenced_check: @predicate}

    for kind <- [:write_filter, :check] do
      assert {:error, :forbidden} = Predicate.compose(grant, kind, base, ctx)
    end
  end

  test "tenant session values obey the same list and pattern limits as literals", %{
    ctx: ctx,
    base: base
  } do
    for {op, value} <- [
          {:like, "a\\"},
          {:ilike, String.duplicate("x", 1025)},
          {:in, "{" <> String.duplicate("a,", 10_000) <> "a}"}
        ] do
      session = FilterFixture.session(%{"x-hasura-probe" => value})
      ast = {:compare, "title", op, {:session, "x-hasura-probe"}}
      context = %{ctx | session: session}
      assert {:ok, _} = Compiler.compile_public(ast, context)

      assert {:error, :forbidden} =
               Predicate.compose(%{@grant | fenced_filter: ast}, :filter, base, context)
    end
  end
end
