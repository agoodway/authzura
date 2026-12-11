defmodule Authzura.WriteScopeFenceTest do
  use Authzura.CommittedCase

  alias Authzura.{HasuraFixture, SqlHelper, Store, TestSource, WriteScope}
  alias Authzura.Model.Permission
  alias Authzura.Parity.Fixture
  alias Authzura.Test.Schemas.Article

  @ref {"public", "articles"}
  @key {"editor", @ref, :update}

  setup %{test: instance} do
    Fixture.seed!(Repo)
    metadata = HasuraFixture.metadata([%{table: @ref}])
    snapshot = HasuraFixture.snapshot!(Repo, metadata)

    permission = %Permission{
      role: "editor",
      table: @ref,
      operation: :update,
      columns: ["title"],
      filter: {:compare, "author_id", :eq, {:literal, 1}},
      fence_guard: {:compare, "org_id", :eq, {:literal, 1}},
      fenced_filter: {:compare, "is_published", :eq, {:literal, false}},
      fenced_check: {:compare, "title", :neq, {:literal, "blocked"}}
    }

    agent =
      start_supervised!({TestSource, snapshot: %{snapshot | permissions: %{@key => permission}}})

    start_supervised!({Authzura, name: instance, repo: Repo, source: {TestSource, agent: agent}})
    :ok = Authzura.reload(instance)
    %{session: HasuraFixture.session!("editor")}
  end

  test "update target and post-write check each fence behind the select guard", %{
    test: instance,
    session: session
  } do
    assert {:ok, scope} = Authzura.write_scope(Article, session, :update, instance: instance)
    target = SqlHelper.sql(select(scope.target, [a], a.id))
    check = SqlHelper.sql(select(scope.check, [a], a.id))
    assert target =~ "author_id"
    assert target =~ "is_published"
    assert check =~ "title"

    for sql <- [target, check] do
      assert sql =~ "org_id"
      assert SqlHelper.occurrences(sql, "CASE WHEN") == 1
    end

    assert Repo.all(select(scope.target, [a], a.id)) == [1]
    assert Repo.all(from(a in scope.check, select: a.id, order_by: a.id)) == [1, 2, 3]
  end

  test "a write permission only in the operation index is honoured", %{
    test: instance,
    session: session
  } do
    {:ok, generation} = Store.current(instance)
    indexed = %{generation | snapshot: %{generation.snapshot | permissions: %{}}}
    assert {:ok, scope} = WriteScope.build(Article, session, :update, indexed)
    assert scope.columns == ["title"]
  end

  test "tenant update check with no base check is enforced", %{test: instance, session: session} do
    assert {:ok, scope} = Authzura.write_scope(Article, session, :update, instance: instance)

    assert {:error, :forbidden} =
             Repo.transaction(fn ->
               assert {1, _} = Repo.update_all(scope.target, set: [title: "blocked"])

               unless Repo.exists?(where(scope.check, [a], a.id == 1)),
                 do: Repo.rollback(:forbidden)
             end)

    assert Repo.get!(Article, 1).title == "Alpha"
  end
end
