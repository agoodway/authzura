defmodule Authzura.Integration.NativeSideChannelTest do
  use Authzura.CommittedCase

  alias Authzura.Native.Migration.Runner
  alias Authzura.NativeFixture
  alias Authzura.Sources.Native
  alias Ecto.Adapters.SQL
  alias Postgrex.Error, as: PostgresError

  defmodule Comment do
    @moduledoc false
    use Ecto.Schema

    @type t :: %__MODULE__{}
    @schema_prefix "fence_probe"
    schema "comments" do
      field(:body, :string)
    end
  end

  @comments {"fence_probe", "comments"}
  @articles {"fence_probe", "articles"}
  @users {"fence_probe", "users"}
  @orgs {"fence_probe", "organizations"}
  @visible %{"article" => %{"author" => %{"org" => %{"id" => %{"eq" => 3}}}}}
  @probe %{"v" => 1, "where" => %{"body" => %{"like" => "%7"}}}
  @read %{table: @comments, operation: :select, columns: ~w(id article_id body)}
  @write %{table: @comments, operation: :update, columns: ["body"]}
  @parent %{table: @articles, operation: :select, columns: ["id"]}

  setup %{test: instance} do
    base =
      NativeFixture.system_role(Repo, "reader", [
        Map.put(@read, :filter, %{"v" => 1, "where" => @visible}),
        @write,
        @parent
      ])

    {:ok, :ok} =
      Repo.transaction(fn ->
        Runner.run(
          Repo,
          [
            {{:tracked_table, @users}, from: :absent, to: %{}},
            {{:tracked_table, @orgs}, from: :absent, to: %{}},
            relationship(@comments, :object, "article", @articles, "article_id", "id"),
            relationship(@articles, :object, "author", @users, "author_id", "id"),
            relationship(@users, :object, "org", @orgs, "org_id", "id"),
            relationship(@articles, :array, "comments", @comments, "id", "article_id")
          ],
          :up
        )
      end)

    # The fixture gives comment 23 a NULL article_id. Its body has the
    # hidden marker, which makes the fixture's LIKE operator raise.
    role =
      NativeFixture.tenant_role(Repo, "org", "subset", base, [
        Map.merge(@read, %{columns: ~w(id article_id body author_id), filter: @probe}),
        Map.merge(@write, %{
          filter: %{"v" => 1, "where" => %{"id" => %{"eq" => 23}}},
          check: @probe
        }),
        @parent
      ])

    start_supervised!(
      {Authzura,
       name: instance,
       repo: Repo,
       source: {Native, []},
       default_prefix: "fence_probe",
       poll_interval: nil}
    )

    :ok = Authzura.reload(instance)
    %{session: NativeFixture.stamped_session(instance, "org", role, "reader", %{})}
  end

  defp relationship(source, kind, name, {schema, table}, local, remote) do
    value = %{
      "target_schema" => schema,
      "target_table" => table,
      "local_columns" => [local],
      "remote_columns" => [remote]
    }

    {{:relationship, source, kind, name}, from: :absent, to: value}
  end

  test "tenant LIKE only evaluates visible rows, while the matched unfenced query raises",
       %{test: instance, session: session} do
    assert {:ok, query} = Authzura.scope("comments", session, instance: instance, columns: ["id"])

    with_probe(fn ->
      expected =
        Repo.query!(
          "SELECT id FROM fence_probe.comments WHERE left(body::text, 2) = 'V:' AND id % 10 = 7 ORDER BY id"
        ).rows

      assert expected != []
      assert query |> Repo.all() |> Enum.map(& &1["id"]) |> Enum.sort() == List.flatten(expected)
      assert_unfenced_raises(query)
    end)
  end

  test "a hidden-only update affects zero rows and its check cannot probe hidden rows",
       %{test: instance, session: session} do
    assert {:ok, scope} = Authzura.write_scope(Comment, session, :update, instance: instance)

    with_probe(fn ->
      assert [["H:23"]] =
               Repo.query!("SELECT body::text FROM fence_probe.comments WHERE id=23").rows

      assert {0, _} = Repo.update_all(scope.target, set: [body: "changed"])
      check = select(scope.check, [c], c.id)
      assert [_ | _] = ids = Repo.all(check)
      refute 23 in ids
      assert_unfenced_raises(check)
    end)
  end

  test "a preload cannot order by a column hidden from the base",
       %{test: instance, session: session} do
    query = from(a in "articles", limit: 1)

    assert {:ok, [_]} =
             Authzura.all(query, session,
               instance: instance,
               preload: [comments: [order_by: [asc: :id]]]
             )

    assert {:error, {:forbidden_columns, ["author_id"]}} =
             Authzura.all(query, session,
               instance: instance,
               preload: [comments: [order_by: [asc: :author_id]]]
             )
  end

  defp with_probe(fun) do
    assert {:error, :done} =
             Repo.transaction(fn ->
               Repo.query!("SET LOCAL search_path = fence_probe, pg_catalog")
               Repo.query!("SET LOCAL plan_cache_mode = force_generic_plan")
               Repo.query!("SET LOCAL jit = off")
               fun.()
               Repo.rollback(:done)
             end)
  end

  # As in FenceGuaranteeTest, change only the CASE guard in the exact SQL
  # just executed. Keep the parameters, joins and outer predicate intact.
  defp assert_unfenced_raises(query) do
    {sql, params} = SQL.to_sql(:all, Repo, query)
    control = String.replace(sql, "CASE WHEN ", "CASE WHEN true OR ")
    refute control == sql

    assert {:error, %PostgresError{postgres: %{code: :raise_exception, message: "hidden row"}}} =
             Repo.query(control, params)
  end
end
