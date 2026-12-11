defmodule Authzura.Preload.TreeFenceTest do
  use Authzura.CommittedCase

  alias Authzura.{HasuraFixture, TestSource}
  alias Authzura.Parity.Fixture

  @articles {"public", "articles"}
  @comments {"public", "comments"}

  setup %{test: name} do
    Fixture.seed!(Repo)

    metadata =
      HasuraFixture.metadata([
        %{
          table: @articles,
          select_permissions: HasuraFixture.select_permissions("reader", ["id", "status"]),
          array_relationships: [
            HasuraFixture.array_relationship("comments", @comments, %{id: "article_id"})
          ]
        },
        %{
          table: @comments,
          select_permissions: HasuraFixture.select_permissions("reader", ["id", "article_id"]),
          object_relationships: [
            HasuraFixture.object_relationship("article", @articles, %{article_id: "id"})
          ]
        }
      ])

    {instance, agent} = HasuraFixture.start_instance_with_source!(name, Repo, metadata)
    %{instance: instance, agent: agent, session: HasuraFixture.session!("reader")}
  end

  test "root and preloaded rows both obey their own fenced filters", ctx do
    publish(ctx, [
      {@articles, {:compare, "id", :eq, {:literal, 1}}},
      {@comments, {:compare, "id", :eq, {:literal, 2}}}
    ])

    assert {:ok, [%{"id" => 1, comments: [%{"id" => 2}]}]} =
             Authzura.all("articles", ctx.session, instance: ctx.instance, preload: [:comments])
  end

  test "stale labels in root and preload fences are reported as stale permissions", ctx do
    publish(ctx, [{@articles, {:compare, "status", :eq, {:literal, "removed_label"}}}])

    assert {:error, :stale_permissions} =
             Authzura.all("articles", ctx.session, instance: ctx.instance)

    assert {:error, :stale_permissions} =
             Authzura.all("comments", ctx.session, instance: ctx.instance, preload: [:article])
  end

  defp publish(%{agent: agent, instance: instance}, filters) do
    {:ok, snapshot} = TestSource.load(agent: agent)

    permissions =
      Enum.reduce(filters, snapshot.permissions, fn {ref, filter}, permissions ->
        Map.update!(permissions, {"reader", ref, :select}, &Map.put(&1, :fenced_filter, filter))
      end)

    TestSource.put(agent, snapshot: %{snapshot | permissions: permissions}, version: "fenced")
    :ok = Authzura.reload(instance)
  end
end
