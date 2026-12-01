defmodule Authzura.Integration.WriteScopeTest do
  use Authzura.DataCase, async: true

  alias Authzura.HasuraFixture
  alias Authzura.Test.Schemas.Article

  defmodule PrefixedArticle do
    use Ecto.Schema

    @schema_prefix "public"
    schema "articles" do
      field(:author_id, :integer)
      field(:is_published, :boolean)
    end
  end

  @table {"public", "articles"}
  @mine %{"author_id" => %{"_eq" => "X-Hasura-User-Id"}}
  @org %{"org_id" => %{"_eq" => "X-Hasura-Org-Id"}}
  @actor_exists %{
    "_exists" => %{
      "_table" => %{"schema" => "public", "name" => "users"},
      "_where" => %{
        "id" => %{"_eq" => "X-Hasura-User-Id"},
        "email" => %{"_eq" => "first@x.com"}
      }
    }
  }

  setup %{test: test} do
    Repo.query!("insert into organizations values (1, 'one'), (2, 'two')")

    Repo.query!(
      "insert into users (id, org_id, email, role) values (1, 1, 'first@x.com', 'editor'), (2, 2, 'b@x.com', 'editor')"
    )

    Repo.query!("""
    insert into articles (id, org_id, author_id, status, is_published, title)
    values (1, 1, 1, 'draft', false, 'owned'), (2, 2, 2, 'draft', false, 'foreign'),
           (3, 1, 1, 'draft', true, 'published')
    """)

    metadata =
      HasuraFixture.metadata([
        %{table: {"public", "users"}},
        %{
          table: @table,
          select_permissions: HasuraFixture.select_permissions("reader", "*"),
          insert_permissions: [
            %{
              role: "writer",
              permission: %{
                columns: ["title", "org_id"],
                check: %{"_and" => [@org, @actor_exists]},
                set: %{org_id: "X-Hasura-Org-Id"}
              }
            },
            %{role: "backend", permission: %{columns: "*", check: %{}, backend_only: true}},
            %{
              role: "invalid",
              permission: %{columns: "*", check: %{"not_a_column" => %{"_eq" => 1}}}
            }
          ],
          update_permissions: [
            %{
              role: "writer",
              permission: %{
                columns: ["title", "is_published"],
                filter: @mine,
                check: %{"is_published" => %{"_eq" => false}}
              }
            },
            %{role: "no_check", permission: %{columns: ["title"], filter: @mine, check: nil}},
            %{
              role: "preset_only",
              permission: %{
                columns: ["title", "org_id", "internal_notes"],
                filter: %{},
                set: %{org_id: "X-Hasura-Org-Id", internal_notes: nil}
              }
            }
          ],
          delete_permissions: [%{role: "writer", permission: %{filter: @mine}}]
        }
      ])

    %{instance: HasuraFixture.start_instance!(test, Repo, metadata), writer: session("writer")}
  end

  test "insert resolves the session preset and compiles the separate post-write check", ctx do
    assert {:ok, scope} =
             Authzura.write_scope(Article, ctx.writer, :insert, instance: ctx.instance)

    assert scope.target == nil
    assert scope.columns == ["title"]
    assert scope.presets == %{"org_id" => 1}
    assert ids(scope.check) == [1, 3]
  end

  test "an insert check can require a matching actor on another table", ctx do
    other =
      HasuraFixture.session!("writer", %{"x-hasura-user-id" => "2", "x-hasura-org-id" => "1"})

    assert {:ok, scope} = Authzura.write_scope(Article, other, :insert, instance: ctx.instance)
    assert ids(scope.check) == []
  end

  test "the post-write check never inherits the existing row's filter", ctx do
    assert {:ok, scope} =
             Authzura.write_scope(Article, ctx.writer, :update, instance: ctx.instance)

    assert ids(scope.target) == [1, 3]
    assert ids(scope.check) == [1, 2]
    assert scope.columns == ["title", "is_published"]
    assert scope.presets == %{}

    assert {:ok, scope} =
             Authzura.write_scope(Article, session("no_check"), :update, instance: ctx.instance)

    assert ids(scope.target) == [1, 3]
    assert scope.check == nil
  end

  test "compiles and executes predicates for an explicitly prefixed schema", ctx do
    assert {:ok, scope} =
             Authzura.write_scope(PrefixedArticle, ctx.writer, :update, instance: ctx.instance)

    assert ids(scope.target) == [1, 3]
    assert ids(scope.check) == [1, 2]
  end

  test "delete scopes existing rows without a payload or a post-write check", ctx do
    assert {:ok, scope} =
             Authzura.write_scope(Article, ctx.writer, :delete, instance: ctx.instance)

    assert ids(scope.target) == [1, 3]
    assert scope.check == nil
    assert scope.columns == []
    assert scope.presets == %{}
  end

  test "read grants, backend-only grants and invalid write grants do not allow a write", ctx do
    for role <- ["reader", "backend", "invalid", "missing"] do
      assert {:error, :forbidden} =
               Authzura.write_scope(Article, session(role), :insert, instance: ctx.instance)
    end
  end

  test "missing and invalid session variables fail closed", ctx do
    missing = HasuraFixture.session!("writer")
    invalid = HasuraFixture.session!("writer", %{"x-hasura-org-id" => "bad"})

    assert {:error, {:missing_session_variable, "x-hasura-org-id"}} =
             Authzura.write_scope(Article, missing, :insert, instance: ctx.instance)

    assert {:error, {:invalid_session_value, "x-hasura-org-id", _}} =
             Authzura.write_scope(Article, invalid, :insert, instance: ctx.instance)
  end

  test "presets enforce their own session requirements and preserve literal null", ctx do
    assert {:ok, scope} =
             Authzura.write_scope(Article, session("preset_only"), :update,
               instance: ctx.instance
             )

    assert scope.columns == ["title"]
    assert scope.presets == %{"org_id" => 1, "internal_notes" => nil}

    missing = HasuraFixture.session!("preset_only")

    assert {:error, {:missing_session_variable, "x-hasura-org-id"}} =
             Authzura.write_scope(Article, missing, :update, instance: ctx.instance)
  end

  test "webhook validation denies only the affected write grant", %{test: name} do
    validator = %{type: "http", definition: %{url: "https://example.invalid/validate"}}

    for {section, operation, grant} <- [
          {:insert_permissions, :insert, %{columns: "*", check: %{}}},
          {:update_permissions, :update, %{columns: "*", filter: %{}}},
          {:delete_permissions, :delete, %{filter: %{}}}
        ] do
      grants =
        for {role, value} <- [{"validated", validator}, {"plain", nil}],
            do: %{role: role, permission: Map.put(grant, :validate_input, value)}

      metadata = HasuraFixture.metadata([%{section => grants, table: @table}])
      instance = HasuraFixture.start_instance!(:"#{name}_#{operation}", Repo, metadata)

      assert {:error, :forbidden} =
               Authzura.write_scope(Article, session("validated"), operation, instance: instance)

      assert {:ok, _} =
               Authzura.write_scope(Article, session("plain"), operation, instance: instance)

      assert {:ok, diagnostics} = Authzura.diagnostics(instance)

      assert Enum.any?(
               diagnostics,
               &match?(%{operation: ^operation, reason: {:unsupported, :validate_input}}, &1)
             )
    end
  end

  defp session(role),
    do: HasuraFixture.session!(role, %{"x-hasura-user-id" => "1", "x-hasura-org-id" => "1"})

  defp ids(query), do: Repo.all(from(row in query, select: row.id, order_by: row.id))
end
