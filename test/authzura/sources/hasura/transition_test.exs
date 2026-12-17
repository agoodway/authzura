defmodule Authzura.Sources.Hasura.TransitionTest do
  use ExUnit.Case, async: true

  alias Authzura.MigrationValues, as: V
  alias Authzura.Sources.Hasura.{Normalize, Project, Transition}
  alias Authzura.Sources.Hasura.Transition.{Baseline, Error}

  @kind_order [:source, :table, :function, :relationship, :permission, :function_permission]

  @articles {"public", "articles"}
  @authors {"public", "authors"}

  defp table(schema, name, extra \\ %{}),
    do: Map.merge(%{"table" => %{"schema" => schema, "name" => name}}, extra)

  defp sel, do: %{"permission" => %{"columns" => ["id"], "filter" => %{}}}

  defp select(role, value \\ %{"columns" => ["id"], "filter" => %{}}),
    do: %{"role" => role, "permission" => value}

  defp document(tables, functions \\ nil) do
    source = %{"name" => "default", "kind" => "postgres", "tables" => tables}
    source = if functions, do: Map.put(source, "functions", functions), else: source
    %{"version" => 3, "sources" => [source]}
  end

  defp base, do: document([table("public", "articles")])

  defp up_down!(document, steps) do
    assert {:ok, changed} = Transition.apply_steps(document, steps, :up)
    assert {:ok, ^document} = Transition.apply_steps(changed, steps, :down)
    changed
  end

  defp error(document, steps, direction \\ :up) do
    assert {:error, %Error{} = error} = Transition.apply_steps(document, steps, direction)
    error
  end

  test "empty/0 is the document with no sources" do
    assert Transition.empty() == %{"version" => 3, "sources" => []}
  end

  describe "labels" do
    test "name every address" do
      assert Transition.label({:table, "default", @articles}) ==
               "source default, table public.articles"

      assert Transition.label({:permission, "default", @articles, :select, "user"}) ==
               "source default, table public.articles, select permission for role user"

      assert Transition.label({:relationship, "default", @articles, :object, "author"}) ==
               "source default, table public.articles, object relationship author"

      assert Transition.label({:function_permission, "default", {"public", "f"}, "user"}) ==
               "source default, function public.f, function permission for role user"

      assert Transition.label(:nonsense) == "unknown address"
    end
  end

  describe "source" do
    test "replace" do
      doc = put_in(base(), ["sources", Access.at(0), "configuration"], %{"a" => 1})

      step =
        {{:source, "default"},
         from: %{"kind" => "postgres", "configuration" => %{"a" => 1}},
         to: %{"kind" => "postgres", "configuration" => %{"a" => 2}}}

      changed = up_down!(doc, [step])
      assert hd(changed["sources"])["configuration"] == %{"a" => 2}
      assert hd(changed["sources"])["tables"] == V.tables(doc)
    end

    test "create on an empty document and drop back" do
      value = %{"kind" => "postgres", "configuration" => %{"a" => 1}}
      create = {{:source, "default"}, from: :absent, to: value}

      changed = up_down!(Transition.empty(), [create])
      assert Transition.fetch(changed, {:source, "default"}) == {:ok, value}

      assert {:ok, dropped} =
               Transition.apply_steps(
                 changed,
                 [{{:source, "default"}, from: value, to: :absent}],
                 :up
               )

      assert dropped == Transition.empty()
    end

    test "a source is created at its sorted position" do
      doc = put_in(Transition.empty(), ["sources"], [%{"name" => "a"}, %{"name" => "c"}])
      up_down!(doc, [{{:source, "b"}, from: :absent, to: %{"kind" => "postgres"}}])
    end

    test "dropping a named source next to the default one restores it in place" do
      entry = fn name -> %{"name" => name, "kind" => "postgres", "tables" => []} end
      doc = put_in(Transition.empty(), ["sources"], [entry.("default"), entry.("b"), entry.("z")])

      changed = up_down!(doc, [{{:source, "b"}, from: %{"kind" => "postgres"}, to: :absent}])
      assert Enum.map(changed["sources"], & &1["name"]) == ["default", "z"]
    end

    test "a source that still holds tables or functions cannot be dropped" do
      assert %Error{kind: :has_dependents} =
               error(base(), [{{:source, "default"}, from: %{"kind" => "postgres"}, to: :absent}])

      doc = put_in(Transition.empty(), ["sources"], [%{"name" => "x", "functions" => [%{}]}])

      assert %Error{kind: :has_dependents} =
               error(doc, [{{:source, "x"}, from: %{}, to: :absent}])
    end

    test "dropping the last table keeps the tables list" do
      step = {{:table, "default", @articles}, from: %{}, to: :absent}
      assert {:ok, changed} = Transition.apply_steps(base(), [step], :up)
      assert hd(changed["sources"])["tables"] == []
    end

    test "restoring a dropped list puts the key back" do
      doc = document([table("public", "articles", %{"select_permissions" => [select("user")]})])
      drop = {{:permission, "default", @articles, :select, "user"}, from: sel(), to: :absent}

      assert {:ok, dropped} = Transition.apply_steps(doc, [drop], :up)
      refute Map.has_key?(hd(V.tables(dropped)), "select_permissions")
      assert {:ok, up_again} = Transition.apply_steps(dropped, [drop], :down)
      assert up_again == doc
      assert {:ok, ^dropped} = Transition.apply_steps(up_again, [drop], :up)
    end

    test "a mismatch is refused" do
      assert %Error{kind: :mismatch} =
               error(base(), [
                 {{:source, "default"}, from: %{"kind" => "pg"}, to: %{"kind" => "postgres"}}
               ])
    end

    test "fetch and get" do
      assert Transition.fetch(base(), {:source, "default"}) == {:ok, %{"kind" => "postgres"}}
      assert Transition.fetch(base(), {:source, "other"}) == :error
      assert Transition.fetch(base(), {:nonsense}) == :error
      assert Transition.get(base(), {:source, "default"}) == %{"kind" => "postgres"}
      assert Transition.get(base(), {:source, "other"}) == :absent
    end
  end

  describe "table" do
    test "dropping the middle of three restores it in place" do
      doc = document([table("public", "a"), table("public", "b"), table("public", "c")])
      step = {{:table, "default", {"public", "b"}}, from: %{}, to: :absent}
      assert Enum.map(V.tables(up_down!(doc, [step])), & &1["table"]["name"]) == ~w(a c)
    end

    test "numbers compare as JSON does" do
      doc = document([table("public", "articles", %{"configuration" => %{"n" => 1}})])
      step = {{:table, "default", @articles}, from: %{"configuration" => %{"n" => 1.0}}, to: %{}}
      assert {:ok, _} = Transition.apply_steps(doc, [step], :up)
    end

    test "create, replace and drop, in sorted position" do
      doc = document([table("public", "articles"), table("public", "tags")])
      create = {{:table, "default", @authors}, from: :absent, to: %{"is_enum" => true}}

      changed = up_down!(doc, [create])
      assert Enum.map(V.tables(changed), & &1["table"]["name"]) == ["articles", "authors", "tags"]

      replace =
        {{:table, "default", @articles},
         from: %{}, to: %{"configuration" => %{"custom_name" => "A"}}}

      up_down!(doc, [replace])

      drop = {{:table, "default", {"public", "tags"}}, from: %{}, to: :absent}
      assert V.tables(up_down!(doc, [drop])) == [table("public", "articles")]
    end

    test "replace keeps permissions and relationships" do
      doc = document([table("public", "articles", %{"select_permissions" => [select("user")]})])
      step = {{:table, "default", @articles}, from: %{}, to: %{"is_enum" => true}}

      assert [%{"select_permissions" => [_]}] = V.tables(up_down!(doc, [step]))
    end

    test "a mismatch, an existing table on create and a drop with dependents are refused" do
      assert %Error{kind: :mismatch} =
               error(base(), [
                 {{:table, "default", @articles}, from: %{"is_enum" => true}, to: %{}}
               ])

      assert %Error{kind: :mismatch} =
               error(base(), [{{:table, "default", @articles}, from: :absent, to: %{}}])

      with_perm =
        document([table("public", "articles", %{"select_permissions" => [select("user")]})])

      with_rel =
        document([
          table("public", "articles", %{
            "object_relationships" => [%{"name" => "a", "using" => %{}}]
          })
        ])

      for doc <- [with_perm, with_rel] do
        assert %Error{kind: :has_dependents} =
                 error(doc, [{{:table, "default", @articles}, from: %{}, to: :absent}])
      end
    end

    test "a missing source is a missing parent" do
      assert %Error{kind: :missing_parent} =
               error(base(), [{{:table, "nope", @articles}, from: :absent, to: %{}}])

      assert %Error{kind: :missing_parent} =
               error(Transition.empty(), [
                 {{:table, "default", @articles}, from: :absent, to: %{}}
               ])
    end

    test "a value with its identity or a dependent key is an invalid step" do
      for value <- [%{"table" => %{}}, %{"select_permissions" => []}, :nope] do
        assert %Error{kind: :invalid_step} =
                 error(base(), [{{:table, "default", @authors}, from: :absent, to: value}])
      end
    end

    test "fetch" do
      doc =
        document([
          table("public", "articles", %{
            "is_enum" => true,
            "select_permissions" => [select("user")]
          })
        ])

      assert Transition.fetch(doc, {:table, "default", @articles}) == {:ok, %{"is_enum" => true}}
      assert Transition.fetch(doc, {:table, "default", @authors}) == :error
      assert Transition.get(doc, {:table, "default", @authors}) == :absent
    end
  end

  describe "permission" do
    defp with_perms(roles),
      do:
        document([
          table("public", "articles", %{"select_permissions" => Enum.map(roles, &select/1)})
        ])

    test "create, replace and drop" do
      address = {:permission, "default", @articles, :insert, "user"}
      value = %{"permission" => %{"check" => %{}, "columns" => []}}

      changed = up_down!(base(), [{address, from: :absent, to: value}])

      assert [%{"insert_permissions" => [%{"role" => "user", "permission" => %{"check" => %{}}}]}] =
               V.tables(changed)

      replace =
        {{:permission, "default", @articles, :select, "user"},
         from: sel(), to: %{"permission" => %{"columns" => [], "filter" => %{}}, "comment" => "c"}}

      up_down!(with_perms(["user"]), [replace])

      drop =
        {{:permission, "default", @articles, :select, "user"}, from: sel(), to: :absent}

      up_down!(with_perms(["user"]), [drop])
    end

    test "keep an empty column list, an empty filter and a missing comment" do
      address = {:permission, "default", @articles, :select, "user"}
      from = %{"permission" => %{"columns" => [], "filter" => %{}}}

      doc =
        document([
          table("public", "articles", %{"select_permissions" => [Map.put(from, "role", "user")]})
        ])

      to = %{
        "permission" => %{"columns" => ["id"], "filter" => %{"id" => %{"_eq" => 1}}},
        "comment" => "c"
      }

      changed = up_down!(doc, [{address, from: from, to: to}])
      assert Transition.fetch(changed, address) == {:ok, to}
      assert {:ok, ^from} = Transition.fetch(doc, address)
      refute Map.has_key?(from, "comment")
    end

    test "a drop in the middle restores to the same position" do
      doc = with_perms(~w(a b c))

      drop =
        {{:permission, "default", @articles, :select, "b"}, from: sel(), to: :absent}

      changed = up_down!(doc, [drop])
      assert [%{"select_permissions" => [%{"role" => "a"}, %{"role" => "c"}]}] = V.tables(changed)
    end

    test "a mismatch and an existing permission on create are refused" do
      address = {:permission, "default", @articles, :select, "user"}

      assert %Error{kind: :mismatch} =
               error(with_perms(["user"]), [
                 {address, from: %{"permission" => %{"columns" => []}}, to: :absent}
               ])

      assert %Error{kind: :mismatch} =
               error(with_perms(["user"]), [{address, from: :absent, to: %{}}])
    end

    test "an untracked table is a missing parent" do
      address = {:permission, "default", @authors, :select, "user"}
      assert %Error{kind: :missing_parent} = error(base(), [{address, from: :absent, to: %{}}])
    end

    test "an unknown operation is an invalid step" do
      address = {:permission, "default", @articles, :upsert, "user"}
      assert %Error{kind: :invalid_step} = error(base(), [{address, from: :absent, to: %{}}])
    end
  end

  describe "relationship" do
    defp with_rels(names),
      do:
        document([
          table("public", "articles", %{
            "array_relationships" => Enum.map(names, &%{"name" => &1, "using" => %{"x" => 1}})
          })
        ])

    test "create, replace and drop" do
      address = {:relationship, "default", @articles, :object, "author"}
      value = %{"using" => %{"foreign_key_constraint_on" => "author_id"}}

      changed = up_down!(base(), [{address, from: :absent, to: value}])
      assert [%{"object_relationships" => [%{"name" => "author"}]}] = V.tables(changed)

      array = {:relationship, "default", @articles, :array, "b"}

      up_down!(with_rels(~w(a b)), [
        {array, from: %{"using" => %{"x" => 1}}, to: %{"using" => %{"x" => 2}}}
      ])

      up_down!(with_rels(~w(a b)), [{array, from: %{"using" => %{"x" => 1}}, to: :absent}])
    end

    test "a drop in the middle restores to the same position" do
      array = {:relationship, "default", @articles, :array, "b"}
      doc = with_rels(~w(a b c))
      changed = up_down!(doc, [{array, from: %{"using" => %{"x" => 1}}, to: :absent}])

      assert [%{"array_relationships" => [%{"name" => "a"}, %{"name" => "c"}]}] =
               V.tables(changed)
    end

    test "errors" do
      array = {:relationship, "default", @articles, :array, "a"}
      assert %Error{kind: :mismatch} = error(with_rels(["a"]), [{array, from: :absent, to: %{}}])

      assert %Error{kind: :missing_parent} =
               error(base(), [
                 {{:relationship, "default", @authors, :array, "a"}, from: :absent, to: %{}}
               ])

      assert %Error{kind: :invalid_step} =
               error(base(), [
                 {{:relationship, "default", @articles, :both, "a"}, from: :absent, to: %{}}
               ])
    end
  end

  describe "function" do
    defp function(name, extra \\ %{}),
      do: Map.merge(%{"function" => %{"schema" => "public", "name" => name}}, extra)

    @search {"public", "search"}

    test "create, replace and drop, in sorted position" do
      doc = document([], [function("a"), function("z")])
      create = {{:function, "default", @search}, from: :absent, to: %{"comment" => "c"}}

      changed = up_down!(doc, [create])

      assert Enum.map(hd(changed["sources"])["functions"], & &1["function"]["name"]) == [
               "a",
               "search",
               "z"
             ]

      up_down!(doc, [
        {{:function, "default", {"public", "a"}},
         from: %{}, to: %{"configuration" => %{"exposed_as" => "mutation"}}}
      ])

      up_down!(doc, [{{:function, "default", {"public", "z"}}, from: %{}, to: :absent}])
    end

    test "the first function on a source adds the list and the last drop removes it" do
      changed = up_down!(base(), [{{:function, "default", @search}, from: :absent, to: %{}}])
      assert [_] = hd(changed["sources"])["functions"]
    end

    test "errors" do
      doc = document([], [function("search", %{"permissions" => [%{"role" => "user"}]})])

      assert %Error{kind: :has_dependents} =
               error(doc, [{{:function, "default", @search}, from: %{}, to: :absent}])

      assert %Error{kind: :mismatch} =
               error(base(), [{{:function, "default", @search}, from: %{}, to: :absent}])
    end
  end

  describe "function permission" do
    @address {:function_permission, "default", {"public", "search"}, "user"}

    defp with_grants(roles),
      do:
        document([], [
          %{
            "function" => %{"schema" => "public", "name" => "search"},
            "permissions" => Enum.map(roles, &%{"role" => &1})
          }
        ])

    defp grants(document),
      do: hd(hd(document["sources"])["functions"])["permissions"] |> Enum.map(& &1["role"])

    test "create appends, create with at inserts, drop restores in place" do
      doc = with_grants(~w(b c))

      assert grants(up_down!(doc, [{@address, from: :absent, to: %{}, at: 2}])) == ~w(b c user)
      assert grants(up_down!(doc, [{@address, from: :absent, to: %{}, at: 1}])) == ~w(b user c)

      drop =
        {{:function_permission, "default", {"public", "search"}, "b"},
         from: %{}, to: :absent, at: 0}

      assert grants(up_down!(doc, [drop])) == ~w(c)
    end

    test "a drop needs the entry's current index as at:" do
      doc = with_grants(~w(a b c))
      address = {:function_permission, "default", {"public", "search"}, "b"}

      for opts <- [[from: %{}, to: :absent], [from: %{}, to: :absent, at: 0]] do
        assert %Error{kind: :mismatch} = error(doc, [{address, opts}])
      end

      assert grants(up_down!(doc, [{address, from: %{}, to: :absent, at: 1}])) == ~w(a c)
    end

    test "dropping the first of three restores it first" do
      doc = with_grants(~w(a b c))
      address = {:function_permission, "default", {"public", "search"}, "a"}
      assert grants(up_down!(doc, [{address, from: %{}, to: :absent, at: 0}])) == ~w(b c)
    end

    test "a create past the end of the list is an invalid step" do
      doc = with_grants(~w(a b))
      assert %Error{kind: :invalid_step} = error(doc, [{@address, from: :absent, to: %{}, at: 3}])
      assert grants(up_down!(doc, [{@address, from: :absent, to: %{}, at: 2}])) == ~w(a b user)
    end

    test "rolling back a create needs its at:" do
      doc = with_grants(~w(a b))
      create = {@address, from: :absent, to: %{}}
      assert {:ok, changed} = Transition.apply_steps(doc, [create], :up)
      assert %Error{kind: :mismatch} = error(changed, [create], :down)
    end

    test "replace keeps the position" do
      doc = with_grants(~w(a user b))
      changed = up_down!(doc, [{@address, from: %{}, to: %{"x" => 1}}])
      assert grants(changed) == ~w(a user b)
    end

    test "errors" do
      assert %Error{kind: :missing_parent} = error(base(), [{@address, from: :absent, to: %{}}])

      assert %Error{kind: :mismatch} =
               error(with_grants(["user"]), [{@address, from: :absent, to: %{}}])

      assert %Error{kind: :invalid_step} =
               error(with_grants([]), [{@address, from: :absent, to: %{}, at: -1}])
    end

    test "at on another address is an invalid step" do
      assert %Error{kind: :invalid_step} =
               error(base(), [{{:table, "default", @authors}, from: :absent, to: %{}, at: 0}])
    end
  end

  describe "ordered steps" do
    test "a step may depend on an earlier step" do
      steps = [
        {{:table, "default", @authors}, from: :absent, to: %{}},
        {{:permission, "default", @authors, :select, "user"},
         from: :absent, to: %{"permission" => %{"columns" => [], "filter" => %{}}}}
      ]

      assert [_, %{"select_permissions" => [_]}] = V.tables(up_down!(base(), steps))
    end

    test "a step that depends on a later step fails" do
      steps = [
        {{:permission, "default", @authors, :select, "user"}, from: :absent, to: %{}},
        {{:table, "default", @authors}, from: :absent, to: %{}}
      ]

      assert %Error{kind: :missing_parent} = error(base(), steps)
    end

    test "renaming a table with an incoming relationship and a filter that names it" do
      filter = fn name ->
        %{"_exists" => %{"_table" => %{"schema" => "public", "name" => name}, "_where" => %{}}}
      end

      rel = fn name ->
        %{
          "using" => %{
            "manual_configuration" => %{"remote_table" => %{"schema" => "public", "name" => name}}
          }
        }
      end

      doc =
        document([
          table("public", "articles", %{"select_permissions" => [select("user")]}),
          table("public", "comments", %{
            "object_relationships" => [Map.put(rel.("articles"), "name", "article")],
            "select_permissions" => [
              select("user", %{"columns" => [], "filter" => filter.("articles")})
            ]
          })
        ])

      articles = {:permission, "default", @articles, :select, "user"}
      renamed = {"public", "posts"}

      steps = [
        {{:relationship, "default", {"public", "comments"}, :object, "article"},
         from: rel.("articles"), to: rel.("posts")},
        {{:permission, "default", {"public", "comments"}, :select, "user"},
         from: %{"permission" => %{"columns" => [], "filter" => filter.("articles")}},
         to: %{"permission" => %{"columns" => [], "filter" => filter.("posts")}}},
        {articles, from: sel(), to: :absent},
        {{:table, "default", @articles}, from: %{}, to: :absent},
        {{:table, "default", renamed}, from: :absent, to: %{}},
        {{:permission, "default", renamed, :select, "user"}, from: :absent, to: sel()}
      ]

      changed = up_down!(doc, steps)
      assert Enum.map(V.tables(changed), & &1["table"]["name"]) == ["comments", "posts"]
    end

    test "a mismatch in a later step leaves the caller's document untouched" do
      doc = base()

      steps = [
        {{:table, "default", @authors}, from: :absent, to: %{}},
        {{:table, "default", @articles}, from: %{"is_enum" => true}, to: %{}}
      ]

      assert %Error{kind: :mismatch} = error(doc, steps)
      assert doc == base()
    end
  end

  describe "an address that more than one stored entry matches" do
    @short "a"
    @long %{"schema" => "public", "name" => "a"}
    @orders [
      {"short then long", [@short, @long]},
      {"long then short", [@long, @short]},
      {"long then long", [@long, @long]}
    ]

    for {order, names} <- @orders do
      test "is refused for a table, a function and what they hold: #{order}" do
        names = unquote(Macro.escape(names))
        a = {"public", "a"}

        doc =
          document(
            for(name <- names, do: %{"table" => name, "select_permissions" => [select("user")]}),
            for(name <- names, do: %{"function" => name, "permissions" => [%{"role" => "user"}]})
          )

        for {address, value, label} <- [
              {{:table, "default", a}, %{}, "table public.a"},
              {{:permission, "default", a, :select, "user"}, sel(), "table public.a"},
              {{:function, "default", a}, %{}, "function public.a"},
              {{:function_permission, "default", a, "user"}, %{}, "function public.a"}
            ],
            {from, to} <- [{value, :absent}, {value, %{"secret" => "hunter2"}}, {:absent, value}],
            direction <- [:up, :down] do
          error = error(doc, [{address, from: from, to: to}], direction)
          assert %Error{kind: :mismatch, address: ^address} = error

          message = Exception.message(error)
          assert message =~ "source default, #{label} is stored more than once"
          refute message =~ "hunter2"
        end
      end
    end

    test "is refused for a source and for a role" do
      doc =
        document([table("public", "a", %{"select_permissions" => [select("r"), select("r")]})])

      address = {:permission, "default", {"public", "a"}, :select, "r"}

      assert %Error{kind: :mismatch} =
               error = error(doc, [{address, from: sel(), to: :absent}])

      assert Exception.message(error) =~ "select permission for role r is stored more than once"

      doc = Map.update!(doc, "sources", &(&1 ++ &1))
      assert %Error{kind: :mismatch} = error = error(doc, [{address, from: sel(), to: :absent}])
      assert Exception.message(error) =~ "(source default is stored more than once)"
    end

    test "is not matched by an entry that is not an object, which stays as stored" do
      held = %{"select_permissions" => [select("r"), "marker_value"]}
      doc = document([table("public", "a", held), "marker_value"], ["marker_value"])
      doc = Map.update!(doc, "sources", &(&1 ++ ["marker_value"]))
      a = {"public", "a"}

      for step <- [
            {{:permission, "default", a, :select, "r"}, from: sel(), to: :absent},
            {{:permission, "default", a, :select, "s"}, from: :absent, to: sel()},
            {{:table, "default", a}, from: %{}, to: %{"configuration" => %{}}},
            {{:table, "default", {"public", "b"}}, from: :absent, to: %{}},
            {{:function, "default", a}, from: :absent, to: %{}}
          ] do
        assert {:ok, changed} = Transition.apply_steps(doc, [step], :up)
        assert "marker_value" in changed["sources"]
        assert "marker_value" in hd(changed["sources"])["tables"]
        assert "marker_value" in hd(changed["sources"])["functions"]
      end
    end

    test "reads a null list as absent" do
      doc = document([table("public", "a", %{"select_permissions" => nil})])

      steps = [
        {{:permission, "default", {"public", "a"}, :select, "r"}, from: :absent, to: sel()}
      ]

      assert {:ok, changed} = Transition.apply_steps(doc, steps, :up)
      assert changed == document([table("public", "a", %{"select_permissions" => [select("r")]})])
      assert [{{:source, _}, _}, {{:table, _, _}, _}] = Baseline.steps(doc)
    end

    test "does not stop a step on another address" do
      doc = document([table("public", "a"), table("public", "a"), table("public", "b")])

      assert up_down!(doc, [{{:table, "default", {"public", "b"}}, from: %{}, to: :absent}]) ==
               document([table("public", "a"), table("public", "a")])
    end
  end

  describe "errors" do
    test "malformed input" do
      assert %Error{kind: :invalid_step} = error(base(), [:nope])
      assert %Error{kind: :invalid_step} = error(base(), [{:nope, from: :absent, to: %{}}])

      assert %Error{kind: :invalid_step} =
               error(base(), [{{:table, "default", @authors}, from: :absent, to: :absent}])

      assert %Error{kind: :invalid_step} =
               error(base(), [{{:table, "default", @authors}, to: %{}}])

      assert {:error, %Error{kind: :invalid_step}} = Transition.apply_steps(base(), :nope, :up)
    end

    test "messages name the address and summarise by keys, never values" do
      error =
        error(base(), [
          {{:table, "default", @articles}, from: %{"secret" => "hunter2"}, to: %{}}
        ])

      message = Exception.message(error)
      assert message =~ "mismatch: source default, table public.articles"
      assert message =~ "[secret]"
      refute message =~ "hunter2"
    end
  end

  describe "Baseline.steps/1" do
    @fixtures Path.expand("../../../fixtures", __DIR__)
    @dirs Path.wildcard(Path.join(@fixtures, "hasura_cli/*/*/metadata")) ++
            [Path.join(@fixtures, "metadata/migratable/metadata")]

    defp normalized(dir) do
      with {:ok, read} <- Project.read(dir), do: Normalize.document(read, nil)
    end

    test "replays every normalizable fixture to an equal document" do
      documents =
        for dir <- @dirs,
            {:ok, document} <- [normalized(dir)],
            document["inherited_roles"] in [nil, []],
            do: {dir, document}

      # The other fixtures hold sections Authzura refuses (or inherited roles).
      assert documents
             |> Enum.map(fn {dir, _document} -> Path.relative_to(dir, @fixtures) end)
             |> Enum.sort() ==
               ["hasura_cli/version/t1/metadata", "metadata/migratable/metadata"]

      for {dir, document} <- documents do
        steps = Baseline.steps(document)
        assert {:ok, ^document} = Transition.replay(steps), dir
      end
    end

    test "orders steps by kind and gives function permissions their stored index" do
      {:ok, document} = normalized(Path.join(@fixtures, "metadata/migratable/metadata"))

      kinds =
        document |> Baseline.steps() |> Enum.map(fn {address, _opts} -> elem(address, 0) end)

      assert kinds ==
               Enum.sort_by(kinds, &Enum.find_index(@kind_order, fn kind -> kind == &1 end))

      assert :function_permission in kinds

      for {{:function_permission, _source, _function, _role}, opts} <- Baseline.steps(document) do
        assert opts[:from] == :absent
        assert is_integer(opts[:at])
      end
    end

    test "replays two sources, default first and the others sorted" do
      source = fn name, table ->
        %{
          "name" => name,
          "kind" => "postgres",
          "tables" => [%{"table" => %{"schema" => "public", "name" => table}}]
        }
      end

      document = %{
        "version" => 3,
        "sources" => [source.("default", "a"), source.("analytics", "b"), source.("archive", "c")]
      }

      assert {:ok, ^document} =
               Transition.replay(Baseline.steps(document))
    end

    test "addresses tables and functions named without a schema, as fetch/2 does" do
      document = %{
        "version" => 3,
        "sources" => [
          %{
            "name" => "default",
            "tables" => [%{"table" => "a", "configuration" => %{"x" => 1}}],
            "functions" => [
              %{"function" => %{"name" => "f"}, "permissions" => [%{"role" => "r"}]}
            ]
          }
        ]
      }

      steps = Baseline.steps(document)
      assert {:table, "default", {"public", "a"}} in Enum.map(steps, &elem(&1, 0))

      for {address, opts} <- steps,
          do: assert({:ok, opts[:to]} == Transition.fetch(document, address))
    end

    test "keeps function permissions in stored order" do
      document = %{
        "version" => 3,
        "sources" => [
          %{
            "name" => "default",
            "kind" => "postgres",
            "tables" => [],
            "functions" => [
              %{
                "function" => %{"schema" => "public", "name" => "f"},
                "permissions" => [%{"role" => "b"}, %{"role" => "a"}]
              }
            ]
          }
        ]
      }

      assert {:ok, ^document} =
               Transition.replay(Baseline.steps(document))
    end
  end
end
