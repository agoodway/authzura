defmodule Authzura.MigrationRunnerTest do
  use Authzura.CommittedCase

  alias Authzura.{HasuraFixture, Migration, MigrationHelpers}
  alias Authzura.MigrationValues, as: V
  alias Authzura.Sources.Hasura.{MigrationRunner, Transition}

  @address {:permission, "default", {"public", "articles"}, :select, "user"}

  setup do
    MigrationHelpers.put_stored!(Repo)
  end

  defp stored, do: HasuraFixture.stored!(Repo)

  # Runs `steps` as a migration would, inside a transaction.
  defp run(steps, direction \\ :up) do
    Repo.transaction(fn -> MigrationRunner.run(Repo, steps, direction, "default") end)
  end

  # The refusal of `steps`, with the stored row left as it was.
  defp refused(steps, direction \\ :up, kind \\ :invalid_value) do
    before = stored()
    error = assert_raise Migration.Error, fn -> run(steps, direction) end
    assert error.kind == kind
    assert before == stored()
    error
  end

  describe "keys no parser reads in a step" do
    @looser %{"columns" => ["id"], "filter" => %{}, "limt" => 1}

    for {side, direction} <- [{:to, :up}, {:from, :down}] do
      test "a misspelt key in #{side} refuses on #{direction}, naming the place not the key" do
        steps = step(unquote(side), %{"permission" => @looser})
        error = refused(steps, unquote(direction))

        assert error.message =~ "public.articles"
        assert error.message =~ "user"
        refute error.message =~ "limt"
      end
    end

    test "the checked side refuses too, even when it normalizes to the stored value" do
      current = V.at(@address)
      from = put_in(current, ["permission", "chekc"], %{})
      refused([{@address, from: from, to: V.select(["id"])}])
    end

    test "an atom key refuses in a permission and in a filter" do
      refused(
        step(:to, %{
          "permission" => %{"columns" => ["id"], "filter" => %{}, query_root_fields: []}
        })
      )

      filter = %{"id" => %{_eq: 1}}
      error = refused(step(:to, %{"permission" => %{"columns" => ["id"], "filter" => filter}}))
      assert error.message =~ "keys must be strings"
    end

    test "a struct in a step refuses as an invalid value, not as an exception" do
      for value <- [~D[2020-01-01], Decimal.new("1.5")] do
        filter = %{"id" => %{"_eq" => value}}
        error = refused(step(:to, %{"permission" => %{"columns" => ["id"], "filter" => filter}}))
        refute Exception.message(error) =~ "2020"
        refute Exception.message(error) =~ "1.5"

        refused(
          step(:to, %{"permission" => %{"columns" => ["id"], "filter" => %{}, "set" => value}})
        )

        refused(step(:to, %{"permission" => %{"columns" => [value], "filter" => %{}}}))
      end
    end

    test "a struct in place of an object refuses without printing it" do
      users = {"public", "users"}
      articles = {"public", "articles"}
      author = {:relationship, "default", articles, :object, "author"}
      permission = {:permission, "default", articles, :select, "user"}
      table = {:table, "default", users}

      for value <- [~D[2020-01-01], Decimal.new("1.5")] do
        relationship =
          put_in(
            V.at(author),
            ["using", "manual_configuration"],
            %{
              "remote_table" => %{"schema" => "public", "name" => "users"},
              "column_mapping" => value
            }
          )

        permissions =
          for filter <- [
                value,
                %{"_and" => [value]},
                %{"_or" => [%{}, value]},
                %{"_not" => value},
                %{"_exists" => %{"_table" => value, "_where" => %{}}},
                %{"_exists" => %{"_table" => "users", "_where" => value}}
              ],
              do: {permission, %{"permission" => %{"columns" => ["id"], "filter" => filter}}}

        configurations =
          for configuration <- [
                %{"column_config" => %{"id" => value}},
                %{"column_config" => value},
                %{"custom_root_fields" => value},
                %{"custom_root_fields" => %{"select" => value}}
              ],
              do: {table, %{"configuration" => configuration}}

        for {address, to} <- [{author, relationship} | permissions ++ configurations] do
          current = Transition.get(stored() |> elem(0), address)
          error = refused([{address, from: current, to: to}])

          refute Exception.message(error) =~ "2020"
          refute Exception.message(error) =~ "1.5"
        end
      end
    end

    test "a permission that is null refuses" do
      refused(step(:to, %{"permission" => nil}))
    end

    test "every other address kind refuses an unknown key" do
      users = {"public", "users"}

      for {address, value} <- [
            {{:table, "default", users}, %{"configuration" => %{"custom_nam" => "x"}}},
            {{:source, "default"}, Map.put(V.at({:source, "default"}), "customizaton", %{})},
            {{:relationship, "default", {"public", "articles"}, :object, "author"},
             put_in(
               V.at({:relationship, "default", {"public", "articles"}, :object, "author"}),
               ["usin"],
               1
             )},
            {{:function, "default", {"public", "search"}}, %{"configuraton" => %{}}},
            {{:function_permission, "default", {"public", "search"}, "b"}, %{"rol" => 1}}
          ] do
        current = Transition.get(stored() |> elem(0), address)
        refused([{address, from: current, to: value}])
      end
    end

    test "an object name with an unknown key refuses instead of taking public" do
      typo = %{"name" => "users", "shcema" => "audit"}

      relationship = {:relationship, "default", {"public", "articles"}, :object, "author"}

      value =
        put_in(V.at(relationship), ["using"], %{
          "manual_configuration" => %{"remote_table" => typo, "column_mapping" => %{"id" => "id"}}
        })

      refused([{relationship, from: V.at(relationship), to: value}])

      filter = %{"_exists" => %{"_table" => typo, "_where" => %{}}}
      refused(step(:to, %{"permission" => %{"columns" => ["id"], "filter" => filter}}))
    end

    test "a stored document that names a source twice refuses" do
      [populated] = V.stored()["sources"]
      document = Map.update!(V.stored(), "sources", &(&1 ++ [%{populated | "tables" => []}]))
      HasuraFixture.put_metadata!(Repo, document, 5)

      error = refused(step(:to, V.select(["id"])))
      assert error.message =~ "multiple declarations of the same source"
    end

    test "a grant under a name the runtime reader cannot read refuses, though it normalizes" do
      null_schema = fn name -> %{"schema" => nil, "name" => name} end
      grant = {:function_permission, "default", {"public", "search"}, "c"}

      for {document, steps} <- [
            {update_in(
               V.stored(),
               ["sources", Access.at(0), "functions", Access.at(0), "function"],
               fn _ -> null_schema.("search") end
             ), [{grant, from: :absent, to: %{}, at: 2}]},
            {update_in(
               V.stored(),
               [
                 "sources",
                 Access.at(0),
                 "tables",
                 Access.at(0),
                 "select_permissions",
                 Access.at(0)
               ],
               &put_in(&1, ["permission", "filter"], %{
                 "_exists" => %{"_table" => null_schema.("users"), "_where" => %{}}
               })
             ),
             [
               {{:permission, "default", {"public", "comments"}, :select, "user"},
                from: :absent, to: V.select(["id"])}
             ]}
          ] do
        HasuraFixture.put_metadata!(Repo, document, 5)
        refused(steps, :up, :denied)
      end
    end

    test "valid values still run" do
      assert {:ok, :ok} =
               run(step(:to, %{"permission" => %{"columns" => ["id"], "filter" => %{}}}))
    end

    defp step(:to, to), do: [{@address, from: V.at(@address), to: to}]
    defp step(:from, from), do: [{@address, from: from, to: V.at(@address)}]
  end
end
