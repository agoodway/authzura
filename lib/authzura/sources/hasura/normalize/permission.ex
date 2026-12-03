defmodule Authzura.Sources.Hasura.Normalize.Permission do
  @moduledoc false
  # Table permissions as the engine parses (`Hasura/RQL/Types/Permission.hs`)
  # and stores them (`permDefToOrdJSON` and friends,
  # `Hasura/RQL/Types/Metadata/Serialization.hs:260-344`).

  import Authzura.Sources.Hasura.Normalize.Parse

  alias Authzura.Sources.Hasura.Metadata
  alias Authzura.Sources.Hasura.Normalize.Parse

  # The permission sections of `Metadata.operations/0`, in the order the
  # engine parses a table (`Hasura/Table/Metadata.hs:248-251`). The first
  # invalid section is the one reported, so the order decides which error a
  # document with several invalid sections gets.
  @engine_order [:insert, :select, :update, :delete]
  @sections Enum.sort_by(Metadata.operations(), fn {_key, op} ->
              Enum.find_index(@engine_order, &(&1 == op))
            end)

  # Each root field type in the order the engine stores its `HashSet`: hash
  # order of the derived `Hashable` (`Permission.hs:228-254`), the same for
  # every subset. Observed on Hasura v2.51.6 with every member present.
  @query_root_fields ["select", "select_aggregate", "select_by_pk"]
  @subscription_root_fields ["select", "select_stream", "select_aggregate", "select_by_pk"]

  @doc false
  @spec sections() :: [{String.t(), atom()}]
  def sections, do: @sections

  @doc """
  One permission section of a table: every role at most once
  (`parseListAsMap`, `Hasura/Table/Metadata.hs:248-251`), sorted by role.
  """
  @spec section!(term(), atom(), Parse.path()) :: [map()]
  def section!(nil, _kind, _path), do: []

  def section!(entries, kind, path),
    do: named_list!(entries, path, &definition!(&1, kind, &2), "role", "role")

  # `PermDef` (`Permission.hs:123-128`, generic `hasuraJSON` parser) and
  # `permDefToOrdJSON` (`Serialization.hs:338-344`): `comment` only when set.
  defp definition!(value, kind, path) do
    object = object!(value, path)
    role = required!(object, "role", path, &non_empty!/2)
    path = List.replace_at(path, -1, role)

    %{
      "role" => role,
      "permission" => required!(object, "permission", path, &permission!(&1, kind, &2))
    }
    |> put_present("comment", optional(object, "comment", path, &string!/2))
  end

  defp permission!(value, kind, path), do: value |> object!(path) |> perm!(kind, path)

  # `InsPerm` (`Permission.hs:279-292`); `insPermToOrdJSON`
  # (`Serialization.hs:260-272`): `check` always, `set` when non-empty,
  # `columns` when given, `backend_only` when true.
  defp perm!(object, :insert, path) do
    %{"check" => required!(object, "check", path, &bool_exp!/2)}
    |> put_non_empty("set", optional(object, "set", path, &object!/2))
    |> put_present("columns", optional(object, "columns", path, &columns!/2))
    |> backend_only_and_validate(object, path)
  end

  # `SelPerm` (`Permission.hs:420-490`); `selPermToOrdJSON`
  # (`Serialization.hs:274-306`).
  defp perm!(object, :select, path) do
    %{
      "columns" => required!(object, "columns", path, &columns!/2),
      "filter" => required!(object, "filter", path, &bool_exp!/2)
    }
    |> put_non_empty("computed_fields", optional(object, "computed_fields", path, &names!/2, []))
    |> put_present("limit", optional(object, "limit", path, &integer!/2))
    |> put_true(
      "allow_aggregations",
      optional(object, "allow_aggregations", path, &boolean!/2, false)
    )
    |> put_present(
      "query_root_fields",
      optional(object, "query_root_fields", path, &root_fields!(&1, &2, @query_root_fields))
    )
    |> put_present(
      "subscription_root_fields",
      optional(
        object,
        "subscription_root_fields",
        path,
        &root_fields!(&1, &2, @subscription_root_fields)
      )
    )
  end

  # `UpdPerm` (`Permission.hs:568-583`); `updPermToOrdJSON`
  # (`Serialization.hs:308-322`): `check` is always stored, `null` when absent.
  defp perm!(object, :update, path) do
    %{
      "columns" => required!(object, "columns", path, &columns!/2),
      "filter" => required!(object, "filter", path, &bool_exp!/2),
      "check" => optional(object, "check", path, &bool_exp!/2)
    }
    |> put_non_empty("set", optional(object, "set", path, &object!/2))
    |> backend_only_and_validate(object, path)
  end

  # `DelPerm` (`Permission.hs:523-531`); `delPermToOrdJSON` (`Serialization.hs:324-336`).
  defp perm!(object, :delete, path) do
    %{"filter" => required!(object, "filter", path, &bool_exp!/2)}
    |> backend_only_and_validate(object, path)
  end

  defp backend_only_and_validate(map, object, path) do
    map
    |> put_true("backend_only", optional(object, "backend_only", path, &boolean!/2, false))
    |> put_present("validate_input", optional(object, "validate_input", path, &validate_input!/2))
  end

  # `PermColSpec` (`Permission.hs:115-121`): `"*"` or a list of columns.
  defp columns!("*", _path), do: "*"
  defp columns!(columns, path) when is_list(columns), do: list!(columns, path, &string!/2)
  defp columns!(_columns, path), do: invalid!(path, "expected \"*\" or a list of columns")

  defp names!(names, path), do: list!(names, path, &non_empty!/2)

  # `AllowedRootFields` holds a `HashSet`; duplicates collapse and the set is
  # stored in hash order, the order of `allowed`, unless `Normalize` keeps
  # the stored order of the same members.
  defp root_fields!(fields, path, allowed) do
    fields = list!(fields, path, &enum!(&1, &2, allowed))
    Enum.filter(allowed, &(&1 in fields))
  end

  # `ValidateInput` (`Permission.hs:391-418`) and
  # `ValidateInputHttpDefinition` (`Permission.hs:350-376`): defaults are
  # filled in and stored.
  defp validate_input!(value, path) do
    object = object!(value, path)
    required!(object, "type", path, &enum!(&1, &2, ["http"]))

    %{
      "type" => "http",
      "definition" => required!(object, "definition", path, &http_definition!/2)
    }
  end

  defp http_definition!(value, path) do
    object = object!(value, path)

    %{
      "url" => required!(object, "url", path, &string!/2),
      "headers" =>
        optional(
          object,
          "headers",
          path,
          &list!(&1, &2, fn header, at -> header!(header, at) end),
          []
        ),
      # `Timeout 10`, `Permission.hs:369-370`; non-negative (`Common.hs:382-387`).
      "timeout" => optional(object, "timeout", path, &timeout!/2, 10),
      "forward_client_headers" =>
        optional(object, "forward_client_headers", path, &boolean!/2, false)
    }
  end

  defp timeout!(value, path) when is_integer(value) and value >= 0, do: integer!(value, path)
  defp timeout!(_value, path), do: invalid!(path, "expected a non-negative integer")

  # `HeaderConf` (`Hasura/RQL/Types/Headers.hs:62-83`): a `value` or a
  # `value_from_env`, never both.
  defp header!(value, path) do
    object = object!(value, path)
    name = required!(object, "name", path, &string!/2)

    case {Map.get(object, "value"), Map.get(object, "value_from_env")} do
      {nil, nil} ->
        invalid!(path, "expected value or value_from_env")

      {value, nil} ->
        %{"name" => name, "value" => string!(value, path ++ ["value"])}

      {nil, "HASURA_GRAPHQL_" <> _} ->
        invalid!(path ++ ["value_from_env"], "reserved prefix")

      {nil, env} ->
        %{"name" => name, "value_from_env" => string!(env, path ++ ["value_from_env"])}

      _both ->
        invalid!(path, "expected only one of value or value_from_env")
    end
  end

  @doc """
  A permission boolean expression, parsed into `GBoolExp` and serialized
  back (`Hasura/RQL/IR/BoolExp.hs:104-138`):

    * `$or`, `$and`, `$not` and `$exists` become `_or`, `_and`, `_not` and
      `_exists`;
    * `_exists._table` is a qualified table, so a bare name expands;
    * a column or relationship value is kept as written (`ColExp`);
    * an object whose terms share a key is stored as `{"_and": [...]}`.
  """
  @spec bool_exp!(term(), Parse.path()) :: map()
  def bool_exp!(value, path) do
    terms =
      value
      |> object!(path)
      |> Enum.sort_by(&elem(&1, 0))
      |> Enum.map(fn {key, inner} -> term!(key, inner, path ++ [key]) end)

    keys = Enum.map(terms, &elem(&1, 0))

    if Enum.uniq(keys) == keys,
      do: Map.new(terms),
      else: %{"_and" => Enum.map(terms, fn {key, inner} -> %{key => inner} end)}
  end

  defp term!(key, value, path) when key in ["$or", "_or"],
    do: {"_or", list!(value, path, &bool_exp!/2)}

  defp term!(key, value, path) when key in ["$and", "_and"],
    do: {"_and", list!(value, path, &bool_exp!/2)}

  defp term!(key, value, path) when key in ["$not", "_not"], do: {"_not", bool_exp!(value, path)}

  defp term!(key, value, path) when key in ["$exists", "_exists"] do
    object = object!(value, path)

    {"_exists",
     %{
       "_table" => required!(object, "_table", path, &qualified!/2),
       "_where" => required!(object, "_where", path, &bool_exp!/2)
     }}
  end

  defp term!(key, value, _path), do: {key, value}
end
