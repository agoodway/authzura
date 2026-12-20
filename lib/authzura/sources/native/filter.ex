defmodule Authzura.Sources.Native.Filter do
  @moduledoc """
  Parses versioned native filters and presets, or bare input expressions, and
  writes a parsed filter or preset set back as the native document.
  Only an explicit session tag can introduce a session reference. Tenant
  predicates see the base role's select columns and allowed variables only.
  """

  import Authzura.Util, only: [is_plain_map: 1]

  import Authzura.FilterRules,
    only: [node: 3, add_error: 3, collect: 3, push: 2, bind: 1, wrap: 2, fail: 3]

  alias Authzura.{AST, FilterRules, Util}
  alias Authzura.Model.{Column, Relationship, Table}

  @operators %{
    "eq" => :eq,
    "neq" => :neq,
    "gt" => :gt,
    "gte" => :gte,
    "lt" => :lt,
    "lte" => :lte,
    "in" => :in,
    "not.in" => :nin,
    "is" => :is_null,
    "like" => :like,
    "not.like" => :nlike,
    "ilike" => :ilike,
    "not.ilike" => :nilike,
    "match" => :regex,
    "not.match" => :nregex,
    "imatch" => :iregex,
    "not.imatch" => :niregex,
    "cs" => :contains,
    "cd" => :contained_in,
    "similar" => :similar,
    "not.similar" => :nsimilar,
    "has_key" => :has_key,
    "has_keys_any" => :has_keys_any,
    "has_keys_all" => :has_keys_all
  }
  @regular_expressions FilterRules.regex_ops()
  @groups %{"and" => :and, "or" => :or}

  @typep errors :: {:error, [{[String.t()], term()}]}

  @doc "Parses a stored system or tenant predicate, or a caller's bare input filter."
  @spec parse(term(), :system | :tenant | :input, map()) :: {:ok, AST.t()} | errors()
  def parse(json, :input, ctx), do: parse_expression(json, :input, ctx)

  def parse(%{"v" => 1, "where" => expr} = doc, mode, ctx)
      when map_size(doc) == 2 and mode in [:system, :tenant],
      do: parse_expression(expr, mode, ctx)

  def parse(%{"v" => 1}, _mode, _ctx), do: error(:invalid_expression)
  def parse(_json, _mode, _ctx), do: error(:unsupported_format_version)

  @doc "Parses a versioned set of presets against the target table."
  @spec parse_presets(term(), map()) :: {:ok, %{String.t() => AST.value()}} | errors()
  def parse_presets(%{"v" => 1, "set" => values} = doc, ctx)
      when map_size(doc) == 2 and is_plain_map(values) do
    values
    |> Enum.reduce({%{}, %{errors: []}}, fn {name, raw}, {presets, state} ->
      case preset(name, raw, ctx) do
        {:ok, value} ->
          {Map.put(presets, name, value), state}

        {:error, reason} ->
          {presets, add_error(state, %{rpath: [FilterRules.segment(name)]}, reason)}
      end
    end)
    |> FilterRules.result()
  end

  def parse_presets(%{"v" => 1}, _ctx), do: error(:invalid_expression)
  def parse_presets(_json, _ctx), do: error(:unsupported_format_version)

  defp preset(name, raw, %{table: %Table{columns: columns}, adapter: adapter}) do
    with {:ok, %Column{} = column} <- Map.fetch(columns, name),
         {:ok, operand} <- tag(raw, %{mode: :system}) do
      FilterRules.cast(operand, :column, column, adapter, :permission)
    else
      :error -> {:error, {:unknown_field, name}}
      {:error, _} = error -> error
    end
  end

  defp parse_expression(expr, mode, %{table: %Table{} = table} = ctx) do
    at = %{table: table, rpath: [], depth: 1, binding: 0}
    state = %{mode: mode, ctx: ctx, limits: limits(mode), nodes: 0, errors: [], halted?: false}

    with {:ok, ast} <- expr |> expression(at, state) |> FilterRules.result() do
      check_counts(ast, mode)
    end
  end

  defp limits(:system), do: FilterRules.permission_limits()
  defp limits(_mode), do: FilterRules.input_limits()

  # Input checks these counts on the returned AST for every source.
  defp check_counts(ast, :tenant) do
    cond do
      FilterRules.long_list?(ast) -> error({:too_many, :list})
      FilterRules.too_many_patterns?(ast) -> error({:too_many, :patterns})
      true -> {:ok, ast}
    end
  end

  defp check_counts(ast, _mode), do: {:ok, ast}
  defp error(reason), do: {:error, [{[], reason}]}

  defp expression(expr, at, state) when is_plain_map(expr) and map_size(expr) == 1 do
    [{key, value}] = Map.to_list(expr)
    field(key, value, push(at, FilterRules.segment(key)), state)
  end

  defp expression(_expr, at, state), do: fail(at, state, :invalid_expression)

  defp field(key, list, at, state) when is_map_key(@groups, key) and is_list(list) do
    node(at, state, fn child, state ->
      list
      |> Stream.with_index()
      |> collect(state, fn {expr, index}, state ->
        expression(expr, push(child, Integer.to_string(index)), state)
      end)
      |> wrap(Map.fetch!(@groups, key))
    end)
  end

  defp field("not", expr, at, state),
    do: node(at, state, fn child, state -> expr |> expression(child, state) |> wrap(:not) end)

  defp field(
         "exists",
         %{"table" => [schema, name], "where" => where} = body,
         at,
         %{mode: :system} = state
       )
       when is_binary(schema) and is_binary(name) and map_size(body) == 2 do
    ref = {schema, name}
    scoped(ref, where, push(at, "where"), state, &{:exists, ref, &1})
  end

  defp field("exists", _body, at, %{mode: mode} = state) when mode != :system,
    do: forbidden_binding(at, state)

  defp field(key, _value, at, state) when key in ["and", "or", "exists"] or not is_binary(key),
    do: fail(at, state, :invalid_expression)

  defp field(name, value, %{table: %Table{columns: columns, relationships: rels}} = at, state) do
    cond do
      is_map_key(columns, name) and visible?(name, state) ->
        comparison(Map.fetch!(columns, name), value, at, state)

      is_map_key(rels, name) ->
        relationship(Map.fetch!(rels, name), value, at, state)

      true ->
        fail(at, state, {:unknown_field, name})
    end
  end

  defp visible?(name, %{mode: :tenant, ctx: %{allowed_columns: allowed}}),
    do: MapSet.member?(allowed, name)

  defp visible?(_name, %{mode: :tenant}), do: false
  defp visible?(_name, _state), do: true

  defp relationship(
         %Relationship{name: name, target: target},
         expr,
         at,
         %{mode: :system} = state
       ),
       do: scoped(target, expr, at, state, &{:relationship, name, &1})

  defp relationship(_rel, _expr, at, state), do: forbidden_binding(at, state)

  defp forbidden_binding(at, %{mode: :tenant} = state),
    do: fail(at, state, :not_allowed_in_tenant_filter)

  defp forbidden_binding(at, %{mode: :input} = state), do: fail(at, state, :relationship_in_input)

  defp scoped(ref, expr, at, %{ctx: %{tables: tables}} = state, wrap) do
    node(bind(at), state, fn child, state ->
      case Table.fetch(tables, ref) do
        {:ok, table} ->
          {ast, state} = expression(expr, %{child | table: table}, state)
          {wrap.(ast), state}

        {:error, reason} ->
          {nil, add_error(state, at, reason)}
      end
    end)
  end

  defp comparison(column, ops, at, state) when is_plain_map(ops) and map_size(ops) == 1 do
    [{key, value}] = Map.to_list(ops)
    at = push(at, FilterRules.segment(key))

    FilterRules.comparison(at, state, fn -> compare(key, value, column, state) end)
  end

  defp comparison(_column, _ops, at, state), do: fail(at, state, :invalid_expression)

  defp compare(
         key,
         raw,
         %Column{name: name} = column,
         %{ctx: %{adapter: adapter}, mode: mode} = state
       ) do
    {cast_mode, pattern_mode} = modes(mode)

    with {:ok, op} <- Map.fetch(@operators, key),
         :ok <- allowed(op, mode),
         {:ok, %{lhs: lhs, rhs: rhs}} <-
           op |> adapter.operator_signature() |> FilterRules.supported(key),
         :ok <- FilterRules.check_lhs(adapter, lhs, column, key),
         {:ok, tagged} <- operand(op, raw, state),
         :ok <- preflight(op, tagged, mode),
         {:ok, value} <- FilterRules.cast(tagged, rhs, column, adapter, cast_mode),
         :ok <- FilterRules.pattern(op, value, pattern_mode) do
      {:ok, {:compare, name, op, value}}
    else
      :error -> {:error, {:unknown_operator, key}}
      {:error, _} = error -> error
    end
  end

  # Tenant operands are stored policy, but their patterns follow input limits.
  defp modes(:tenant), do: {:permission, :input}
  defp modes(:system), do: {:permission, :permission}
  defp modes(:input), do: {:input, :input}

  defp preflight(_op, _value, :system), do: :ok
  defp preflight(op, value, _mode), do: FilterRules.check_list(op, value)

  defp allowed(op, :tenant) when op in @regular_expressions, do: {:error, :pattern_not_allowed}
  defp allowed(_op, _mode), do: :ok

  defp operand(:is_null, nil, _state), do: {:ok, {:literal, true}}
  defp operand(:is_null, "not.null", _state), do: {:ok, {:literal, false}}
  defp operand(:is_null, _value, _state), do: {:error, :invalid_operand}
  defp operand(_op, raw, state), do: tag(raw, state)

  defp tag(%{"session" => name} = tag, state)
       when map_size(tag) == 1 and is_binary(name) and name != "",
       do: name |> FilterRules.session_name() |> session(state)

  defp tag(%{"literal" => raw} = tag, state) when map_size(tag) == 1, do: literal(raw, state)
  defp tag(raw, _state) when is_map(raw), do: {:error, :invalid_operand}
  defp tag(raw, state), do: literal(raw, state)

  defp literal(nil, %{mode: mode}) when mode in [:tenant, :input], do: {:error, :null_operand}
  defp literal(raw, _state), do: {:ok, {:literal, raw}}

  defp session("x-hasura-", _state), do: {:error, :invalid_operand}
  defp session(_name, %{mode: :input}), do: {:error, :session_reference}
  defp session(name, %{mode: :system}), do: {:ok, {:session, name}}

  defp session(name, %{mode: :tenant, ctx: ctx}) do
    if MapSet.member?(Map.get(ctx, :session_variables, MapSet.new()), name),
      do: {:ok, {:session, name}},
      else: {:error, :session_variable_not_allowed}
  end

  @operator_keys Map.new(@operators, fn {key, op} -> {op, key} end)
  @group_keys Map.new(@groups, fn {key, group} -> {group, key} end)
  # Field names the parser reads as syntax, so a column or relationship cannot carry them.
  @reserved Map.keys(@groups) ++ ["not", "exists"]

  @typep encoded :: {:ok, term()} | {:error, :unencodable}

  @doc """
  Writes a parsed filter as the versioned native document `parse/3` reads
  back to the same tree. Plain JSON values only: a literal the adapter cast
  at load (`Decimal`, `Date`, `NaiveDateTime`, `DateTime`) is written as the
  scalar the parser casts back to that value. A tree or value with no such
  form is `:unencodable`.

  A number is written as a JSON number, so it is equal by value, not
  necessarily identical, once stored as `jsonb` (`1000.0` is stored as `1000`).
  Every other value comes back identical.
  """
  @spec encode(AST.t()) :: {:ok, map()} | {:error, :unencodable}
  def encode(ast) do
    with {:ok, expr} <- encode_expression(ast), do: {:ok, %{"v" => 1, "where" => expr}}
  end

  @doc """
  Writes presets as the versioned native document `parse_presets/2` reads
  back, or `nil` when there are none.
  """
  @spec encode_presets(%{String.t() => AST.value()}) ::
          {:ok, map() | nil} | {:error, :unencodable}
  def encode_presets(presets) when presets == %{}, do: {:ok, nil}

  def encode_presets(presets) when is_plain_map(presets) do
    with {:ok, set} <- Util.map_ok(Map.to_list(presets), &encode_preset/1),
         do: {:ok, %{"v" => 1, "set" => Map.new(set)}}
  end

  defp encode_preset({name, value}) do
    with {:ok, name} <- text(name),
         {:ok, operand} <- encode_operand(value),
         do: {:ok, {name, operand}}
  end

  @spec encode_expression(term()) :: encoded()
  defp encode_expression({group, children})
       when is_map_key(@group_keys, group) and is_list(children) do
    with {:ok, exprs} <- Util.map_ok(children, &encode_expression/1),
         do: {:ok, %{Map.fetch!(@group_keys, group) => exprs}}
  end

  defp encode_expression({:not, child}) do
    with {:ok, expr} <- encode_expression(child), do: {:ok, %{"not" => expr}}
  end

  defp encode_expression({:relationship, name, child}) do
    with {:ok, name} <- field(name),
         {:ok, expr} <- encode_expression(child),
         do: {:ok, %{name => expr}}
  end

  defp encode_expression({:exists, {schema, name}, child}) do
    with {:ok, schema} <- text(schema),
         {:ok, name} <- text(name),
         {:ok, expr} <- encode_expression(child),
         do: {:ok, %{"exists" => %{"table" => [schema, name], "where" => expr}}}
  end

  defp encode_expression({:compare, column, op, value}) when is_map_key(@operator_keys, op) do
    with {:ok, column} <- field(column),
         {:ok, operand} <- encode_operand(op, value),
         do: {:ok, %{column => %{Map.fetch!(@operator_keys, op) => operand}}}
  end

  defp encode_expression(_ast), do: unencodable()

  defp encode_operand(:is_null, {:literal, true}), do: {:ok, nil}
  defp encode_operand(:is_null, {:literal, false}), do: {:ok, "not.null"}
  defp encode_operand(:is_null, _value), do: unencodable()
  defp encode_operand(_op, value), do: encode_operand(value)

  defp encode_operand({:session, name}), do: bare_session(name)

  defp encode_operand({:literal, value}) do
    with {:ok, scalar} <- scalar(value), do: {:ok, tagged(scalar)}
  end

  defp encode_operand(_value), do: unencodable()

  # A map would be read as a tag, so it is wrapped.
  defp tagged(scalar) when is_map(scalar), do: %{"literal" => scalar}
  defp tagged(scalar), do: scalar

  # Only a name the parser folds back to itself is written, which refuses
  # `x-authzura-` names.
  defp bare_session("x-hasura-" <> bare = name) do
    with {:ok, bare} <- text(bare),
         true <- bare != "" and FilterRules.session_name(bare) == name do
      {:ok, %{"session" => bare}}
    else
      _unwritable -> unencodable()
    end
  end

  defp bare_session(_name), do: unencodable()

  defp scalar(value) when is_nil(value) or is_boolean(value) or is_number(value), do: {:ok, value}

  defp scalar(value) when is_binary(value), do: text(value)

  defp scalar(%Decimal{} = decimal), do: decimal(decimal)
  defp scalar(%Date{} = date), do: {:ok, Date.to_iso8601(date)}
  defp scalar(%NaiveDateTime{} = naive), do: {:ok, NaiveDateTime.to_iso8601(naive)}

  defp scalar(%DateTime{time_zone: "Etc/UTC"} = datetime),
    do: {:ok, DateTime.to_iso8601(datetime)}

  defp scalar(values) when is_list(values), do: Util.map_ok(values, &scalar/1)

  defp scalar(map) when is_plain_map(map) do
    with {:ok, entries} <- Util.map_ok(Map.to_list(map), &entry/1), do: {:ok, Map.new(entries)}
  end

  defp scalar(_value), do: unencodable()

  defp entry({key, value}) do
    with {:ok, key} <- text(key), {:ok, scalar} <- scalar(value), do: {:ok, {key, scalar}}
  end

  defp text(value), do: if(Util.safe_text?(value), do: {:ok, value}, else: unencodable())

  defp field(name) when name in @reserved, do: unencodable()
  defp field(name), do: text(name)

  # The parser reads an integer as `Decimal.new/1` and a float as
  # `Decimal.from_float/1`; a decimal is written as whichever gives it back.
  defp decimal(%Decimal{coef: coef, exp: 0} = decimal) when is_integer(coef),
    do: {:ok, Decimal.to_integer(decimal)}

  defp decimal(%Decimal{coef: coef, exp: exp} = decimal)
       when is_integer(coef) and abs(exp) <= 400 do
    with {float, ""} <- decimal |> Decimal.to_string(:normal) |> Float.parse(),
         true <- Decimal.from_float(float) === decimal do
      {:ok, float}
    else
      _no_float -> unencodable()
    end
  rescue
    ArgumentError -> unencodable()
  end

  defp decimal(_decimal), do: unencodable()

  defp unencodable, do: {:error, :unencodable}

  @doc "Prefixes predicate and preset errors with their stored field."
  @spec at_field({:ok, term()} | errors(), String.t()) :: {:ok, term()} | errors()
  def at_field({:ok, _} = result, _field), do: result

  def at_field({:error, errors}, field),
    do: {:error, Enum.map(errors, fn {path, reason} -> {[field | path], reason} end)}
end
