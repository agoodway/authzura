defmodule Authzura.WriteScope do
  @moduledoc false

  import Ecto.Query, only: [from: 2, where: 2]

  alias Authzura.{Compiler, Scope, Session, Util}
  alias Authzura.Model.{Permission, Snapshot, Table}
  alias Authzura.Store.Generation
  alias Ecto.{Query, Queryable}

  @type t :: %{
          target: Query.t() | nil,
          check: Query.t() | nil,
          columns: [String.t()],
          presets: %{String.t() => term()}
        }

  @doc "Compiles one write grant and its presets from a published policy generation."
  @spec build(module(), Session.t(), Permission.operation(), Generation.t()) ::
          {:ok, t()} | {:error, Scope.reason()}
  def build(
        schema,
        %Session{role: role} = session,
        operation,
        %Generation{snapshot: %Snapshot{tables: tables} = snapshot, config: %{adapter: adapter}} =
          generation
      ) do
    query = Queryable.to_query(schema)
    {prefix, _name} = ref = Scope.root_ref(query, generation)

    with {:ok, %Permission{} = permission} <- permission(snapshot, {role, ref, operation}),
         {:ok, target, check} <- predicates(permission),
         %Table{} = table <- Map.get(tables, ref),
         ctx = Compiler.root_ctx(table, tables, session, adapter, :permission),
         base = query |> Query.put_query_prefix(prefix) |> from(as: ^ctx.binding),
         {:ok, target} <- scope(base, target, ctx),
         {:ok, check} <- scope(base, check, ctx),
         {:ok, presets} <- resolve_presets(permission.presets, table, ctx) do
      {:ok,
       %{
         target: target,
         check: check,
         columns: permission.columns -- Map.keys(presets),
         presets: presets
       }}
    else
      nil -> {:error, :forbidden}
      {:error, _reason} = error -> error
    end
  end

  defp permission(%Snapshot{permissions: permissions}, key) do
    case Map.get(permissions, key) do
      %Permission{status: :ok, backend_only: false} = permission -> {:ok, permission}
      _missing_or_denied -> {:error, :forbidden}
    end
  end

  defp predicates(%Permission{operation: :insert, check: check}) when not is_nil(check),
    do: {:ok, nil, check}

  defp predicates(%Permission{operation: :update, filter: filter, check: check})
       when not is_nil(filter),
       do: {:ok, filter, check}

  defp predicates(%Permission{operation: :delete, filter: filter}) when not is_nil(filter),
    do: {:ok, filter, nil}

  defp predicates(%Permission{}), do: {:error, :forbidden}

  defp scope(_query, nil, _ctx), do: {:ok, nil}

  defp scope(query, ast, ctx) do
    with {:ok, condition} <- Compiler.compile_public(ast, ctx),
         do: {:ok, where(query, ^condition)}
  end

  defp resolve_presets(presets, %Table{columns: columns}, ctx) do
    with {:ok, values} <-
           Util.map_ok(Map.to_list(presets), &resolve_preset(&1, columns, ctx)),
         do: {:ok, Map.new(values)}
  end

  defp resolve_preset({name, operand}, columns, ctx) do
    with {:ok, column} <- Map.fetch(columns, name),
         {:ok, value} <- Compiler.bind_preset(operand, column, ctx) do
      {:ok, {name, value}}
    else
      :error -> {:error, :forbidden}
      {:error, _reason} = error -> error
    end
  end
end
