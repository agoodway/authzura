defmodule Authzura.Predicate do
  @moduledoc false

  import Ecto.Query, only: [dynamic: 1]
  alias Authzura.Compiler
  alias Authzura.Model.Permission
  alias Ecto.Query

  @typep condition :: Query.dynamic_expr() | nil

  @doc "Evaluates an untrusted predicate only on rows admitted by the guard."
  @spec fence(Query.dynamic_expr(), Query.dynamic_expr()) :: Query.dynamic_expr()
  def fence(permission, input),
    do: dynamic(fragment("CASE WHEN ? THEN ? ELSE false END", ^permission, ^input))

  @doc "Combines the compiled base predicate with any tenant restriction."
  @spec compose(Permission.t(), :filter | :write_filter | :check, condition(), Compiler.ctx()) ::
          {:ok, condition()} | {:error, Compiler.public_reason()}
  def compose(%Permission{} = permission, kind, base, ctx) do
    tenant = if kind == :check, do: permission.fenced_check, else: permission.fenced_filter
    compose_fenced(tenant, kind, permission.fence_guard, base, ctx)
  end

  defp compose_fenced(nil, _kind, _guard, base, _ctx), do: {:ok, base}

  defp compose_fenced(tenant, kind, guard, base, ctx) do
    with {:ok, visible} <- visibility(kind, guard, base || dynamic(true), ctx),
         {:ok, predicate} <- Compiler.compile_public(tenant, Map.put(ctx, :fenced?, true)) do
      {:ok, dynamic(^visible and ^fence(visible, predicate))}
    end
  end

  defp visibility(:filter, _guard, base, _ctx), do: {:ok, base}
  defp visibility(_kind, nil, _base, _ctx), do: {:error, :forbidden}

  defp visibility(_kind, guard, base, ctx) do
    with {:ok, select} <- Compiler.compile_public(guard, ctx),
         do: {:ok, dynamic(^base and ^select)}
  end
end
