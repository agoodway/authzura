defmodule Authzura.Assignments do
  @moduledoc """
  Resolves live role assignments for a verified subject. Build a fresh session
  for every request. The host must authorize all management calls and use
  stable, never-reused subject identifiers.

  Writes accept a role UUID, an actor and an optional reason. Pass a host
  `:multi` to compose changes with other writes on the policy repo.
  """
  alias Authzura.Native.{Audit, Policy, UserRoles}
  alias Authzura.Session
  alias Authzura.Sources.Native
  alias Ecto.Multi

  @typep result :: {:ok, map()} | {:error, term()} | Multi.t()
  @forbidden {:error, :forbidden}

  @doc "Resolves a tenant and subject, optionally requesting a live assignment by name or ID."
  @spec session(atom(), keyword()) :: {:ok, Session.t()} | {:error, term()}
  def session(instance, opts) do
    with {:ok, cfg} <- Native.instance(instance) do
      resolve(cfg, instance, opts)
    end
  end

  defp resolve(%{assignments: :claims}, _, _), do: {:error, :assignments_disabled}

  defp resolve(cfg, instance, opts) do
    tenant = Keyword.fetch!(opts, :tenant)
    {type, subject} = Keyword.fetch!(opts, :subject)

    rows = UserRoles.live_roles(cfg, tenant, type, subject, opts[:requested_role])
    result = choose(rows, instance, tenant, opts)

    :telemetry.execute([:authzura, :assignments, :resolve], %{}, %{
      instance: instance,
      result: outcome(result)
    })

    result
  end

  defp outcome({:ok, _}), do: :ok
  defp outcome({:error, {:invalid_session, :role_required, _}}), do: :role_required
  defp outcome(_), do: :forbidden

  defp choose([], _, _, _), do: @forbidden
  defp choose([[id, name]], instance, tenant, opts), do: stamp(instance, tenant, id, name, opts)
  defp choose(_, _, _, _), do: {:error, {:invalid_session, :role_required, nil}}

  @doc "Builds a trusted backend session for a system role by name."
  @spec system_session(atom(), keyword()) :: {:ok, Session.t()} | {:error, term()}
  def system_session(instance, opts) do
    with {:ok, cfg} <- Native.instance(instance) do
      name = Keyword.fetch!(opts, :role)

      case Policy.system_role_rows(cfg, name) do
        [[id]] -> stamp(instance, :system, id, name, opts)
        [] -> @forbidden
      end
    end
  end

  defp stamp(instance, tenant, id, name, opts) do
    vars = Keyword.get(opts, :vars, %{})

    with {:ok, session} <-
           Session.new(vars,
             aliases: :native,
             requested_role: name,
             tenant: if(tenant != :system, do: tenant)
           ) do
      {:ok, %{Session.with_role(session, id, name) | stamp: {instance, tenant}}}
    end
  end

  @doc "Grants or renews one role, replacing the optional expiry."
  @spec grant(atom(), keyword()) :: result()
  def grant(instance, opts), do: write(instance, opts, :role, &insert/2)

  @doc "Revokes one role in a tenant."
  @spec revoke(atom(), keyword()) :: result()
  def revoke(instance, opts), do: write(instance, opts, :role, &remove(&1, &2, :role))

  @doc "Revokes all roles of a subject across tenants unless a tenant is given."
  @spec revoke_subject(atom(), keyword()) :: result()
  def revoke_subject(instance, opts),
    do: write(instance, opts, :subject, &remove(&1, &2, :subject))

  defp write(instance, opts, scope, change) do
    with {:ok, cfg} <- Native.instance(instance) do
      Audit.write(cfg, opts, :authzura_assignment, fn ->
        apply_change(scope, cfg, opts, change)
      end)
    end
  end

  defp apply_change(scope, cfg, opts, change) do
    with :ok <- validate_role(scope, opts), do: change.(cfg, opts)
  end

  defp validate_role(:subject, _), do: :ok
  defp validate_role(:role, opts), do: if(Policy.role_id?(opts[:role]), do: :ok, else: @forbidden)

  defp insert(cfg, opts) do
    {type, subject} = Keyword.fetch!(opts, :subject)
    tenant = Keyword.fetch!(opts, :tenant)
    role = Keyword.fetch!(opts, :role)

    case UserRoles.grant(cfg, tenant, type, subject, role, opts[:expires_at], opts[:actor]) do
      [] ->
        @forbidden

      [[id, name, before, record]] ->
        event = %{
          kind: "grant",
          tenant_id: tenant,
          subject_type: type,
          subject_id: subject,
          role_id: role,
          role_name: name,
          before: before,
          after: record
        }

        {:ok, %{id: id, role_id: role}, event}
    end
  end

  defp remove(cfg, opts, scope) do
    {type, subject} = Keyword.fetch!(opts, :subject)
    rows = revoke_rows(scope, cfg, type, subject, opts)

    events =
      for [tenant, role, name, record] <- rows do
        %{
          kind: "revoke",
          tenant_id: tenant,
          subject_type: type,
          subject_id: subject,
          role_id: role,
          role_name: name,
          before: record
        }
      end

    {:ok, %{count: length(rows)}, events}
  end

  defp revoke_rows(:role, cfg, type, subject, opts),
    do:
      UserRoles.revoke_role(
        cfg,
        type,
        subject,
        Keyword.fetch!(opts, :tenant),
        Keyword.fetch!(opts, :role)
      )

  # Without `:tenant`, the subject is revoked in every tenant.
  defp revoke_rows(:subject, cfg, type, subject, opts) do
    case Keyword.fetch(opts, :tenant) do
      {:ok, tenant} -> UserRoles.revoke_subject_in(cfg, type, subject, tenant)
      :error -> UserRoles.revoke_subject_everywhere(cfg, type, subject)
    end
  end

  @doc "Lists stored assignments of one subject in one tenant, including expired rows."
  @spec list_for_subject(atom(), keyword()) :: {:ok, [map()]} | {:error, term()}
  def list_for_subject(instance, opts) do
    with {:ok, cfg} <- Native.instance(instance) do
      {type, id} = Keyword.fetch!(opts, :subject)

      {:ok, UserRoles.for_subject(cfg, Keyword.fetch!(opts, :tenant), type, id)}
    end
  end

  @doc "Lists stored assignments of one role in a tenant."
  @spec list_for_role(atom(), keyword()) :: {:ok, [map()]} | {:error, term()}
  def list_for_role(instance, opts) do
    with {:ok, cfg} <- Native.instance(instance), :ok <- validate_role(:role, opts) do
      {:ok, UserRoles.for_role(cfg, Keyword.fetch!(opts, :tenant), Keyword.fetch!(opts, :role))}
    end
  end
end
