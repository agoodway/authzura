defmodule Authzura.Assignments do
  @moduledoc """
  Resolves live role assignments for a verified subject. Build a fresh session
  for every request. The host must authorize all management calls and use
  stable, never-reused subject identifiers.

  Writes accept a role UUID, an actor and an optional reason. Pass a host
  `:multi` to compose changes with other writes on the policy repo.
  """
  alias Authzura.Native.Audit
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

  defp resolve(%{prefix: prefix} = cfg, instance, opts) do
    tenant = Keyword.fetch!(opts, :tenant)
    {type, subject} = Keyword.fetch!(opts, :subject)

    sql = """
    SELECT r.id::text, coalesce(b.name,r.name)
    FROM #{prefix}.user_roles u
    JOIN #{prefix}.roles r ON r.id = u.role_id
    LEFT JOIN #{prefix}.roles b ON b.id = r.base_role_id AND b.is_system
    WHERE u.tenant_id=$1 AND u.subject_type=$2 AND u.subject_id=$3
      AND (r.is_system OR r.tenant_id=$1)
      AND (u.expires_at IS NULL OR u.expires_at > statement_timestamp())
      AND ($4::text IS NULL OR r.name=$4 OR r.id::text=$4)
    LIMIT 2
    """

    rows = Native.query!(cfg, sql, [tenant, type, subject, opts[:requested_role]]).rows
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
      sql = "SELECT id::text FROM #{cfg.prefix}.roles WHERE is_system AND name=$1"

      case Native.query!(cfg, sql, [name]).rows do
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
  defp validate_role(:role, opts), do: if(Native.role_id?(opts[:role]), do: :ok, else: @forbidden)

  defp insert(%{prefix: prefix} = cfg, opts) do
    {type, subject} = Keyword.fetch!(opts, :subject)
    tenant = Keyword.fetch!(opts, :tenant)
    role = Keyword.fetch!(opts, :role)

    sql = """
    WITH target AS (
      SELECT id, name FROM #{prefix}.roles
      WHERE id=$4::text::uuid AND (is_system OR tenant_id=$1) FOR KEY SHARE
    )
    INSERT INTO #{prefix}.user_roles (tenant_id,subject_type,subject_id,role_id,expires_at,granted_by)
    SELECT $1,$2,$3,id,$5,$6 FROM target
    ON CONFLICT (tenant_id, subject_type, subject_id, role_id)
    DO UPDATE SET expires_at=EXCLUDED.expires_at, granted_by=EXCLUDED.granted_by, granted_at=statement_timestamp()
    RETURNING id::text, (SELECT name FROM target), to_jsonb(old), to_jsonb(new)
    """

    case Native.query!(cfg, sql, [tenant, type, subject, role, opts[:expires_at], opts[:actor]]).rows do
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

  defp remove(%{prefix: prefix} = cfg, opts, scope) do
    {type, subject} = Keyword.fetch!(opts, :subject)
    {where, args} = removal(scope, opts)

    sql = """
    DELETE FROM #{prefix}.user_roles u USING #{prefix}.roles r
    WHERE u.role_id=r.id AND u.subject_type=$1 AND u.subject_id=$2 #{where}
    RETURNING u.tenant_id, u.role_id::text, r.name, to_jsonb(u)
    """

    rows = Native.query!(cfg, sql, [type, subject | args]).rows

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

  defp removal(:role, opts),
    do:
      {"AND u.tenant_id=$3 AND u.role_id=$4::text::uuid",
       [Keyword.fetch!(opts, :tenant), Keyword.fetch!(opts, :role)]}

  defp removal(:subject, opts) do
    case Keyword.fetch(opts, :tenant) do
      :error -> {"", []}
      {:ok, tenant} -> {"AND u.tenant_id=$3", [tenant]}
    end
  end

  @doc "Lists stored assignments of one subject in one tenant, including expired rows."
  @spec list_for_subject(atom(), keyword()) :: {:ok, [map()]} | {:error, term()}
  def list_for_subject(instance, opts) do
    with {:ok, cfg} <- Native.instance(instance) do
      {type, id} = Keyword.fetch!(opts, :subject)

      list(cfg, "u.tenant_id=$1 AND u.subject_type=$2 AND u.subject_id=$3", [
        Keyword.fetch!(opts, :tenant),
        type,
        id
      ])
    end
  end

  @doc "Lists stored assignments of one role in a tenant."
  @spec list_for_role(atom(), keyword()) :: {:ok, [map()]} | {:error, term()}
  def list_for_role(instance, opts) do
    with {:ok, cfg} <- Native.instance(instance), :ok <- validate_role(:role, opts) do
      list(cfg, "u.tenant_id=$1 AND u.role_id=$2::text::uuid", [
        Keyword.fetch!(opts, :tenant),
        Keyword.fetch!(opts, :role)
      ])
    end
  end

  @fields ~w(id tenant_id subject_type subject_id role_id role_name expires_at granted_by granted_at)a
  defp list(%{prefix: prefix} = cfg, where, args) do
    sql = """
    SELECT u.id::text,u.tenant_id,u.subject_type,u.subject_id,u.role_id::text,r.name,u.expires_at,u.granted_by,u.granted_at
    FROM #{prefix}.user_roles u JOIN #{prefix}.roles r ON r.id=u.role_id
    WHERE #{where} ORDER BY u.id
    """

    rows = Native.query!(cfg, sql, args).rows
    {:ok, Enum.map(rows, &Map.new(Enum.zip(@fields, &1)))}
  end
end
