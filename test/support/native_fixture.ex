defmodule Authzura.NativeFixture do
  @moduledoc "Creates native roles from stored permission maps in the test schema."

  alias Authzura.Native.Policy
  alias Authzura.Session
  alias Authzura.Sources.Native

  @doc "Builds a session with the stamp normally supplied by assignment resolution."
  @spec stamped_session(atom(), String.t() | :system, String.t(), String.t(), map()) ::
          Session.t()
  def stamped_session(instance, tenant, id, name, vars) do
    {:ok, session} =
      Session.new(vars,
        aliases: :native,
        requested_role: name,
        tenant: if(tenant != :system, do: tenant)
      )

    %{Session.with_role(session, id, name) | stamp: {instance, tenant}}
  end

  @all %{"v" => 1, "where" => %{"and" => []}}
  @quiet [log: false, telemetry_event: nil]

  @doc "Creates a system role, tracking every table named in its permissions."
  @spec system_role(module(), String.t(), [map()]) :: String.t()
  def system_role(repo, name, permissions), do: role(repo, nil, name, nil, permissions)

  @doc "Creates a tenant role against tables already tracked by the system."
  @spec tenant_role(module(), String.t(), String.t(), String.t(), [map()]) :: String.t()
  def tenant_role(repo, tenant, name, base_id, permissions)
      when is_binary(tenant) and is_binary(base_id),
      do: role(repo, tenant, name, base_id, permissions)

  @doc "Assigns a role to a subject in a tenant."
  @spec assign(module(), String.t(), {String.t(), String.t()}, String.t()) :: :ok
  def assign(repo, tenant, {type, subject_id}, role_id) do
    repo.query!(
      """
      INSERT INTO authzura.user_roles (tenant_id, subject_type, subject_id, role_id)
      VALUES ($1, $2, $3, $4::text::uuid)
      """,
      [tenant, type, subject_id, role_id],
      @quiet
    )

    :ok
  end

  defp role(repo, tenant, name, base_id, permissions) do
    {:ok, id} =
      repo.transaction(fn ->
        if is_nil(tenant), do: track_tables(repo, permissions)

        %{rows: [[id]]} =
          repo.query!(
            """
            INSERT INTO authzura.roles (tenant_id, name, base_role_id, is_system)
            VALUES ($1, $2, $3::text::uuid, $4)
            RETURNING id::text
            """,
            [tenant, name, base_id, is_nil(tenant)],
            @quiet
          )

        cfg = Native.config(repo: repo)
        Enum.each(permissions, &insert_permission(cfg, id, &1))
        id
      end)

    id
  end

  defp track_tables(repo, permissions) do
    repo.query!("SET LOCAL authzura.system_write = 'on'", [], @quiet)

    permissions
    |> Enum.map(& &1.table)
    |> Enum.uniq()
    |> Enum.each(fn {schema, name} ->
      repo.query!(
        "INSERT INTO authzura.tracked_tables VALUES ($1,$2) ON CONFLICT DO NOTHING",
        [schema, name],
        @quiet
      )
    end)
  end

  defp insert_permission(cfg, id, %{operation: operation} = permission) do
    row =
      Map.put_new(
        permission,
        if(to_string(operation) == "insert", do: :check, else: :filter),
        @all
      )

    Policy.insert_permission!(cfg, id, row)
  end
end
