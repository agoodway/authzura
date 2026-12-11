defmodule Authzura.Roles do
  @moduledoc """
  Manages tenant roles derived from a system role. The host authorizes the
  administrator. Supply `:tenant` on updates and deletions to restrict an ID
  to that tenant. Writes accept `:actor`, `:reason` and a host `:multi`.
  """

  alias Authzura.Model.{Diagnostic, Permission, Snapshot}
  alias Authzura.Native.Audit
  alias Authzura.Sources.Native
  alias Authzura.Sources.Native.{Derive, Loader}
  alias Authzura.Store
  alias Authzura.Store.Generation
  alias DBConnection.EncodeError
  alias Ecto.{Multi, UUID}
  alias Jason.EncodeError, as: JsonEncodeError
  alias Postgrex.Error, as: PostgresError

  @typep result :: {:ok, map()} | {:error, term()} | Multi.t()
  @fields ~w(table operation columns filter check row_limit root_fields allow_aggregations presets backend_only)a

  @doc "Creates a role with explicit tenant, name, base name and permissions."
  @spec create(atom(), keyword()) :: result()
  def create(instance, opts), do: write(instance, opts, &create_role/3)

  @doc "Updates a role by ID and lock version. Supplying permissions replaces the full list."
  @spec update(atom(), keyword()) :: result()
  def update(instance, opts), do: write(instance, opts, &update_role/3)

  @doc "Locks and removes a tenant role, auditing every cascading assignment."
  @spec delete(atom(), keyword()) :: result()
  def delete(instance, opts), do: write(instance, opts, &delete_role/3)

  defp write(instance, opts, change) do
    with {:ok, cfg} <- Native.instance(instance) do
      Audit.write(cfg, opts, :authzura_role, fn -> apply_change(instance, cfg, opts, change) end)
    end
  end

  defp apply_change(instance, cfg, opts, change) do
    with {:ok, generation} <- Store.current(instance),
         {:ok, ^cfg} <- Native.instance(instance) do
      change.(cfg, generation.snapshot, opts)
    else
      {:ok, _} -> {:error, :not_ready}
      error -> error
    end
  rescue
    _ in [EncodeError, JsonEncodeError] -> invalid(:invalid_role)
    error in PostgresError -> postgres_error(error)
  end

  defp postgres_error(%PostgresError{postgres: %{code: code}})
       when code in [
              :check_violation,
              :foreign_key_violation,
              :unique_violation,
              :not_null_violation,
              :raise_exception,
              :untranslatable_character,
              :character_not_in_repertoire
            ],
       do: invalid(:invalid_role)

  defp postgres_error(_), do: {:error, :not_ready}

  defp lock_scope(opts) do
    case Keyword.fetch(opts, :tenant) do
      :error -> {"", []}
      {:ok, tenant} -> {"AND tenant_id=$2", [tenant]}
    end
  end

  defp create_role(cfg, snapshot, opts) do
    role = %{id: UUID.generate(), tenant_id: opts[:tenant], name: opts[:name], lock_version: 1}

    with {:ok, base_id} <- base(snapshot, opts[:base]),
         role = Map.put(role, :base_role_id, base_id),
         :ok <- validate(cfg, snapshot, role, opts[:permissions]) do
      sql = """
      INSERT INTO #{cfg.prefix}.roles (id,tenant_id,name,is_system,base_role_id)
      VALUES ($1::text::uuid,$2,$3,false,$4::text::uuid)
      """

      Native.query!(cfg, sql, [role.id, role.tenant_id, role.name, base_id])
      save(cfg, role, opts[:permissions], nil)
    end
  end

  defp update_role(cfg, snapshot, opts) do
    with {:ok, old} <- lock(cfg, opts),
         :ok <- check_version(old, opts[:lock_version]),
         role = %{
           old
           | name: Keyword.get(opts, :name, old.name),
             lock_version: old.lock_version + 1
         },
         rows = Keyword.get_lazy(opts, :permissions, fn -> stored(cfg, role.id) end),
         :ok <- validate(cfg, snapshot, role, rows) do
      before = audit_state(cfg, role.id)

      Native.query!(
        cfg,
        """
        UPDATE #{cfg.prefix}.roles SET name=$2, lock_version=lock_version+1, updated_at=statement_timestamp()
        WHERE id=$1::text::uuid AND NOT is_system
        """,
        [role.id, role.name]
      )

      if Keyword.has_key?(opts, :permissions) do
        Native.query!(cfg, "DELETE FROM #{cfg.prefix}.permissions WHERE role_id=$1::text::uuid", [
          role.id
        ])
      end

      save(cfg, role, Keyword.get(opts, :permissions, []), before)
    end
  end

  defp stored(cfg, id), do: cfg |> Loader.permissions(id) |> Enum.map(&Map.delete(&1, :role_id))

  defp save(cfg, role, rows, before) do
    Enum.each(rows, &Native.insert_permission!(cfg, role.id, &1))
    kind = if before, do: "update_role", else: "create_role"
    event = Map.merge(event(role, kind), %{before: before, after: audit_state(cfg, role.id)})
    {:ok, Map.take(role, [:id, :lock_version]), event}
  end

  defp event(role, kind),
    do: %{kind: kind, role_id: role.id, role_name: role.name, tenant_id: role.tenant_id}

  defp audit_state(cfg, id) do
    sql = """
    SELECT (to_jsonb(r) || jsonb_build_object('permissions',
      (SELECT jsonb_agg(p ORDER BY p.id) FROM #{cfg.prefix}.permissions p WHERE p.role_id=r.id)))::text
    FROM #{cfg.prefix}.roles r WHERE r.id=$1::text::uuid
    """

    %{rows: [[state]]} = Native.query!(cfg, sql, [id])
    {:json, state}
  end

  defp lock(cfg, opts) do
    id = opts[:id]
    {scope, args} = lock_scope(opts)

    sql = """
    SELECT tenant_id, name, base_role_id::text, lock_version FROM #{cfg.prefix}.roles
    WHERE id=$1::text::uuid AND NOT is_system #{scope} FOR UPDATE
    """

    with true <- Native.role_id?(id),
         [[tenant, name, base, version]] <- Native.query!(cfg, sql, [id | args]).rows do
      {:ok, %{id: id, tenant_id: tenant, name: name, base_role_id: base, lock_version: version}}
    else
      _ -> {:error, :forbidden}
    end
  end

  defp check_version(%{lock_version: version}, version), do: :ok
  defp check_version(_, _), do: {:error, :stale}

  defp delete_role(cfg, _snapshot, opts) do
    with {:ok, role} <- lock(cfg, opts),
         :ok <- check_version(role, Keyword.get(opts, :lock_version, role.lock_version)) do
      audit = Map.put(event(role, "delete_role"), :before, audit_state(cfg, role.id))

      sql = """
      SELECT subject_type,subject_id,to_jsonb(u) FROM #{cfg.prefix}.user_roles u
      WHERE role_id=$1::text::uuid ORDER BY id FOR UPDATE
      """

      assignments =
        for [type, id, row] <- Native.query!(cfg, sql, [role.id]).rows do
          Map.merge(event(role, "revoke"), %{subject_type: type, subject_id: id, before: row})
        end

      Native.query!(
        cfg,
        "DELETE FROM #{cfg.prefix}.roles WHERE id=$1::text::uuid AND NOT is_system",
        [role.id]
      )

      {:ok, %{id: role.id}, [audit | assignments]}
    end
  end

  defp validate(cfg, snapshot, %{name: name, tenant_id: tenant} = role, rows)
       when is_binary(name) and is_binary(tenant) and is_list(rows) do
    with true <- Enum.all?(rows, &permission?/1),
         raw = Map.merge(role, %{version: nil, permissions: rows}),
         overlay = Derive.effective(raw, snapshot, context(cfg)),
         true <- map_size(overlay.permissions) == length(rows),
         %{diagnostics: []} <- Derive.validate(overlay, snapshot, cfg.adapter) do
      :ok
    else
      %{diagnostics: issues} -> {:error, {:invalid_role, issues}}
      false -> invalid(:invalid_permissions)
    end
  end

  defp validate(_, _, _, _), do: invalid(:invalid_role)

  defp permission?(%{table: {schema, table}, operation: op} = row)
       when is_binary(schema) and is_binary(table) and op in [:select, :insert, :update, :delete],
       do: map_size(Map.drop(row, @fields)) == 0

  defp permission?(_), do: false

  defp context(cfg), do: %{adapter: cfg.adapter, session_variables: cfg.tenant_session_variables}

  defp invalid(reason),
    do: {:error, {:invalid_role, [%Diagnostic{severity: :deny, reason: reason}]}}

  defp base(%Snapshot{} = snapshot, name) when is_binary(name) do
    case Generation.system_role_id(snapshot, name) do
      nil -> invalid(:not_in_base)
      id -> {:ok, id}
    end
  end

  defp base(_, _), do: invalid(:not_in_base)

  @doc "Copies stored base grants, reporting restrictions unavailable to tenant roles."
  @spec copy_from_base(atom(), keyword()) :: {:ok, [map()], [Diagnostic.t()]} | {:error, term()}
  def copy_from_base(instance, opts) do
    with {:ok, cfg, snapshot, id} <- base_context(instance, opts),
         {:ok, rows} <- copy_rows(cfg, snapshot, id) do
      {copies, issues} = Derive.strip_to_tenant_rules(rows, snapshot, context(cfg))
      {:ok, copies, issues}
    end
  end

  defp copy_rows(cfg, %Snapshot{version: {version, _}}, id) do
    with {:ok, rows} <- Native.safe(fn -> Loader.base_permissions(cfg, id, version) end) do
      {:ok, Enum.reject(rows, & &1.backend_only)}
    end
  end

  @doc "Lists available operations, visible columns and allowed session variables by table."
  @spec describe(atom(), keyword()) :: {:ok, map()} | {:error, term()}
  def describe(instance, opts) do
    with {:ok, cfg, snapshot, id} <- base_context(instance, opts) do
      {:ok, %{tables: describe_tables(snapshot, id, cfg.tenant_session_variables)}}
    end
  end

  defp base_context(instance, opts) do
    with {:ok, cfg} <- Native.instance(instance),
         {:ok, generation} <- Store.current(instance),
         {:ok, id} <- base(generation.snapshot, opts[:base]) do
      {:ok, cfg, generation.snapshot, id}
    end
  end

  defp describe_tables(%Snapshot{permissions: grants}, id, variables) do
    for {{^id, ref, :select}, %Permission{status: :ok, backend_only: false, columns: columns}} <-
          grants do
      operations =
        Enum.filter(
          [:select, :insert, :update, :delete],
          &match?(%Permission{status: :ok, backend_only: false}, grants[{id, ref, &1}])
        )

      %{table: ref, operations: operations, columns: columns, session_variables: variables}
    end
    |> Enum.sort_by(& &1.table)
  end
end
