defmodule Authzura.Store.Generation do
  @moduledoc """
  One complete, immutable policy generation of an instance.

  It is published under a single `:persistent_term` key. Only `freshness` is
  mutable: an `:atomics` ref whose slot 1 holds `last_confirmed_current_at`
  in monotonic milliseconds, so renewing freshness never rewrites the term,
  and whose slot 2 is 1 until a check finds the instance's connections not
  read-only (for `read_only: :connection`; see `connection_read_only?/1`).

  `admin` holds the configured admin role's template for every table
  (`Authzura.Model.Permission.admin/2` with an empty filter), built once
  with the generation; it is empty without an admin role.
  """

  alias Authzura.AST
  alias Authzura.Model.{Permission, RoleOverlay, Snapshot, Table}
  alias Authzura.Options
  alias Authzura.Sources.Native

  @enforce_keys [
    :instance,
    :owner,
    :incarnation,
    :seq,
    :version,
    :snapshot,
    :templates,
    :config,
    :freshness
  ]
  defstruct @enforce_keys ++ [admin: %{}, write_permissions: %{}, role_cache: nil]

  @type t :: %__MODULE__{
          instance: atom(),
          owner: pid(),
          incarnation: reference(),
          seq: pos_integer(),
          version: term(),
          snapshot: Snapshot.t(),
          templates: %{{String.t(), Table.table_ref()} => {Permission.t(), AST.t()}},
          write_permissions: %{
            {String.t(), Table.table_ref(), :insert | :update | :delete} => Permission.t()
          },
          config: map(),
          role_cache: :ets.tid() | nil,
          freshness: :atomics.atomics_ref(),
          admin: %{Table.table_ref() => {Permission.t(), AST.t()}}
        }

  @doc "Merges a validated tenant overlay into the generation it was derived from."
  @spec overlay(t(), RoleOverlay.t()) :: {:ok, t()} | {:error, :forbidden}
  def overlay(
        %__MODULE__{seq: seq, snapshot: %Snapshot{roles: roles}} = generation,
        %RoleOverlay{system_seq: seq, role_id: role, permissions: permissions}
      )
      when not is_map_key(roles, role),
      do: {:ok, index(generation, permissions)}

  def overlay(%__MODULE__{}, %RoleOverlay{}), do: {:error, :forbidden}

  @doc "Indexes explicit, validated grants for reads and writes."
  @spec index(t(), %{{String.t(), Table.table_ref(), Permission.operation()} => Permission.t()}) ::
          t()
  def index(%__MODULE__{} = generation, permissions),
    do: Enum.reduce(permissions, generation, &index_permission/2)

  defp index_permission(
         {{role, ref, :select},
          %Permission{status: :ok, role: role, table: ref, operation: :select, filter: filter} =
            permission},
         %__MODULE__{templates: templates} = generation
       ) do
    template = {Permission.indexed(permission), filter}
    %{generation | templates: Map.put(templates, {role, ref}, template)}
  end

  defp index_permission(
         {{role, ref, op} = key,
          %Permission{status: :ok, role: role, table: ref, operation: op} = permission},
         %__MODULE__{write_permissions: writes, snapshot: %Snapshot{tables: tables}} = generation
       )
       when op in [:insert, :update, :delete] and is_map_key(tables, ref),
       do: %{generation | write_permissions: Map.put(writes, key, permission)}

  defp index_permission(_denied, generation), do: generation

  @doc "Looks up an explicit operation grant, excluding backend-only permissions."
  @spec permission(t(), String.t(), Table.table_ref(), Permission.operation()) ::
          {:ok, Permission.t()} | {:error, :forbidden}
  def permission(%__MODULE__{} = generation, role, ref, :select) do
    case template(generation, role, ref, false) do
      {:ok, {permission, _filter}} -> allowed(permission)
      :error -> {:error, :forbidden}
    end
  end

  def permission(%__MODULE__{write_permissions: writes}, role, ref, operation),
    do: writes |> Map.get({role, ref, operation}) |> allowed()

  defp allowed(%Permission{status: :ok, backend_only: false} = permission), do: {:ok, permission}
  defp allowed(_missing_or_denied), do: {:error, :forbidden}

  @doc """
  Whether reads may rely on the connections being read-only: the instance
  is configured `read_only: :connection`, the load that published this
  generation verified them, and no poll check has failed since (a failure
  is sticky until the next successful load). Otherwise reads use
  `SET TRANSACTION READ ONLY`.
  """
  @spec connection_read_only?(t()) :: boolean()
  def connection_read_only?(%__MODULE__{config: %{read_only: :connection}, freshness: ref}),
    do: :atomics.get(ref, 2) == 1

  def connection_read_only?(%__MODULE__{}), do: false

  @typedoc "A role's select access to one table; see `access/3`."
  @type access :: %{
          template: {Permission.t(), AST.t()},
          table: Table.t(),
          admin?: boolean()
        }

  @doc """
  Whether `role` is the configured admin role: the one role that bypasses
  permissions. `nil` never is, and neither is any role without one configured.
  """
  @spec admin_role?(t() | Options.instance(), String.t() | nil) :: boolean()
  def admin_role?(%__MODULE__{snapshot: %Snapshot{roles: roles}, config: config}, role)
      when map_size(roles) > 0 do
    case roles do
      %{^role => %{name: name, system?: true}} -> admin_role?(config, name)
      _ -> false
    end
  end

  def admin_role?(%__MODULE__{config: %{source: {Native, _}}}, _role), do: false
  def admin_role?(%__MODULE__{config: config}, role), do: admin_role?(config, role)
  def admin_role?(%{admin_role: role}, role) when is_binary(role), do: true
  def admin_role?(_config, _role), do: false

  @doc "Returns the id of a native system role with this name."
  @spec system_role_id(Snapshot.t(), String.t()) :: String.t() | nil
  def system_role_id(%Snapshot{roles: roles}, name) when is_binary(name) do
    Enum.find_value(roles, fn
      {id, %{name: ^name, system?: true}} -> id
      _ -> nil
    end)
  end

  @doc """
  Whether `role` may execute the function `ref`: a role granted in the
  snapshot, or the configured admin role on any tracked function. An untracked
  function is never executable.
  """
  @spec function_allowed?(t(), String.t() | nil, Snapshot.function_ref()) :: boolean()
  def function_allowed?(
        %__MODULE__{snapshot: %Snapshot{functions: functions}} = generation,
        role,
        ref
      ) do
    case functions do
      %{^ref => roles} -> admin_role?(generation, role) or MapSet.member?(roles, role)
      _untracked -> false
    end
  end

  @doc """
  The names of the roles granted execute on the tracked function `ref`, sorted
  (the admin role is not listed), or `:error` when `ref` is not tracked.
  """
  @spec function_roles(t(), Snapshot.function_ref()) :: {:ok, [String.t()]} | :error
  def function_roles(%__MODULE__{snapshot: %Snapshot{functions: functions} = snapshot}, ref) do
    case functions do
      %{^ref => roles} ->
        {:ok, roles |> Enum.map(&Snapshot.role_name(snapshot, &1)) |> Enum.sort()}

      _untracked ->
        :error
    end
  end

  @doc """
  Returns `role`'s select access to the table `ref`: its non-denied
  template, the table, and whether `role` is the configured admin role. The
  admin role gets its prebuilt template from `admin` (every column, an
  empty filter) on any known table. Anything else is
  `{:error, :forbidden}`.
  """
  @spec access(t(), String.t(), Table.table_ref()) :: {:ok, access()} | {:error, :forbidden}
  def access(%__MODULE__{} = generation, role, ref) do
    admin? = admin_role?(generation, role)

    with {:ok, template} <- template(generation, role, ref, admin?),
         {:ok, table} <- Table.fetch(generation.snapshot.tables, ref) do
      {:ok, %{template: template, table: table, admin?: admin?}}
    else
      _missing -> {:error, :forbidden}
    end
  end

  defp template(%__MODULE__{admin: admin}, _role, ref, true), do: Map.fetch(admin, ref)

  defp template(%__MODULE__{templates: templates}, role, ref, false) do
    key = {role, ref}

    case templates do
      %{^key => {%Permission{backend_only: false, status: :ok}, _filter} = template} ->
        {:ok, template}

      _missing ->
        :error
    end
  end
end
