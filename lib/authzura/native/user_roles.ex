defmodule Authzura.Native.UserRoles do
  @moduledoc false
  # The native `user_roles` table under the configured prefix, joined to
  # `roles` where a read needs the role name. `cfg` is
  # `Authzura.Sources.Native.config/1`.

  alias Authzura.Native.Policy

  @fields ~w(id tenant_id subject_type subject_id role_id role_name expires_at granted_by granted_at)a

  @doc """
  The live roles of a subject in a tenant as `[role_id, name]` rows (the name
  of the base system role for a tenant role), at most two; `requested` narrows them by role name or id.
  """
  @spec live_roles(map(), String.t(), String.t(), String.t(), String.t() | nil) :: [list()]
  def live_roles(%{prefix: prefix} = cfg, tenant, type, subject, requested) do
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

    Policy.query!(cfg, sql, [tenant, type, subject, requested]).rows
  end

  @doc """
  Grants or renews one role. Returns `[assignment_id, role_name, before, after]`
  or no row when the role is neither a system role nor the tenant's.
  """
  @spec grant(map(), String.t(), String.t(), String.t(), String.t(), term(), String.t() | nil) ::
          [list()]
  def grant(%{prefix: prefix} = cfg, tenant, type, subject, role, expires_at, actor) do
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

    Policy.query!(cfg, sql, [tenant, type, subject, role, expires_at, actor]).rows
  end

  @doc """
  Deletes one role of a subject in a tenant, as `[tenant_id, role_id, role_name,
  record]` rows.
  """
  @spec revoke_role(map(), String.t(), String.t(), String.t(), String.t()) :: [list()]
  def revoke_role(cfg, type, subject, tenant, role),
    do:
      revoke(cfg, type, subject, "AND u.tenant_id=$3 AND u.role_id=$4::text::uuid", [tenant, role])

  @doc """
  Deletes every role of a subject in one tenant, as `[tenant_id, role_id,
  role_name, record]` rows.
  """
  @spec revoke_subject_in(map(), String.t(), String.t(), String.t()) :: [list()]
  def revoke_subject_in(cfg, type, subject, tenant),
    do: revoke(cfg, type, subject, "AND u.tenant_id=$3", [tenant])

  @doc "Deletes every role of a subject in all tenants, as `revoke_subject_in/4` rows."
  @spec revoke_subject_everywhere(map(), String.t(), String.t()) :: [list()]
  def revoke_subject_everywhere(cfg, type, subject), do: revoke(cfg, type, subject, "", [])

  defp revoke(%{prefix: prefix} = cfg, type, subject, where, args) do
    sql = """
    DELETE FROM #{prefix}.user_roles u USING #{prefix}.roles r
    WHERE u.role_id=r.id AND u.subject_type=$1 AND u.subject_id=$2 #{where}
    RETURNING u.tenant_id, u.role_id::text, r.name, to_jsonb(u)
    """

    Policy.query!(cfg, sql, [type, subject | args]).rows
  end

  @doc "Locks the assignments of a role as `[subject_type, subject_id, record]` rows."
  @spec lock_for_role(map(), String.t()) :: [list()]
  def lock_for_role(cfg, role_id) do
    sql = """
    SELECT subject_type,subject_id,to_jsonb(u) FROM #{cfg.prefix}.user_roles u
    WHERE role_id=$1::text::uuid ORDER BY id FOR UPDATE
    """

    Policy.query!(cfg, sql, [role_id]).rows
  end

  @doc """
  Stored assignments of one subject in a tenant, including expired rows, as
  maps with `id, tenant_id, subject_type, subject_id, role_id, role_name,
  expires_at, granted_by, granted_at`.
  """
  @spec for_subject(map(), String.t(), String.t(), String.t()) :: [map()]
  def for_subject(cfg, tenant, type, id),
    do: list(cfg, "u.tenant_id=$1 AND u.subject_type=$2 AND u.subject_id=$3", [tenant, type, id])

  @doc "Stored assignments of one role in a tenant, as maps like `for_subject/4`."
  @spec for_role(map(), String.t(), String.t()) :: [map()]
  def for_role(cfg, tenant, role),
    do: list(cfg, "u.tenant_id=$1 AND u.role_id=$2::text::uuid", [tenant, role])

  defp list(%{prefix: prefix} = cfg, where, args) do
    sql = """
    SELECT u.id::text,u.tenant_id,u.subject_type,u.subject_id,u.role_id::text,r.name,u.expires_at,u.granted_by,u.granted_at
    FROM #{prefix}.user_roles u JOIN #{prefix}.roles r ON r.id=u.role_id
    WHERE #{where} ORDER BY u.id
    """

    cfg
    |> Policy.query!(sql, args)
    |> Map.fetch!(:rows)
    |> Enum.map(&Map.new(Enum.zip(@fields, &1)))
  end
end
