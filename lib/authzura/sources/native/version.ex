defmodule Authzura.Sources.Native.Version do
  @moduledoc false

  alias Authzura.Sources.Native

  @doc "Reads the system counter and a stable digest independent of tenant changes."
  def system(cfg) do
    %{rows: [[counter, digest]]} = Native.query!(cfg, system_sql(cfg))
    {counter, digest}
  end

  @doc false
  @spec system_sql(map()) :: String.t()
  def system_sql(%{prefix: prefix}) do
    """
    WITH system_roles AS (
      SELECT id, name, description, lock_version FROM #{prefix}.roles WHERE is_system
    )
    SELECT coalesce((SELECT version FROM #{prefix}.policy_versions WHERE partition = 'system'), 0),
           md5(jsonb_build_array(
             (SELECT jsonb_agg(r ORDER BY id) FROM system_roles r),
             (SELECT jsonb_agg(p ORDER BY p.id) FROM #{prefix}.permissions p
              JOIN system_roles r ON r.id = p.role_id),
             (SELECT jsonb_agg(t ORDER BY table_schema, table_name) FROM #{prefix}.tracked_tables t),
             (SELECT jsonb_agg(f ORDER BY function_schema, function_name) FROM #{prefix}.tracked_functions f),
             (SELECT jsonb_agg(l ORDER BY table_schema, table_name, name) FROM #{prefix}.relationships l),
             (SELECT jsonb_agg(g ORDER BY function_schema, function_name, role_id) FROM #{prefix}.function_permissions g)
           )::text)
    """
  end
end
