defmodule Authzura.Sources.Hasura.Catalog.Reader do
  @moduledoc false
  # The reads of `hdb_catalog.hdb_metadata` the Hasura source makes. Each
  # returns every row with its id first, so `Catalog.sole_row/1`, the writer's
  # rule, picks the row; no row means no metadata.

  alias Authzura.Sources.Hasura.Catalog

  @metadata_sql "SELECT id, metadata::jsonb, resource_version, md5(metadata::text) FROM hdb_catalog.hdb_metadata"

  @version_sql """
  WITH m AS (
    SELECT id, metadata::jsonb AS md, resource_version, md5(metadata::text) AS digest
    FROM hdb_catalog.hdb_metadata
  ), src AS (
    SELECT e.s
    FROM m,
         jsonb_array_elements(CASE WHEN jsonb_typeof(m.md -> 'sources') = 'array'
                                   THEN m.md -> 'sources' ELSE '[]'::jsonb END)
           WITH ORDINALITY AS e(s, n)
    WHERE jsonb_typeof(e.s) = 'object' AND e.s -> 'name' = to_jsonb($1::text)
    ORDER BY e.n
    LIMIT 1
  ), refs AS (
    SELECT sch, nm, min(n) AS pos
    FROM (
      SELECT t.n,
             CASE WHEN jsonb_typeof(t.tb) = 'string' THEN 'public'
                  ELSE coalesce(t.tb ->> 'schema', 'public') END AS sch,
             CASE WHEN jsonb_typeof(t.tb) = 'string' THEN t.tb #>> '{}'
                  ELSE t.tb ->> 'name' END AS nm
      FROM src,
           jsonb_array_elements(CASE WHEN jsonb_typeof(src.s -> 'tables') = 'array'
                                     THEN src.s -> 'tables' ELSE '[]'::jsonb END)
             WITH ORDINALITY AS x(t0, n),
           LATERAL (SELECT x.n, x.t0 -> 'table' AS tb) t
      WHERE jsonb_typeof(x.t0) = 'object'
        AND (jsonb_typeof(t.tb) = 'string'
             OR (jsonb_typeof(t.tb) = 'object'
                 AND jsonb_typeof(t.tb -> 'name') = 'string'
                 AND coalesce(jsonb_typeof(t.tb -> 'schema'), 'string') = 'string'))
    ) r
    GROUP BY sch, nm
  )
  SELECT m.id,
         m.resource_version,
         m.digest,
         EXISTS (SELECT 1 FROM src),
         coalesce((SELECT s -> 'kind' FROM src), '"postgres"'::jsonb),
         coalesce((SELECT array_agg(sch ORDER BY pos) FROM refs), '{}'::text[]),
         coalesce((SELECT array_agg(nm ORDER BY pos) FROM refs), '{}'::text[])
  FROM m
  """

  @resource_version_sql "SELECT id, resource_version, md5(metadata::text) FROM hdb_catalog.hdb_metadata"

  @doc "The metadata document with its `{resource_version, digest}`. The read is quiet."
  @spec metadata(module()) ::
          {:ok, {term(), {integer(), String.t()}}} | {:error, term()}
  def metadata(repo),
    do:
      query_row(repo, @metadata_sql, [], Catalog.quiet([]), fn [json, resource_version, digest] ->
        {:ok, {json, {resource_version, digest}}}
      end)

  @doc "The `{resource_version, digest}` of the stored metadata."
  @spec resource_version(module()) :: {:ok, {integer(), String.t()}} | {:error, term()}
  def resource_version(repo),
    do:
      query_row(repo, @resource_version_sql, [], [], fn [resource_version, digest] ->
        {:ok, {resource_version, digest}}
      end)

  @doc """
  Reads only what the version needs, one statement, with the tracked tables
  extracted in SQL. It must mirror BoolExp.table_ref/1: a bare string is a
  table in "public", and a missing schema defaults to "public".
  """
  @spec version_source(module(), String.t()) ::
          {:ok, {{integer(), String.t()}, term(), [{String.t(), String.t()}]}}
          | {:error, term()}
  def version_source(repo, source_name),
    do: query_row(repo, @version_sql, [source_name], [], &version_source_row/1)

  defp version_source_row([resource_version, digest, true, kind, schemas, names]),
    do: {:ok, {{resource_version, digest}, kind, Enum.zip(schemas, names)}}

  defp version_source_row([_resource_version, _digest, false | _rest]),
    do: {:error, :source_not_found}

  # The catalog row, chosen by `Catalog.sole_row/1` and decoded without its id
  # by `decode`. Only the read that returns the document is quiet: the version
  # reads return no metadata value.
  defp query_row(repo, sql, params, opts, decode) do
    with {:ok, %{rows: rows}} <- repo.query(sql, params, opts),
         {:ok, [_id | row]} <- Catalog.sole_row(rows) do
      decode.(row)
    else
      {:ok, nil} -> {:error, :no_metadata}
      {:error, _reason} = error -> error
    end
  end
end
