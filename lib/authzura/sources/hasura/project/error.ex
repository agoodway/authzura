defmodule Authzura.Sources.Hasura.Project.Error do
  @moduledoc """
  A failure reading a Hasura metadata directory.

  `:kind` is one of:

    * `:missing_include` - an `!include` path does not exist; `:file` is the
      including file and `:detail` the missing path
    * `:include_cycle` - an `!include` chain reaches a file already being read
    * `:include_outside_root` - an `!include` path is absolute or resolves,
      symlinks followed, outside the metadata directory; `:file` is the
      including file and `:detail` the path as written
    * `:file_too_large` - a file is over the size limit, or reading it would
      pass the limit on bytes read in one run
    * `:parse` - a file is unreadable, not a regular file, not valid YAML, or
      too large once its aliases and includes are expanded
    * `:empty_allowlist` - `allow_list.yaml` has no content
    * `:actions_present` - the directory defines actions and `skip_actions`
      was not given; `:file` is the first file that defines something and
      `:sections` the sorted names of the defined sections, for example
      `["actions", "custom_types"]`
    * `:yaml_unavailable` - the optional `yaml_elixir` dependency is missing,
      or its yamerl is not a supported version; `:file` is `nil`

  The message names the file and never contains file contents.
  """

  @type kind ::
          :missing_include
          | :include_cycle
          | :include_outside_root
          | :file_too_large
          | :parse
          | :empty_allowlist
          | :actions_present
          | :yaml_unavailable

  @type t :: %__MODULE__{
          kind: kind(),
          file: Path.t() | nil,
          detail: String.t() | nil,
          sections: [String.t()] | nil
        }

  defexception [:kind, :file, :detail, :sections]

  @yaml_unavailable "Authzura's Hasura metadata reader needs {:yaml_elixir, \"~> 2.12\"} in your deps"

  @impl true
  def message(%__MODULE__{kind: :yaml_unavailable, detail: nil}), do: @yaml_unavailable

  def message(%__MODULE__{kind: :yaml_unavailable, detail: detail}),
    do: "#{@yaml_unavailable} (#{detail})"

  def message(%__MODULE__{kind: :actions_present, file: file, sections: [_ | _] = sections}),
    do: "actions_present: #{file} (#{Enum.join(sections, ", ")})"

  def message(%__MODULE__{kind: kind, file: file, detail: nil}), do: "#{kind}: #{file}"

  def message(%__MODULE__{kind: kind, file: file, detail: detail}),
    do: "#{kind}: #{file} (#{detail})"
end
