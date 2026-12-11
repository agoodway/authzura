defmodule Authzura.Native.Schema.Evolver do
  @moduledoc false

  use EctoEvolver,
    otp_app: :authzura,
    default_prefix: "authzura",
    versions: [Authzura.Native.Schema.V01],
    tracking_object: {:table, "roles"}
end
