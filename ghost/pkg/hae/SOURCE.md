# HaENet Rules Source

`Rules.yml` derives from the HaENet default rule library. The local Cloud Key rule requires credential values, with additional literal validation in the engine.

- Repository: https://github.com/overspace-labs/HaENet
- HaENet commit: `3ac13daa4812be3cebd63b1a5d79f8422750e15e`
- Parent HaE commit: `8929602e539249f9b8ace976ab5080039c0b1449`
- Original upstream SHA-256: `CDD78D0145362699761241A12EA8F6EBE9993F6577614D86D7326242AC15D493`
- License: Apache-2.0, reproduced in `LICENSE`

Ghost embeds the upstream YAML as its offline fallback and may replace the active in-memory rules with a newer AssetX export. Ghost does not execute HaE validator commands.

Cloud Key matching rejects field names, runtime references and placeholder values. The matched literal stays protected in the UI; matching a value does not authenticate it against a cloud provider.
