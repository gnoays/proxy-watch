# Contributing

`.github/workflows/ci.yml` is what CI runs. Tests need `--test-threads=1`: they share the
process environment and, on Windows, the registry.

## `#[ignore]` rewrites your real settings

Ignored tests change this machine's proxy configuration (the Windows registry under
`Internet Settings`) or use its network. CI runs them with `--include-ignored`; on your own
machine, pass it only if you accept that.

## Reports from real machines

Some surfaces CI cannot reach, such as the macOS GUI, MDM payloads and the Flatpak and Snap
portals. The `unverified-surface` issue form asks for what the OS is set to and what the
crate answered, taken at the same moment.

## License

Contributions are licensed under `MIT OR Apache-2.0`, the same terms as the crate, with no
separate agreement.
