# MCP policy and completion — local acceptance

Base `27dd8ce`, Windows, Node 26.15.1. Receipts below are local Wakeplane run IDs, not public links or raw credential logs. No production authorization or global SDK changes.

## Product evidence

- `npm run typecheck`, `node --check scripts/check-mcp-runtime.mjs` and `git diff --check` passed. Final `npm test -- --no-file-parallelism --reporter=verbose`: 204/204, 18 files, 49.12 s. Pi development SDK 1.6.0. No timeout increases. Run `pi_call_39ef0081ddd94fdfad3b504bb31ada79_fc_0b16d7a296a9381d016b387306903c87d0bd07b`.
- Pi 1.12.0 real built-in MCP, synthetic local stdio service, live ExtensionRunner, synthetic vault_ask via test UI, actual temp output, session allow, deny and reset: `pi_call_662aae38eecd436ab342dd4eb751a9b9_fc_0b16d7a296a9381d016b3871c4048487d084d37`. Final ConPTY run `pi_call_f67639abfbb242049c1f4374113ee8eb_fc_0b16d7a296a9381d016b3872eec89087d08882c` used 72 columns and seven input chunks including three Tab keys and backspace; editor rendered Chinese dropdown descriptions; Esc was injected into the editor. No sentinel in captured terminal output. The editor was SDK-driven, not a recording of a running user's Pi. No production credentials, GitHub requests or live model calls in this probe.
- **Raw disk confirmed**: the original synthetic sentinel was present in the Pi MCP file before hook processing. The preview and structured result were sanitized. This is not disk protection. No pre-save hook in the inspected public API; no host patch applied.
- Synthetic policy tests cover direct-message binding, grant cancellation, duplicate names, restrictive overrides, project replacement, stale approvals, session clearing and endpoint drift. Temporary/persistent policy saves in unit tests use a controller double; SDK deny/reset exercise real isolated settings. No claim of binary or remote-server attestation.

## Retained non-passing rounds

- Original full suite 185/191: `pi_call_120cb3c56af944a385de910e4c123642_fc_08c9324ca3111dfb016b386661a5ec87d28f916`. Pre-change serial control 188/191 (two timeouts plus loader auth assertion): `pi_call_a479286d12e54f11a90d0713ca1b2660_fc_0854459225f831a2016b386c3ab8cc87d0bc27b`. Single auth case passed in `pi_call_12fae68f2e244ef692bc54b9c3938fa4_fc_0b16d7a296a9381d016b386ed4f25887d097828`; paired run timed out in the other test: `pi_call_bcbc074ce5cc4a03bda61b7773d31620_fc_0b16d7a296a9381d016b386efdacc887d09c6c6`.
- 202/203 and 75/76: temporary credential round trip exceeded 5 s in `pi_call_9b481c568e0e4d8cbb24abe211f2cb09_fc_0b16d7a296a9381d016b38700b75bc87d0a23d5` and `pi_call_167b4ed09315428d92f2676e9440e9f4_fc_0b16d7a296a9381d016b387075f6a087d099c19`. 203/204: second-reader test timed out in `pi_call_16de59614a074f4288ab615cdcc32528_fc_0b16d7a296a9381d016b38723b2a8887d0a2d0f`. Those cases took 1563 and 1630 ms in the final run. Timing variability and earlier authentication failure remain unexplained.
- SDK fixture r1 failed ASK and Windows cleanup (EPERM): `pi_call_75dc7112b3974e5d8fd0567273417c47_fc_0b16d7a296a9381d016b387113f97487d0b34f7`. r2/r3 returned an SDK error before tool execution: `pi_call_7329c71f03bf4f0881392dd008152aef_fc_0b16d7a296a9381d016b387167d21487d0a41e5`, `pi_call_ed4b40c28a7b470394e5604ebd29e026_fc_0b16d7a296a9381d016b3871862ecc87d0a2428`. Diagnostic: `No assistant message issued this call`. r4 added the missing synthetic assistant turn and restored vault_ask. Explicit session shutdown precedes final cleanup.

## Still open

Original SubShare response identity, live GitHub + Fabric mixed-provider replay, live SDK 1.6 MCP provenance, and host pre-save protection have not been verified. No GitHub server was implicitly trusted. The offline stdio fixture is not proof of those paths.
