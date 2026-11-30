# Changelog

All notable changes to `lebrel-encrypted`. Versions follow [Semantic Versioning](https://semver.org/).

## 0.6.3 — 2026-11-30

- Knows the node's next two releases as well: `7677dc2e249e7ce516e47674c088bcac045cbe6e7dab6b7244eaf1e9f3d60e7f`
  (the node takes the turns of Lebrel's hub, with a hub turn's date beside the person's latest message, and its encrypted entrance counts what reaches it without Lebrel's
  own edge) and `9839c565d126d7ba34a8cd9e47785a0e3a63dac95cc8d5df7432086185268827` (its supervisor takes a release
  without stopping anyone). Release 0.6.2 and older refuse Lebrel's own model once the node runs either: upgrade
  with `pip install -U lebrel-encrypted`. The releases before them stay accepted. Nothing else changed.

## 0.6.2 — 2026-11-29

- Knows the node's release of 29 November 2026 as well: `497a1a8dfe7ae07105fab141e709a9de39621904063cbde0abf6d0c9ba406e00`. In it the node's encrypted entrance keeps
  a request that has to wait for its turn open until it is answered (a stream gets its headers at once and a comment
  line while it waits, which every Server-Sent Events reader skips), so the API's edge no longer cuts it with HTTP
  524, and the gateway serves those who pay first when the node is full. Release 0.6.1 and older refuse Lebrel's own
  model once the node runs it: upgrade with `pip install -U lebrel-encrypted`. The release before it stays accepted.
  Nothing else changed.

## 0.6.1 — 2026-11-29

- Pinned to router 1.4.7 as well: compose hash `523515583ffa9a12ce566a442c932208ae14481d0a04f7cf69549abf5663e31f`
  (the attested endpoint `attested.lebrel.ai`, rolled out on 29 November 2026, one instance at a time). Router 1.4.7
  fetches the edition's encryption document once for all the requests that need it, keeps the key it verified while a
  new document cannot be had for a few minutes, and no longer refuses a document because its own clock runs behind the
  runtime's. Releases 0.6.0 and older refuse routed models once 1.4.7 serves: upgrade with
  `pip install -U lebrel-encrypted`. The composes of 1.4.6 down to 1.3.7 stay accepted. Nothing else changed.

## 0.6.0 — 2026-11-27

- **Lebrel's own models: the machine attests before anything is encrypted to it.** Until now the client trusted the
  node's encryption key because Lebrel's signing key vouched for it, which is Lebrel's word. From this release the
  client asks the node for its hardware attestation (`GET /.well-known/attestation`) and checks it in your process
  before it encrypts: the Intel TDX quote binds the very key the request is about to be encrypted to; the event log
  replays into the quote; the measured system, app and compose are ones this release pins; the release that runs
  is the one that compose pins or one this release knows (`PINNED_NODE_RELEASES`: a node can take a release while
  it runs, so the client checks which one runs); the graphics cards are in confidential mode; and Intel's signature
  chain over the quote verifies with an up-to-date TCB. A refusal sends nothing. The result is kept five minutes
  per key. `Lebrel.node_attestation()` returns what was proven. See `lebrel_encrypted/node_attestation.py`.
- `dcap-qvl` is now a dependency of the package (it was the `attestation` extra): without Intel's chain a quote is
  only bytes. `pip install -U lebrel-encrypted` brings it; the extra's name still installs.
- A client given another trust anchor (`signing_public_key`, for isolated tests) does not ask for the node's
  attestation unless told to (`attest_node=True`). `allowed_node_releases=None` leaves the running release
  unchecked, reported as such.
- When Lebrel's node takes a new release, earlier versions of this client refuse Lebrel's own models until they
  are upgraded, as they already do for routed models at a router release.

## 0.5.10 — 2026-11-27

- Pinned to router 1.4.6 as well: compose hash `2b0da2cf14f9c85e2dc3f2890c0e883fa1b4f54de9af96e6f2a4e66af9e53cd9`
  (the attested endpoint `attested.lebrel.ai`, rolled out on 27 November 2026, one instance at a time). Router 1.4.6
  takes requests for images at the attested endpoint and encrypts them to the runtime that draws them.
  Releases 0.5.9 and older refuse routed models once 1.4.6 serves: upgrade with `pip install -U lebrel-encrypted`.
  The composes of 1.4.5 down to 1.3.7 stay accepted. Nothing else changed.

## 0.5.9 — 2026-11-27

- Pinned to router 1.4.5 as well: compose hash `caf66b28767d9752de3c7eb2f0b37838d2d74e862f1a81bcffc65a49c0eda3be`
  (the attested endpoint `attested.lebrel.ai`, rolled out on 27 November 2026, one instance at a time). In router
  1.4.5 a call to a host outlives the customer who asked: an answer nobody waited for is charged as the host counted it.
  Releases 0.5.8 and older refuse routed models once 1.4.5 serves: upgrade with `pip install -U lebrel-encrypted`.
  The composes of 1.4.4 down to 1.3.7 stay accepted. Nothing else changed.

## 0.5.8 — 2026-11-27

- Pinned to router 1.4.4 as well: compose hash `66d8089dad6c287c02c493e29b454c8323a815550392a6ac03a56610f7682c44`
  (the attested endpoint `attested.lebrel.ai`, rolled out on 27 November 2026, one instance at a time). Router 1.4.4
  charges usage past a request's envelope as the host counted it, up to the amount held for the request.
  Releases 0.5.7 and older refuse routed models once 1.4.4 serves: upgrade with `pip install -U lebrel-encrypted`.
  The composes of 1.4.3 down to 1.3.7 stay accepted. Nothing else changed.

## 0.5.7 — 2026-11-27

- Pinned to router 1.4.3 and 1.4.2 as well: compose hashes `199f416483325b5ee1b504edbe91b18d08caf8e4c1565f5009dee30e8b4e45ec`
  and `3c01d008887bc9799e6992bee04d30e8a2ccc757eef7cefd2bc28ac97982d8af` (the attested endpoint `attested.lebrel.ai`,
  both rolled out on 27 November 2026, one instance at a time). Router 1.4.2 measures a request whole when it holds
  credit for it; router 1.4.3 settles what a request carries upstream (the output cap under both of its names, listed
  fields only, text and images only).
  Releases 0.5.6 and older refuse routed models since 1.4.2 serves: upgrade with `pip install -U lebrel-encrypted`.
  The 1.4.1, 1.4.0, 1.3.9, 1.3.8 and 1.3.7 composes stay accepted. Nothing else changed.

## 0.5.6 — 2026-11-23

- Pinned to router 1.4.1 as well: compose hash `e394ed2dfdf2337e960c2c34e87028950084140335d8ca5794dc638ce7097612`
  (the attested endpoint `attested.lebrel.ai`, rolled out from 23 November 2026, one instance at a time). Router 1.4.1
  runs as two instances, one that serves and one that stands by, each with its own certificate for the name, and
  gives a very long request up to five minutes to start answering on the routes through Alibaba Cloud Model Studio.
  Releases 0.5.5 and older refuse routed models once 1.4.1 serves: upgrade with `pip install -U lebrel-encrypted`.
  The 1.4.0, 1.3.9, 1.3.8 and 1.3.7 composes stay accepted. Nothing else changed.

## 0.5.5 — 2026-11-16

- Pinned to router 1.4.0 and 1.3.9: compose hashes `a3adaa9e2bb1c45bb3f4eea3a6fa1945265b50646552833db5fbc3ab30a5d69d`
  (1.4.0, serving since 16 November 2026 20:17 UTC) and `4830ccd86b255d53227ddfa49ea94875e46c711d355ca80564809a25936952df`
  (1.3.9, 16 November 2026 03:23 to 20:15 UTC), both instance A2, the attested endpoint `attested.lebrel.ai`. Router
  1.3.9 adds Qwen4 Max as a routed model and asks a busy route again before the customer is told; router 1.4.0 takes
  images and documents in the Anthropic Messages and OpenAI Responses formats, lists each model's input modalities, and
  serves the edition with its own output limit (393,216 tokens). Releases 0.5.4 and older refuse routed models since
  1.3.9: upgrade with `pip install -U lebrel-encrypted`. The 1.3.8 and 1.3.7 composes stay accepted. Nothing else changed.

## 0.5.4 — 2026-11-11

- Pinned to router 1.3.8 as well: compose hash `b7a8b290d061e36d6f92ee461acf094d87bafdcc90e65abd6e3f4d5d72012ded`
  (instance A2, the attested endpoint `attested.lebrel.ai`, serving since 11 November 2026). Router 1.3.8 adds
  Kimi K3.1 Pro as a routed model (`moonshotai/kimi-k3.1-pro`) and sends a request for token probabilities
  (`logprobs`) on DeepSeek V4 Pro to DeepSeek's own API. The 1.3.7 compose stays accepted. Nothing else changed.

## 0.5.3 — 2026-11-10

- Pinned to the router's new app on Phala Cloud, created under Phala's replacement KMS ("Phala KMS 2026-11")
  after the platform incident of 6 November 2026: app id `40b35a054d2eff752b1b5c3e4dee7253ab941f68`, the replacement
  KMS as the key provider, compose hash `2bcd6faeb21e6c6edb805f923107bca8f3a210a04049361ecce355d2f9316465` (router 1.3.7, instance A2,
  the attested endpoint `attested.lebrel.ai`; same image `sha256:ad3f533f…`, same OS measurements). The
  earlier app (`4d72eae647c67ad42c972d24175d7c32ce9c871a`, every row from 1.1.0 to 1.3.7) is no longer
  accepted: its keys were derived under the KMS whose root key may have leaked, so an attestation or a
  receipt of those instances no longer verifies with this release. The new machine serves
  `attested.lebrel.ai` since 10 November 2026 21:19 UTC. Nothing else changed.

## 0.5.2 — 2026-11-06

- Pinned to router 1.3.7 (LEBREL-AI/router, tag `v1.3.7`, image
  `sha256:ad3f533f0b7fd67b8df9cbf407a9cfb54c90f10c67fa8bd9a01c458bec52bd35`): compose hashes
  `15bd7be7b090da7b83859cfbe8f3277cf05cc67c1cf249486801159222939e54` (instance A, now the attested endpoint
  `attested.lebrel.ai`, where TLS ends in the router itself) and
  `2ba084cd6a4bb044e6a03a4d2a7902bb7ae7b88a52e4ff707fd9681a63b7b663` (the replica). Router 1.3.7 serves
  every model, Lebrel's edition included, to any OpenAI-format client at `https://attested.lebrel.ai/v1`,
  and the Anthropic Messages and OpenAI Responses formats at the same base; the local proxy of this
  package is no longer needed for that and is no longer documented by Lebrel. The 1.3.6 and 1.3.5
  composes stay pinned.
- Note: the receipt keys of router releases 1.1.0 to 1.3.6 are not to be trusted for anything signed after
  6 November 2026 02:00 UTC (Phala Cloud's platform incident; see the router's RELEASES.md).

## 0.5.1 — 2026-11-06

- Pinned to router 1.3.6 as well (LEBREL-AI/router, tag `v1.3.6`, image
  `sha256:d3725f05e6017caee09adeb431c2b2e3d70b010c92cfc99f8bb4c55bd26c8b54`): compose hashes
  `aa4f6387441feb40048718db273a58ab4c0457d8832580fbaff0470d9f44d835` (instance A, router-tee.lebrel.ai) and
  `380bf44b9121927380ff25aa63ae0b787dfdce171de69e830ae4ccf4878205c5` (the replica). Router 1.3.6 changes only
  the routes' prices (Lebrel's published rates, contract router-v3); the 1.3.5 composes stay pinned.

## 0.5.0 — 2026-11-05

- Pinned to router 1.3.5 (LEBREL-AI/router, tag `v1.3.5`, image
  `sha256:b31316b3d211ded8cf320a87f8c02334f787cd0b9113560274e98eeb8800345a`): the measured compose
  of the router that serves a route must be one of `675613867a396b1a453c8d6315b48b343fc57aa41ee4693a701075bb8a65b58a`
  (router-tee.lebrel.ai) or `dabc6a3469d4d9c773e273479397906b4bd1737f437b107a90d1a3ef6df85383` (the
  replica), the rows of that version in the router's RELEASES.md. A later router release needs a
  client release with its composes, or `allowed_compose_hashes` passed by hand after checking the
  ledger. Every routed request carries a salt and the moment of sending inside the ciphertext, as
  router 1.3.3 and later require.
- Routed models (DeepSeek, GLM, Kimi and Qwen through Lebrel) are encrypted end to end, like the
  edition: `create(model="deepseek/deepseek-v4.1-flash", ...)` attests the router that serves the
  route, verifies the route's signed key document with the receipt key the hardware quote binds,
  encrypts the request to that key and names the model in `X-Lebrel-Model`; the answer, streamed or
  not, is decrypted in your process. The local proxy accepts any routed model id.
- `lebrel_encrypted.attestation`: the router's Intel TDX quote is verified in your process (report
  data bound to our nonce and both keys, event log recomputed and replayed, app id and KMS pinned,
  OS measurements compared with the pinned reference, `mr_config_id` recomputed); Intel's signature
  chain and the TCB status through `dcap-qvl`, installed with `pip install 'lebrel-encrypted[attestation]'`.
  Without it the client refuses routed models unless `allow_unverified_chain=True` is passed.
- `routed_model_id()` tells a routed model id from the edition's.
- The proxy turns the edition's thinking on (`thinking: true`) when a request says nothing about
  reasoning: coding tools never do, and the edition thinks only when asked. A request that names
  `thinking`, `profile`, `chat_template_kwargs`, `reasoning_effort` or `custom_params` is forwarded as it is.

## 0.4.2 — 2026-10-29

- The local proxy and the command line answer with the platform's own reason when a request cannot be
  served (`error.code` and a plain message): in line and the wait ran out, line full, place in line lapsed,
  model paused, too many requests at once, not enough balance, platform or node unreachable. A generic
  failure message is no longer the only thing an application sees.
- `service_tier="priority"` on `create()` sends `X-Lebrel-Service-Tier: priority`; the proxy forwards the
  OpenAI `service_tier` parameter the same way. Priority is an account setting (Dashboard → Billing); the
  parameter is accepted as well.

## 0.4.1 — 2026-10-26

- README: where hardware attestation stands, and what the runtime signature proves until then.

## 0.4.0 — 2026-10-15

- The local proxy speaks OpenAI Responses (`/v1/responses`) and Anthropic Messages (`/v1/messages`,
  `/v1/messages/count_tokens`) beside OpenAI chat completions, every format ending as the same encrypted
  completion. Function tools reach the model; hosted and namespaced tools are refused.
- `--max-output-tokens` on the proxy caps what clients ask for; read from the public catalog when omitted.

## 0.3.0 — 2026-10-08

- The client serves DeepSeek V4.1 Flash · Lebrel Uncensored (`lebrel/deepseek-v4.1-flash-uncensored`).

## 0.2.0 — 2026-09-26

- First release on PyPI: encrypted chat completions, streaming with authenticated completion, the signed
  receipt of every answer fetched and checked, the local proxy for OpenAI-compatible applications, the
  `lebrel-encrypted infer` command.
