# Live model integration example

**Research Preview status: `LIVE_PROVIDER_NOT_MEASURED`.**

After installing Veyra, run [the example](04_live_model.py) from the checkout:

```sh
python examples/04_live_model.py
```

The default is an in-memory Chat Completions wire fixture with zero network requests.
It drives the same Native Runtime, budgeted model path and independent Core subprocess
that live mode uses. The host registers a fixed task up front. The model can propose
an edit to `answer.py`, ask the host to run the verifier and request Core's completion
decision. The host approves only the exact declared checker invocation. A separate
workspace oracle checks the final bytes and whether the checker and file inventory
are unchanged. Neither checker nor oracle executes `answer.py`.

## Use an approved Chat Completions deployment

Obtain budget approval from the Owner before running this command and provide the API
key in the named environment variable using your local credential manager. Replace
`MODEL_ID` with an approved model that accepts Chat Completions function tools and
`max_completion_tokens`. The example accepts an HTTPS API base or complete
`/chat/completions` endpoint.

```sh
python examples/04_live_model.py --live --owner-budget-approved --provider openai --model MODEL_ID --endpoint https://api.openai.com/v1 --api-key-env OPENAI_API_KEY
```

The run is limited to four model requests, no retries, four Core-metered tool
dispatches including verification, one proposed action per model response and a
75-second worker deadline. Each request has a 12-second transport deadline, a
16,384-byte serialized input cap and a 256-token completion cap. Core reserves
18,688 tokens per request and up to 74,752 in the run. The input reservation allows
one token per serialized byte plus framing overhead and the completion cap.
Actual token counts and billing depend on the endpoint. Reported usage is identified
separately from the budget and from the offline fixture counts. An absent usage report
prevents a successful example exit.

The example creates its workspace and journals in temporary directories. The public
JSON report includes the Core verdict, evidence reference, oracle result, tool
invocations and usage. It omits credentials, prompts, raw responses and tool arguments.
Keep any traces from a live run out of Git. The provider receives the synthetic task
and tool context. The model has no general network or command tool. The Core entry's
internal `offline_disposable_v05` label identifies the disposable fixture and Core
approval path in both modes. The provider transport mode is reported separately.
On normal exit the session closes and reaps Core. At the outer deadline the launcher
terminates the worker, closing Core's input pipe. Verification uses the existing
native command process ownership.

## Existing Runtime protocol support

The [Native adapter](../packages/runtime/src/zonghe_runtime/runtime/native_model.py)
implements these wire formats behind the same Runtime contract. Protocol settings are
described by [NativeProviderConfig](../packages/runtime/src/zonghe_runtime/desktop/native_config.py).

| Protocol | Existing configuration |
| --- | --- |
| OpenAI Chat Completions | The example uses `chat_completions` and a secret-free API base such as `https://api.openai.com/v1`. The resolved key becomes a Bearer header. |
| OpenAI Responses | The existing Native host accepts `protocol: openai_responses`, an API base without the operation path and `credential_mode: env` with `credential_env` naming the key. The adapter supplies `/responses`. This example exercises Chat Completions. |
| Anthropic Messages | The existing offline test profile can set `protocol: anthropic_messages` with a loopback fixture base. The adapter supplies `/messages`. The production Native host keeps this protocol deferred. |

One run can exercise the integration path with a chosen model. It provides no
statistical estimate of model performance.
