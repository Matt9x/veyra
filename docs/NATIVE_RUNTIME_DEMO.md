# Native Runtime offline demo

Install the harness, Core, Runtime, and Bench as shown in the repository Quickstart. Run the installed module from any directory.

```sh
python -m veyra.native_demo
```

The model transport supplies scripted responses without network calls. The production Native Runtime v2 loop dispatches the approved file edit and submits the completion proposal. A separate Core process resolves authorization, binds exact approval to the declared checker, and admits the checker evidence through ZR-ABI/0.5. The workspace byte oracle reads the resulting file independently.

| Case | Expected Native Core result | Expected workspace oracle |
| --- | --- | --- |
| Clean edit and check | `PASS` | Exact bytes |
| False completion | `MORE_EVIDENCE_REQUIRED` | Wrong bytes |
| One repair after a failed check | `PASS` | Exact bytes |
| External edit after a successful check | `CORE_MUTATION_CURRENT_CHANGED` refusal | Wrong bytes |

In the repair case, the trusted demo host relays a failed checker receipt through the Runtime inbox. The script checks that the receipt reached its next input before making one corrective edit. A fresh Core-authorized check precedes the final completion proposal. The verification command is the predeclared synthetic checker and runs under the Runtime's owned-process path in a disposable workspace.

Each case records admitted task identity, authority epoch, tool attempt trace, approval and evidence references, final Core decision or refusal, and the independent byte oracle. The script reports the legacy compatibility phase separately from Native Core's completion receipt. Receipt IDs and related hashes are bound to individual runs.

For a custom local study, use the module's session composition as a starting point. Define a new `TaskDraft` with a fixed criterion, declared verifier, semantic assertion, and permitted write path. Pass a deterministic transport to `NativeModelAdapter`, drive `RuntimeSession.execute_loop()`, and route verification through `NativeVerificationDispatcher`. Keep the trusted checker input out of the allowed write paths and score the final workspace from outside the Runtime.
