---
name: surface-parity-change
description: Lists every place to update so a PurpleSploit capability, command, option, result field or web page works the same in the CLI, TUI and web console. Use before adding or changing any of these, and when something shows on one surface but not another.
---

# Surface parity change

There are three entry points: `purplesploit-cli`, `purplesploit-tui` and `purplesploit-web`. One registry and one broker
serve all of them. Most past gaps came from a surface that built its own copy of something shared.
This skill covers the wiring, not what a technique does.

Paths are under `python/purplesploit/`.

## Rules that keep the surfaces equal

- Build the registry with `build_full_registry()`. Never pass `include_*` flags from a surface.
- Run work through `ExecutionBroker`, then call `consume_registry_result()`. Without that call, the result appears on screen but
  never reaches the dashboard, findings or reports.
- Shape a shared result in one function that all three call, as `services/privesc_presentation.py` does.
- The web app is `services/server.py:build_application()`. `api/server.py` and `web/dashboard.py` are kept only for
  compatibility: add nothing new there.
- New HTTP routes go under `/api/v1/`. Unversioned `/api/*` routes are aliases.

## Where to change what

**Capability**
1. Write a provider in `registry/adapters/` and register it in `registry/loader.py`. A new `include_*` flag must also be
   turned on in `build_full_registry()`.
2. Framework modules are found automatically, with one capability for each entry of `get_operations()`. If the base `run()` only
   asks for an operation, add the module to `OPERATION_ONLY_MODULES` in the loader.
3. Set exactly one of `read_only`, `mutating` and `destructive` in the metadata. An unlisted module counts as destructive;
   the lists are at the top of `registry/adapters/module_adapter.py`. Change them only to state what the module really does.
4. If every surface must have it, add its ID to `INTEGRATION_CAPS` in `tests/unit/test_surface_parity.py`.

**CLI command**
1. `cli.py` needs two edits: the help list and the dispatch branch. The help list does not come from the dispatcher.
2. A `validate` subcommand also needs its text in `_COMMAND_HELP`, and in `_COMMAND_GUIDE` if it has a guide, in `validation/cli.py`.
3. Decide how the TUI and web reach it. `ui/commands.py` has a handwritten help text and a command table.
   If it stays CLI-only, say so in the guide.

**Result field or report shape**
1. `validation/render.py` chooses a renderer from the command name and keys. If a renderer raises, `emit()` prints JSON
   and hides the error. Test with a report the engine really produced and assert on the human text.
2. JSON for pipes stays unchanged unless the task is to change it.
3. Check the readers in `web/static/js/console.js` and `validation.js`. The API has returned a map where the page expected a list.

**Web page**
1. `/` is `web/static/index.html` with `js/console.js`. Link a new page there.
2. Escape every value put into `innerHTML`, including counts, and shell-quote any command the page suggests.
3. Save `event.currentTarget` before the first `await`; it is empty afterwards.
4. Package data lists `static/*.html`, `static/js/*.js` and `static/css/*.css`. Another folder or file type needs a new pattern
   in `pyproject.toml`, or the installed wheel lacks the file.

**Guide**
- `registry explain` and `run --explain` link `docs/<NAME>-OPERATOR.md` only if that exact file exists. For another name, use
  `_DOC_ALIASES` in `validation/technique_help.py`. Add the guide to `docs/README.md`.

## Check

Set `PY` and choose the tests with the `focused-tests` skill. Then look at the catalog itself, in a temporary home:

```bash
T="$(mktemp -d)"
(
  export HOME="$T" PURPLESPLOIT_HOME="$T/.purplesploit" PURPLESPLOIT_DATA_DIR="$T/data"
  "$PY" -B -m purplesploit.registry.cli surfaces          # counts per surface kind
  "$PY" -B -m purplesploit.registry.cli describe '<id>'   # posture and metadata
  "$PY" -B -m purplesploit.cli registry explain '<id>'    # bound form and guide link
)
rm -rf "$T"
```

They run no capability, but starting the framework creates its plugin, config and database files, so set all three
variables. `registry run` executes the capability: do not use it as a wiring check. Use a test with an injected runner.

If the change adds or moves an output, ask the `public-output-tracer` agent to check it before review.
