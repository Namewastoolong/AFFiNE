# Working in `packages/ui/harness/` (for agents)

`packages/ui/harness/` (`ui-harness`) runs declarative screenshot scripts against one headless window, compares screenshots on the CPU, and profiles harness runs. Only `harness` builds of the app shells use it: `bs-harness`, `desktop-harness`, and `mobile-harness` add it through their `harness` feature.

## Rules

- `ui-harness` depends only on `ui` (with `harness`), `ui-tokens`, and `telemetry` among the workspace crates. `packages/frontend/scripts/check-invariants.sh` rejects other workspace dependencies, and rejects `ui` and `ui-kit` when they depend on `ui-harness`.
- Keep the crate domain-neutral. It knows no editor, document, workspace, or product term. An app shell gives it a window through `ShotHost` and reads its own settings from `ShotConfig::host`.
- The crate compiles to nothing on `wasm32-unknown-unknown`. Keep `#![forbid(unsafe_code)]`.
- Never call `Instant::now` or `SystemTime::now`. Steps move time only on the scheduler clock (`advance_ms`). Only `trace.rs` reads host time, through `ui::clock_now` and `ui::system_now`, and only while a trace session runs.

## Script steps

`script.rs` runs a JSON `ShotBatch` with `config` and `steps`. Each step has an `op` tag. See `src/script_steps.rs` for the full list of steps and fields. Steps send platform input through the window. The runner refreshes a stale frame before sending input or reading the screen. The clock and frame steps draw their own frames. A missing element ID fails the step and lists the nearest IDs.

### Drag and capture frames

Use `drag` for a complete drag with no intermediate captures. It resolves both endpoints before it presses the button. Use these steps to capture a drag while the pointer is down.

1. Use `pointer_down` with either `id` or `xy`. The button defaults to `left`. Optional `modifiers` apply to every pointer event until release.
2. Use `pointer_move` with either `id` or `xy`. The pointer moves in equal steps from its current position. Set `steps` to a positive integer. The default is one.
3. Use `pointer_up` to release at the current position.

An `id` targets the center of an element in the current frame. An `xy` is a pair of logical pixel coordinates. Each move requests a frame. The separate pointer steps can refresh a stale frame between inputs, including after the press. Use `wait_frames` for more frames or `advance_ms` to move the scheduler clock during a hold. Use `shot` to capture the held state. Finish each hold before the next press, click, hover, or `drag`, and before the script ends.

Optional `frames_dir` on `pointer_move` saves one full-window PNG per movement step before release. Relative directories resolve against the same base as `shot`. Each move starts at `0001.png`. The script can use each frame directory once, even through different paths to the same directory. The runner checks every frame directory before sending input. It then removes existing PNG files with four-digit names such as `0001.png`.

```json
{
  "steps": [
    {"op": "pointer_down", "xy": [80, 140]},
    {"op": "pointer_move", "xy": [180, 240], "steps": 5, "frames_dir": "drag"},
    {"op": "advance_ms", "ms": 300},
    {"op": "shot", "out": "held.png"},
    {"op": "pointer_up"}
  ]
}
```

## Profiling

- `alloc.rs` counts the heap allocations of a thread. A harness binary expands `ui_harness::install_counting_allocator!()` once (the crate itself keeps `#![forbid(unsafe_code)]`). Counting runs only while a `CountingScope` is open; scopes nest. The hooks use `try_with`, so a free during thread teardown is not counted and never panics.
- `trace.rs` runs one `TraceSession` at a time. The three harness binaries start one from `AFFINE_TRACE=perfetto:<file>,parquet:<dir>,steps,alloc` (any combination). The session installs a telemetry pipeline with `PruneTier::TierC`. It records spans with monotonic time, thread CPU time (Linux), and allocations (`alloc`). With `steps`, each script step gets a span. It keeps the presented frames from the pipeline and the frames without a present that `run_steps` drains from the window. `finish` puts collection back on `NullSink`. Then it writes a Chrome trace event JSON file (`perfetto.rs`) and the `session_dim`, `ev`, `span`, `frame_sample`, and `fault` tables. Without a session, a span costs one relaxed atomic load.
- `parquet_v1.rs` writes flat Parquet files with no dependency. Each file has one row group, one uncompressed `PLAIN` page for each column, and a Thrift compact footer. Optional columns have bit-packed definition levels. Check a format change with a real reader (DuckDB or PyArrow).

## Comparison

`compare.rs` puts two PNG files side by side with labels, size notes, and an optional pixel difference panel (`--diff`), or stacks pairs from a JSON grid. It runs on the CPU only, so it has no GPU texture size limit.

## Verification

Run inside `packages/frontend/` with root NAPI flags cleared:

```sh
CARGO_ENCODED_RUSTFLAGS="" cargo test --locked -p ui-harness --lib
CARGO_ENCODED_RUSTFLAGS="" cargo check --locked -p ui-harness --target wasm32-unknown-unknown
```
