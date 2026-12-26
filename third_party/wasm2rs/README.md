# wasm2rs, patched

The library sources of [wasm2rs](https://github.com/hirosassa/wasm2rs) 0.8.1, as
published on crates.io, under its MIT [LICENSE](LICENSE). The command line tool,
tests, documentation and development dependencies are left out.

One line differs: `FLATTEN_DEPTH_THRESHOLD` in `src/codegen/ir.rs` is 400
instead of 40.

wasm2rs turns a function that nests blocks deeper than this into
`loop { match pc { .. } }`, to spare rustc's parser. The guest CPU's interpreter,
`kw_run`, nests about 180 deep, because it has a block per opcode. As a `match`
in a loop, it took two dispatches per guest instruction and kept its state on the
stack, and guest programs ran 6 to 8 times slower. rustc copes with the nested
form.

Remove this copy when upstream has an option for the threshold.
