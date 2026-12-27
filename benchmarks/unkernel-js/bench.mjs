import { performance } from "node:perf_hooks";
import {
  bundledKernelUrl,
  createKernel,
  loadKernelModule,
} from "unkernel/node";

const WORKLOADS = [
  {
    name: "boot, run `true`, power off",
    runs: 20,
    file: "true",
    args: [],
  },
  {
    name: "200 times /bin/true",
    runs: 5,
    file: "sh",
    args: ["-c", "i=0; while [ $i -lt 200 ]; do /bin/true; i=$((i+1)); done"],
  },
  {
    name: "shell loop, 20k turns",
    runs: 5,
    file: "sh",
    args: ["-c", "i=0; while [ $i -lt 20000 ]; do i=$((i+1)); done"],
  },
  {
    name: "awk loop, 20k turns",
    runs: 5,
    file: "sh",
    args: [
      "-c",
      "awk 'BEGIN { for (i = 0; i < 20000; i++) s += i * 2 % 7; print s }'",
    ],
  },
  {
    name: "sha256sum of 8 MiB",
    runs: 5,
    file: "sh",
    args: ["-c", "head -c 8388608 /dev/zero | sha256sum"],
  },
  {
    name: "seq | sort -r | gzip",
    runs: 5,
    file: "sh",
    args: ["-c", "seq 20000 | sort -r | gzip | wc -c"],
  },
];

const args = new Set(process.argv.slice(2));
const jit = !args.has("--no-jit");
const jsonOut = args.has("--json");

const tMod0 = performance.now();
const kernelModule = await loadKernelModule(bundledKernelUrl);
const moduleCompileMs = performance.now() - tMod0;

async function runOnce(w) {
  const t0 = performance.now();
  const k = await createKernel({
    kernel: kernelModule,
    memoryMiB: 256,
    jit,
    stdout: () => {},
    stderr: () => {},
  });
  try {
    const res = await k.exec(w.file, w.args, { user: "root" });
    if (res.exitCode !== 0) {
      throw new Error(`${w.name} exited with ${res.exitCode}: ${res.stderr}`);
    }
  } finally {
    await k.stop();
  }
  return performance.now() - t0;
}

// Warmup one boot so V8 compiles host JS/Wasm paths before timing.
await runOnce(WORKLOADS[0]);

const results = [];
for (const w of WORKLOADS) {
  const times = [];
  for (let i = 0; i < w.runs; i++) {
    times.push(await runOnce(w));
  }
  times.sort((a, b) => a - b);
  const median = times[Math.floor(times.length / 2)];
  const best = times[0];
  results.push({ name: w.name, runs: w.runs, median_ms: median, best_ms: best });
  if (!jsonOut) {
    console.log(
      `${w.name.padEnd(30)} median ${median.toFixed(1).padStart(8)} ms, best ${best.toFixed(1).padStart(8)} ms`,
    );
  }
}

if (jsonOut) {
  console.log(
    JSON.stringify({
      impl: jit ? "unkernel (Node.js, JIT)" : "unkernel (Node.js, interp)",
      module_compile_ms: moduleCompileMs,
      results,
    }),
  );
}
