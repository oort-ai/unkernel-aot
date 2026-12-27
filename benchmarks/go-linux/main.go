package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"sort"
	"time"

	linux "github.com/goccy/go-linux"
)

type workload struct {
	name string
	runs int
	file string
	args []string
}

var workloads = []workload{
	{
		name: "boot, run `true`, power off",
		runs: 20,
		file: "true",
	},
	{
		name: "200 times /bin/true",
		runs: 5,
		file: "sh",
		args: []string{"-c", "i=0; while [ $i -lt 200 ]; do /bin/true; i=$((i+1)); done"},
	},
	{
		name: "shell loop, 20k turns",
		runs: 5,
		file: "sh",
		args: []string{"-c", "i=0; while [ $i -lt 20000 ]; do i=$((i+1)); done"},
	},
	{
		name: "awk loop, 20k turns",
		runs: 5,
		file: "sh",
		args: []string{"-c", "awk 'BEGIN { for (i = 0; i < 20000; i++) s += i * 2 % 7; print s }'"},
	},
	{
		name: "sha256sum of 8 MiB",
		runs: 5,
		file: "sh",
		args: []string{"-c", "head -c 8388608 /dev/zero | sha256sum"},
	},
	{
		name: "seq | sort -r | gzip",
		runs: 5,
		file: "sh",
		args: []string{"-c", "seq 20000 | sort -r | gzip | wc -c"},
	},
}

type benchEntry struct {
	Name     string  `json:"name"`
	Runs     int     `json:"runs"`
	MedianMS float64 `json:"median_ms"`
	BestMS   float64 `json:"best_ms"`
}

type benchReport struct {
	Impl    string       `json:"impl"`
	Results []benchEntry `json:"results"`
}

func runOnce(ctx context.Context, cfg linux.Config, w workload) (time.Duration, error) {
	started := time.Now()
	vm, err := linux.New(cfg)
	if err != nil {
		return 0, err
	}
	res, err := vm.Exec(ctx, w.file, w.args...)
	closeErr := vm.Close()
	elapsed := time.Since(started)
	if err != nil {
		return 0, err
	}
	if closeErr != nil {
		return 0, closeErr
	}
	if res.ExitCode != 0 {
		return 0, fmt.Errorf("%s exited with %d: %s", w.name, res.ExitCode, res.Stderr)
	}
	return elapsed, nil
}

func main() {
	jitFlag := flag.String("jit", "none", "JIT mode: none, basicblock")
	jsonOut := flag.Bool("json", false, "output JSON")
	flag.Parse()

	var jit linux.JIT
	var implName string
	switch *jitFlag {
	case "none":
		jit = linux.NoJIT
		implName = "go-linux (interp)"
	case "basicblock":
		jit = linux.BasicBlockJIT
		implName = "go-linux (BasicBlockJIT)"
	default:
		log.Fatalf("unknown -jit=%q (want none or basicblock)", *jitFlag)
	}

	cfg := linux.Config{
		Limits: linux.Limits{
			MemoryBytes: 256 << 20,
		},
		CPU: linux.CPUConfig{
			JIT: jit,
		},
	}

	ctx := context.Background()
	// Warmup one boot.
	if _, err := runOnce(ctx, cfg, workloads[0]); err != nil {
		log.Fatalf("warmup failed: %v", err)
	}

	var results []benchEntry
	for _, w := range workloads {
		times := make([]time.Duration, 0, w.runs)
		for i := 0; i < w.runs; i++ {
			d, err := runOnce(ctx, cfg, w)
			if err != nil {
				log.Fatalf("%s failed: %v", w.name, err)
			}
			times = append(times, d)
		}
		sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })
		medianMS := float64(times[len(times)/2]) / 1e6
		bestMS := float64(times[0]) / 1e6
		results = append(results, benchEntry{
			Name:     w.name,
			Runs:     w.runs,
			MedianMS: medianMS,
			BestMS:   bestMS,
		})
		if !*jsonOut {
			fmt.Printf("%-30s median %8.1f ms, best %8.1f ms\n", w.name, medianMS, bestMS)
		}
	}

	if *jsonOut {
		enc, err := json.Marshal(benchReport{Impl: implName, Results: results})
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(string(enc))
	}
}
