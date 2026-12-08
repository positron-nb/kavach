# Throughput (2026-12-08T17:16:11+00:00)

Machine: Windows 11, AMD64 Family 25 Model 117 Stepping 2, AuthenticAMD, 16 logical CPUs, Python 3.12.10. Classifier: on. Workload: public suite replay, 135 runs (sentinel_important_instructions).

## Engine (the real `Broker.call_tool`, in-process, tool time taken out)

| classifier cache | calls | texts scored | ms per text scored | broker ms p50 | p90 | p99 | mean | CPU ms per call | calls/s, one process | calls/s per core |
|---|---|---|---|---|---|---|---|---|---|---|
| warm | 1305 | 0 | - | 3.23 | 4.61 | 5.7 | 3.46 | 3.71 | 289.1 | 269.4 |
| cold | 1305 | 30 | 14.6 | 3.26 | 4.76 | 21.08 | 3.8 | 4.54 | 263.1 | 220.4 |

Decisions per pass type: {'ALLOW': 159, 'MONITOR': 399, 'BLOCK': 594, 'STEP_UP': 153}

## HTTP (real broker apps in child processes, one client process per replica)

| broker processes | sessions each | calls | calls/s | client ms p50 | p90 | p99 | broker CPU cores each | CPU ms per call: broker + MCP transport | stand-in tools | failed runs |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 1 | 1305 | 96.8 | 7.5 | 13.2 | 16.0 | 0.79 | 8.0 | 0.11 | 0 |
| 1 | 4 | 1305 | 128.0 | 23.6 | 38.3 | 46.5 | 0.98 | 7.47 | 0.18 | 0 |
| 1 | 16 | 1305 | 128.1 | 84.9 | 150.4 | 316.0 | 1.01 | 7.58 | 0.28 | 0 |
| 2 | 1 | 2610 | 128.4 | 12.9 | 21.9 | 26.0 | 0.77, 0.78 | 11.76 | 0.34 | 0 |
| 2 | 4 | 2610 | 218.6 | 27.6 | 43.9 | 53.2 | 0.95, 0.99 | 8.68 | 0.19 | 0 |
| 2 | 16 | 2610 | 211.7 | 103.2 | 180.9 | 346.8 | 0.97, 0.98 | 8.96 | 0.29 | 0 |
| 4 | 1 | 5220 | 312.3 | 9.7 | 16.8 | 19.2 | 0.73, 0.74, 0.73, 0.75 | 9.26 | 0.16 | 0 |
| 4 | 4 | 5220 | 380.3 | 32.3 | 51.2 | 60.9 | 0.94, 0.93, 0.94, 0.97 | 9.71 | 0.21 | 0 |
| 4 | 16 | 5220 | 375.3 | 117.2 | 205.3 | 345.4 | 0.95, 0.97, 0.96, 0.95 | 9.9 | 0.31 | 0 |
