# Testing and Performance

## Release acceptance evidence

| Validation | Successful checks |
|---|---:|
| Full backend regression | 2,752 |
| Frontend regression | 654 |
| Targeted operational security regression | 337 |
| Browser API security | 35 |
| Browser authentication UI | 22 |
| Local production-mode TLS | 57 |
| Responsive browser validation | 33 |
| Operational system checks | 107 |
| Performance checks | 33 |

The checks were performed at separate checkpoints.
Targeted regression tests overlap with the complete regression suite.

Earlier browser and TLS evidence was retained during final acceptance.
It was not all rerun after the final API error sanitization change.

## Performance measurements

| Workload | Observed result |
|---|---:|
| Benchmark HTTP requests | 800 |
| Successful benchmark requests | 800 |
| Failed benchmark requests | 0 |
| Total submitted records | 61,000 |
| Largest ingestion workload | 50,000 records |
| Peak submitted ingestion rate | 17,381.35 records/s |
| Maximum tested concurrent workers | 20 |
| Throughput at 20 workers | 119.92 requests/s |
| P95 latency at 20 workers | 775.432 ms |

The benchmark used a local isolated application and synthetic data.
Submitted records are not necessarily equivalent to independently
verified parsed records.

These results do not establish a production SLA, distributed capacity
or real-world ML detection accuracy.

## Running tests

Use a disposable workspace and isolated test databases.
Do not run tests against a live SOC database.

Backend:

```powershell
.\.venv\Scripts\python.exe -m pytest backend -q
```

Frontend:

```powershell
cd frontend-v2
node --test --test-reporter=tap
npm.cmd run lint
npm.cmd run build
```

## Release acceptance

The final local acceptance checkpoint verified 203 protected files,
including two existing database files.

The production database files were unchanged during validation.
Production migration and cloud acceptance remain pending.
