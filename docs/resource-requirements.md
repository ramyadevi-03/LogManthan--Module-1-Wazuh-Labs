# Resource Requirements and Measurements

## Recommended deployment sizing

For a single instructor-led Wazuh stack, allocate at least 4 vCPU, 8 GB RAM, and 50 GB free disk; reserve additional capacity for CTI updates, index retention, backups, logs, and growth. A shared cohort of 50 generated JSON packs is not evidence that 50 concurrent Dashboard/API users are supported.

## Development-host measurements

Observed on the current Windows/WSL2 Docker host during this session:

- Docker engine: 12 CPUs, 7.622 GiB memory.
- Host: 16.50 GiB visible memory; 1.66 GiB available at inspection; `C:` had about 5.3 GiB free after temporary validation data was removed.
- Latest `docker stats --no-stream` sample: Manager 1.032 GiB, Indexer 1.107 GiB, Dashboard 154.2 MiB, shared agent 26.55 MiB, Lab 6 agent 15.39 MiB; about 2.33 GiB combined. CPU sample: Manager 8.99%, Indexer 6.12%, Dashboard 0.39%. An earlier point-in-time sample peaked higher (Manager 24.76%); neither sample is a sustained peak measurement.
- `docker system df --verbose` listed 20 project volumes; the Manager queue volume was reported as 13.4 GB, Indexer data as 4.436 MB, Lab 6 data as 11 bytes, and Lab 5 data as 537 bytes. The CTI feed's incremental storage was not isolated from Manager queue/runtime data.
- The Docker image cache already contains the pinned Wazuh images. A separate fresh stack was not started because host free disk and physical-memory headroom were too low for a safe second indexer/feed initialization.

No long-duration CPU/RAM monitoring, sustained indexing benchmark, concurrent retrieval test, or authenticated user load test has been completed. A bounded grading-function concurrency check ran 300 disk-key grading jobs at each of 5, 10, 25 and 50 worker threads in one utility container. It completed with zero failures in 0.531, 0.374, 0.340 and 0.369 seconds respectively; process CPU use ranged from 0.508 to 0.667 seconds, and peak RSS for the process was 20.7 MiB. This is a lightweight local function/file-read test, not an authenticated service or separate-container benchmark. The 50-student × six-lab dataset generation created 300 packs/assessments and 300 separate keys in 32.85 seconds on WSL2; student files were 8,574,818 bytes and keys 382,607 bytes in that run. Dataset generation and grading-function concurrency do not establish student-service capacity.

Before production sizing, measure volume growth with representative CTI feeds and retention, capture peak resource use over a full lab day, and benchmark the actual CyberRange delivery/grading APIs.
