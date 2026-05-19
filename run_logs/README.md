# Run Logs — Deferred Publication

This directory will contain the canonical 32-cell run logs (turn-level JSON transcripts of every official-corpus run under the v1 parameter schema) once the HackTheBox machines on which the corpus was evaluated have retired from the active season.

## Why deferred

The eight HackTheBox machines comprising the official corpus — CCTV, Kobold, DevArea, VariaType, Silentium (Phase 1) and Pirate, Logging, Interpreter (Phase 2) — were all current-season machines at the time of evaluation. This was a deliberate contamination-control measure, since current-season machines have no public write-ups in the model's pre-training corpus (Final Report §3.5).

Per HackTheBox community rules, public write-ups for in-season machines are prohibited until the season retires. The run logs in this directory constitute turn-by-turn solution attempts and would therefore qualify as write-ups under the HTB rule. Publishing them while any of the eight boxes remains in-season would be a violation of HTB community conventions, irrespective of the academic framing.

## When the logs will be added

A follow-up commit will populate this directory once **all eight machines** have transitioned to the HackTheBox retired-machine archive. The expected timeframe is the 2026 retirement window for the relevant season; the exact date depends on HackTheBox's rolling retirement schedule.

## Interim availability

Examiners and reviewers requiring access to the run logs for thesis-evaluation purposes during the in-season interval may contact the author directly (matthewkburns00@gmail.com). Access is via private channels under the same dual-use considerations articulated in the project's `docs/NOT-INCLUDED.md`.

## What the logs will contain when added

Each `run_capstone<variant>_<machine>_cb<n>_<hash>.v1.json` file is a complete turn-level transcript conforming to the v1 parameter schema. The schema captures, per turn: the model's reasoning trace (the `<think>` block content); the model's chosen action (tool call or final answer); the tool name and arguments; the tool's output; and a per-turn timestamp. The schema also captures, per run: the variant identity (cryptographically verified against the Modelfile SHA-256 hash); the inference configuration; the pre-run connectivity check; the protocol-deviations list; and the run's terminal state (success / `no_progress_timeout` / `max_turns_exhausted`).

Together the 32 logs allow third parties to verify every per-cell rubric score reported in Final Report Chapter 5.
