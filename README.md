# RaceLogic

A race-aware business-logic vulnerability scanner. RaceLogic finds web
business-logic flaws that only trigger under precisely synchronized request
timing, and that existing naive-concurrency scanners miss.

## What it does

RaceLogic targets four business-logic flaw classes:

- single-use coupon / voucher redemption
- limited-stock inventory oversell
- wallet / balance double-spend
- idempotency-key bypass on payment endpoints

For each target it fires a batch of identical requests in three timing modes
and records every response as a structured ResultSet:

- **sequential** – requests sent one after another (baseline)
- **naive** – fired together on separate threads and connections (what existing
  scanners do)
- **single_packet** – the final bytes of every request released together with
  the jitter removed (the race-only mode)

Each mode is repeated multiple times. The detection side then scores each
endpoint as Safe / Exploitable (sequential) / Exploitable (race-only), with a
hit-rate such as 8/10, because race conditions are probabilistic.

## The gap it addresses

Automated business-logic scanners such as **BLfinder** test for race conditions
using sequential or naive multi-threaded concurrency. Because naive concurrency
is spread apart by network jitter, any endpoint protected by even a basic
server-side lock passes the test and is wrongly marked "safe", while remaining
exploitable under tighter timing.

RaceLogic re-tests each endpoint using last-byte synchronization – the HTTP/1.1
form of the single-packet attack – which removes almost all of that jitter. The
"Exploitable (race-only)" category is the class of real vulnerabilities that
naive-concurrency scanners silently miss.

Source: James Kettle, "Smashing the state machine: the true potential of web
race conditions", PortSwigger Research, 2023.

## Project structure

    racelogic/
      resultset.py        # ResultSet schema (the data contract)
      config.py           # TOML target config loader
      scope.py            # scope guard (host allowlist)
      request_model.py    # normalized AttackRequest object
      session.py          # authentication / session handling
      engine.py           # orchestrator (runs all modes x N runs)
      cli.py              # command-line interface
      modes/
        sequential.py     # baseline runner
        naive.py          # naive concurrency runner (control)
        single_packet.py  # synchronized-release engine (race-only)
    targets/
      coupon.toml         # example target definition
    test_*.py             # per-module smoke tests

## Requirements

- Python 3.11 or newer (developed on 3.14)
- Dependencies pinned in requirements-engine.txt

## Install

    python3 -m venv .venv
    source .venv/bin/activate
    pip install -r requirements-engine.txt

## Usage

Describe a target in a TOML file (see targets/coupon.toml), then run:

    python -m racelogic.cli targets/coupon.toml --out results.json

This runs all three timing modes, each repeated `runs` times, and writes the
full list of ResultSets to results.json for the detection oracles to judge.

## Target configuration

A target file names the host, the endpoint under test, the flaw class, the
authentication details, and the attack parameters. The scope section lists the
only hosts the engine is permitted to contact.

## Safety

RaceLogic enforces a scope guard: every request is checked against an allowlist
of hosts from the target file, and any request to a host outside it is refused.
Run RaceLogic only against systems you own or are explicitly authorized to test.
The scope guard is a safeguard, not a substitute for authorization.

## Known limitations

- The race-only mode uses HTTP/1.1 last-byte synchronization, the practical form
  of the single-packet attack for HTTP/1.1 targets such as the lab apps. The full
  HTTP/2 single-packet attack (all requests in one TCP packet on one connection)
  is not yet implemented and would be needed for HTTP/2-only targets.
- Race conditions are probabilistic. Results are reported as hit-rates, not
  binary verdicts, and can vary between runs and with server load.
- Timing is tightest against low-latency targets such as localhost. Over a
  high-jitter network the advantage over naive concurrency narrows for HTTP/1.1.
- Detection currently covers the four named flaw classes.

## Authors

Fiza Iman (https://github.com/f1za1man) – request engine. 
Marwah Ghazanfar (https://github.com/MarwahGhazanfar/) – detection oracles and reporting.
Penetration Testing (CY-443), Fall 2026, Air University, Islamabad.
