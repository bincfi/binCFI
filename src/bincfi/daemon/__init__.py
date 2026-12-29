# SPDX-License-Identifier: BSD-2-Clause
"""bincfid, the per-user service of `wait` mode (docs/design.md, "`wait` mode: the `bincfid`
service", and M6).

A process in wait mode whose loader opens a module the store has no copy of asks bincfid for
one, with the descriptor it opened, and waits. bincfid rewrites the module into the store
(`store.put`) and answers with the copy's descriptor. A store hit never asks: a process whose
modules are all in the store does not depend on the service.

  protocol.py   the messages (the one source of their numbers; rt.c gets them as -D flags)
  listener.py   the socket: one service per user and per store, systemd socket activation,
                the peer's uid
  jobs.py       jobs by build-id: a request joins a running job; hits and failures answer at once
  scheduler.py  which queued job starts next: priority, then memory (deploy.py's estimates)
  worker.py     a job: its own process and session, so it outlives the service
  service.py    the loop that ties them together, heartbeats, stopping
  cli.py        `bincfi daemon run|start|stop|status|log|enable|disable`
"""
